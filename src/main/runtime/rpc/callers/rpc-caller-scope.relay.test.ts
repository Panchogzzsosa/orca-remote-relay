// What a relay-paired runtime client may call: a default-deny allowlist, checked at admission
// before the caller scope (so the relayCredentialSelf exemption never reaches it).
import '../dispatch/testing/unused-default-rpc-methods.test-fixture'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { OrcaRuntimeService } from '../../orca-runtime'
import { defineMethod } from '../core'
import { RpcDispatcher } from '../dispatcher'
import type { RpcCallerScope } from './rpc-caller-scope'
import type { RpcMethodPermission } from './rpc-method-permission'
import {
  refuseRelayPairedCall,
  relayStampOf
} from '../server/pairing/second-factor/second-factor-gate'
import { secondFactorEnrollment } from '../server/pairing/second-factor/second-factor-verifier'
import type { EnrollmentRecord } from '../server/pairing/second-factor/second-factor-enrollment-store'
import type { AuthenticatedMobileSocket } from '../mobile/mobile-socket-wiring'
import { totpCodeAt } from '../server/pairing/second-factor/totp-code'

// RFC 6238's SHA-1 seed, "12345678901234567890", in base32.
const SEED_BASE32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
const SEED = Buffer.from('12345678901234567890', 'ascii')
const DEVICE = 'device-relay-1'
const NOW_MS = 1_800_000_000_000

function record(overrides: Partial<EnrollmentRecord> = {}): EnrollmentRecord {
  return {
    seedBase32: SEED_BASE32,
    backupCodeHashes: [],
    lockout: { consecutiveFailures: 0, lockedUntilMs: null },
    verifiedDevices: {},
    ...overrides
  }
}

function stub(name: string, permission: RpcMethodPermission) {
  return defineMethod({
    name,
    permission,
    share: 'not-shared',
    params: null,
    handler: () => ({ ran: name })
  })
}

function dispatcher() {
  return new RpcDispatcher({
    runtime: new OrcaRuntimeService(),
    methods: [
      stub('host.platform', 'workspace'),
      stub('host.restartStub', 'host-admin'),
      stub('terminal.create', 'workspace'),
      stub('status.get', 'workspace'),
      stub('secondFactor.verify', 'workspace'),
      stub('pairing.getEndpoints', 'pairing-admin'),
      stub('pairing.provisionRelay', 'pairing-admin')
    ]
  })
}

const RUNTIME_SCOPE: RpcCallerScope = { kind: 'runtime-paired', grants: [] }
// What the dev-only test switch stamps on a desktop paired over Relay.
const TEST_SWITCH_SCOPE: RpcCallerScope = {
  kind: 'runtime-paired',
  grants: [],
  relayCredentialSelf: true
}

function relaySocket(): Pick<AuthenticatedMobileSocket, 'transport' | 'transcriptHashB64'> {
  // oxlint-disable-next-line typescript/consistent-type-assertions -- SAFETY: relayStampOf reads only the transport kind and the transcript hash.
  return {
    transport: {
      transport: 'relay',
      relayHostId: 'host',
      relayDeviceId: DEVICE,
      basisConnId: 'conn',
      credentialKind: 'resume'
    },
    transcriptHashB64: 'transcript'
  } as unknown as Pick<AuthenticatedMobileSocket, 'transport' | 'transcriptHashB64'>
}

// The stamp the socket entry computes for a runtime device that connected over Relay.
const RELAY_STAMP = relayStampOf(
  { deviceId: DEVICE, scope: 'runtime', relayBinding: undefined },
  relaySocket()
)

async function dispatch(method: string, options: Parameters<RpcDispatcher['dispatch']>[1]) {
  return dispatcher().dispatch({ id: `${method}-1`, authToken: '', method }, options)
}

async function verifyDevice() {
  let saved: EnrollmentRecord | null = record()
  secondFactorEnrollment.attachStore({
    load: async () => (saved ? structuredClone(saved) : null),
    save: async (next) => {
      saved = structuredClone(next)
    }
  })
  // ast-grep-ignore: test-no-wall-clock -- the dispatch path reads the real clock; a code from it is valid for this step.
  const code = totpCodeAt(SEED, Math.floor(Date.now() / 1000))
  expect(await secondFactorEnrollment.verify(DEVICE, code)).toEqual({ ok: true })
}

const relayOptions = (callerScope: RpcCallerScope = RUNTIME_SCOPE) => ({
  callerScope,
  pairedDeviceId: DEVICE,
  ...RELAY_STAMP
})

describe('relay-paired runtime scope', () => {
  afterEach(() => {
    secondFactorEnrollment.attachStore(null)
    vi.restoreAllMocks()
  })

  it('stamps a relay-transport device with no relayBinding as relay-paired', () => {
    expect(RELAY_STAMP).toEqual({ relayPaired: true, framing: 'v2', relayDeviceId: DEVICE })
  })

  it('refuses a verified relay-paired caller a method outside the allowlist', async () => {
    await verifyDevice()
    expect(await dispatch('host.platform', relayOptions())).toMatchObject({
      ok: false,
      error: {
        code: 'forbidden',
        message: "Method 'host.platform' is not available to a device paired over Relay"
      }
    })
  })

  it('refuses pairing.provisionRelay, even under the relayCredentialSelf test switch', async () => {
    await verifyDevice()
    expect(await dispatch('pairing.provisionRelay', relayOptions(TEST_SWITCH_SCOPE))).toMatchObject(
      { ok: false, error: { code: 'forbidden' } }
    )
  })

  it('refuses pairing.getEndpoints, even under the relayCredentialSelf test switch', async () => {
    await verifyDevice()
    expect(await dispatch('pairing.getEndpoints', relayOptions(TEST_SWITCH_SCOPE))).toMatchObject({
      ok: false,
      error: { code: 'forbidden' }
    })
  })

  it('allows a verified relay-paired caller a terminal method', async () => {
    await verifyDevice()
    expect(await dispatch('terminal.create', relayOptions())).toMatchObject({
      ok: true,
      result: { ran: 'terminal.create' }
    })
  })

  it('still allows a direct-paired runtime caller a host-admin method', async () => {
    expect(
      await dispatch('host.restartStub', { callerScope: RUNTIME_SCOPE, pairedDeviceId: DEVICE })
    ).toMatchObject({ ok: true, result: { ran: 'host.restartStub' } })
  })

  it('lets an unverified relay-paired caller reach status.get and secondFactor.verify only', async () => {
    expect(await dispatch('status.get', relayOptions())).toMatchObject({ ok: true })
    expect(await dispatch('secondFactor.verify', relayOptions())).toMatchObject({ ok: true })
    expect(await dispatch('terminal.create', relayOptions())).toMatchObject({
      ok: false,
      error: { code: 'second-factor-required' }
    })
  })

  it('checks the lock before the allowlist, and the allowlist before verification', () => {
    const locked = record({
      lockout: { consecutiveFailures: 5, lockedUntilMs: NOW_MS + 60_000 }
    })
    expect(refuseRelayPairedCall(RELAY_STAMP, { method: 'host.platform' }, locked, NOW_MS)).toEqual(
      ['locked', expect.any(String)]
    )
    expect(
      refuseRelayPairedCall(RELAY_STAMP, { method: 'host.platform' }, record(), NOW_MS)?.[0]
    ).toBe('forbidden')
  })
})
