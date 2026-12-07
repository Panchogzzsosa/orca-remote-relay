// The Mac-side second factor for relay-paired runtime clients: the gate, the serialized verify, and
// the websocket path that must refuse before anything is forwarded.
import '../../../dispatch/testing/unused-default-rpc-methods.test-fixture'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { OrcaRuntimeService } from '../../../../orca-runtime'
import { defineMethod } from '../../../core'
import type { AuthenticatedMobileSocket } from '../../../mobile/mobile-socket-wiring'
import { devicePrincipalOf } from '../device-principal'
import type { DeviceEntry } from '../device-entry'
import { OrcaRuntimeRpcServer } from '../../runtime-rpc'
import { relayRuntimeClientCall } from '../../runtime-client-relay-dispatch'
import type * as RelayDispatch from '../../runtime-client-relay-dispatch'
import { RpcDispatcher } from '../../../dispatcher'
import { routeOwnerDeviceViewRequest } from '../../../../../bots/team-share/teammate-peer-view-request'
import type * as PeerViewRequest from '../../../../../bots/team-share/teammate-peer-view-request'
import { totpCodeAt } from './totp-code'
import { mintBackupCodes } from './backup-codes'
import { LOCKOUT_MS } from '../../../../../../shared/remote-runtime/pairing/second-factor-enrollment-contract'
import type { EnrollmentRecord } from './second-factor-enrollment-store'
import {
  gateRelayRuntimeCall,
  isRelayPairedMethodAllowed,
  refuseRelayPairedCall,
  REVERIFY_MS
} from './second-factor-gate'
import {
  SecondFactorEnrollmentSlot,
  secondFactorEnrollment,
  type EnrollmentRecordStore
} from './second-factor-verifier'
import { SECOND_FACTOR_METHODS } from '../../../methods/second-factor/second-factor'

vi.mock('../../runtime-client-relay-dispatch', async (importOriginal) => {
  const actual = await importOriginal<RelayDispatchModule>()
  return { ...actual, relayRuntimeClientCall: vi.fn(actual.relayRuntimeClientCall) }
})

vi.mock('../../../../../bots/team-share/teammate-peer-view-request', async (importOriginal) => {
  const actual = await importOriginal<PeerViewRequestModule>()
  return { ...actual, routeOwnerDeviceViewRequest: vi.fn(actual.routeOwnerDeviceViewRequest) }
})

type RelayDispatchModule = typeof RelayDispatch
type PeerViewRequestModule = typeof PeerViewRequest

// RFC 6238's SHA-1 seed, "12345678901234567890", in base32.
const SEED_BASE32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
const SEED = Buffer.from('12345678901234567890', 'ascii')
const NOW_MS = 1_800_000_000_000
const DEVICE = 'device-relay-1'

function record(overrides: Partial<EnrollmentRecord> = {}): EnrollmentRecord {
  return {
    seedBase32: SEED_BASE32,
    backupCodeHashes: [],
    lockout: { consecutiveFailures: 0, lockedUntilMs: null },
    verifiedDevices: {},
    ...overrides
  }
}

function memoryStore(initial: EnrollmentRecord | null) {
  let saved = initial ? structuredClone(initial) : null
  const store = {
    load: vi.fn(async () => (saved ? structuredClone(saved) : null)),
    save: vi.fn(async (next: EnrollmentRecord) => {
      saved = structuredClone(next)
    }),
    clear: vi.fn(async () => void (saved = null)),
    saved: () => saved
  } satisfies EnrollmentRecordStore & { saved: () => EnrollmentRecord | null }
  return store
}

function slotWith(initial: EnrollmentRecord | null, nowMs = NOW_MS) {
  const lines: string[] = []
  const store = memoryStore(initial)
  const slot = new SecondFactorEnrollmentSlot({ nowMs: () => nowMs, log: (l) => lines.push(l) })
  slot.attachStore(store)
  return { slot, store, lines }
}

const codeAt = (ms: number) => totpCodeAt(SEED, Math.floor(ms / 1000))

describe('gateRelayRuntimeCall', () => {
  it('refuses an unverified relay-paired device calling terminal.create', () => {
    expect(
      gateRelayRuntimeCall({
        deviceId: DEVICE,
        method: 'terminal.create',
        record: record(),
        nowMs: NOW_MS
      })
    ).toEqual({ allowed: false, reason: 'second-factor-required' })
    // No record at all is the same default-deny.
    expect(
      gateRelayRuntimeCall({ deviceId: DEVICE, method: 'terminal.create', record: null, nowMs: 0 })
    ).toEqual({ allowed: false, reason: 'second-factor-required' })
  })

  it('allows the unverified device to call secondFactor.verify', () => {
    expect(
      gateRelayRuntimeCall({
        deviceId: DEVICE,
        method: 'secondFactor.verify',
        record: record(),
        nowMs: NOW_MS
      })
    ).toEqual({ allowed: true })
  })

  it('allows terminal.create after a correct code', async () => {
    const { slot } = slotWith(record())
    expect(await slot.verify(DEVICE, codeAt(NOW_MS))).toEqual({ ok: true })
    expect(
      gateRelayRuntimeCall({
        deviceId: DEVICE,
        method: 'terminal.create',
        record: slot.current(),
        nowMs: NOW_MS
      })
    ).toEqual({ allowed: true })
    // Another device is still unverified.
    expect(
      gateRelayRuntimeCall({
        deviceId: 'other',
        method: 'terminal.create',
        record: slot.current(),
        nowMs: NOW_MS
      })
    ).toEqual({ allowed: false, reason: 'second-factor-required' })
  })

  it('refuses a device whose last verification is older than REVERIFY_MS until it verifies again', async () => {
    const stale = record({
      verifiedDevices: {
        [DEVICE]: { lastVerifiedMs: NOW_MS - REVERIFY_MS - 1, lastAcceptedStep: 1 }
      }
    })
    expect(
      gateRelayRuntimeCall({
        deviceId: DEVICE,
        method: 'terminal.create',
        record: stale,
        nowMs: NOW_MS
      })
    ).toEqual({ allowed: false, reason: 'second-factor-required' })
    const { slot } = slotWith(stale)
    expect(await slot.verify(DEVICE, codeAt(NOW_MS))).toEqual({ ok: true })
    expect(
      gateRelayRuntimeCall({
        deviceId: DEVICE,
        method: 'terminal.create',
        record: slot.current(),
        nowMs: NOW_MS
      })
    ).toEqual({ allowed: true })
  })

  it('refuses a locked device with locked, even with a correct code', async () => {
    const locked = record({
      lockout: { consecutiveFailures: 5, lockedUntilMs: NOW_MS + LOCKOUT_MS },
      verifiedDevices: { [DEVICE]: { lastVerifiedMs: NOW_MS, lastAcceptedStep: 1 } }
    })
    const stamp = { relayPaired: true, framing: 'v2', relayDeviceId: DEVICE } as const
    for (const method of ['terminal.create', 'secondFactor.verify', 'status.get']) {
      expect(refuseRelayPairedCall(stamp, { method }, locked, NOW_MS)?.[0]).toBe('locked')
    }
    const { slot, store } = slotWith(locked)
    expect(await slot.verify(DEVICE, codeAt(NOW_MS))).toEqual({ ok: false, reason: 'locked' })
    expect(store.save).not.toHaveBeenCalled()
  })
})

describe('secondFactor.verify', () => {
  it(
    'accepts a backup code once; the same code again is invalid-code',
    async () => {
      const { plain, hashes } = await mintBackupCodes((n) => randomBytes(n))
      const { slot, store } = slotWith(record({ backupCodeHashes: hashes }))
      expect(await slot.verify(DEVICE, plain[0]!)).toEqual({ ok: true })
      expect(store.saved()!.backupCodeHashes).toHaveLength(hashes.length - 1)
      expect(store.saved()!.verifiedDevices[DEVICE]!.lastAcceptedStep).toBe(-1)
      expect(await slot.verify(DEVICE, plain[0]!)).toEqual({ ok: false, reason: 'invalid-code' })
    },
    /* Why: each backup mint or consume runs ten scrypt hashes at N=2^15. */ 30_000
  )

  it('accepts one TOTP code exactly once when two verifies race', async () => {
    const { slot } = slotWith(record())
    const code = codeAt(NOW_MS)
    const results = await Promise.all([slot.verify(DEVICE, code), slot.verify(DEVICE, code)])
    expect(results.filter((r) => r.ok)).toHaveLength(1)
    expect(results).toContainEqual({ ok: false, reason: 'invalid-code' })
  })

  it('never answers ok when the save rejects', async () => {
    const { slot, store } = slotWith(record())
    store.save.mockRejectedValueOnce(new Error('disk full'))
    expect(await slot.verify(DEVICE, codeAt(NOW_MS))).toEqual({ ok: false, reason: 'unavailable' })
    expect(slot.current()?.verifiedDevices[DEVICE]).toBeUndefined()
  })

  it('answers a malformed code and a wrong code with the same reason', async () => {
    const { slot } = slotWith(record())
    const right = codeAt(NOW_MS)
    const wrong = String((Number(right) + 1) % 1_000_000).padStart(6, '0')
    const malformed = await slot.verify(DEVICE, '12ab')
    const mismatched = await slot.verify(DEVICE, wrong)
    expect(malformed).toEqual({ ok: false, reason: 'invalid-code' })
    expect(mismatched).toEqual(malformed)
  })

  it('counts failures whose save rejects, so five of them lock even a correct code', async () => {
    const { slot, store } = slotWith(record())
    store.save.mockRejectedValue(new Error('disk full'))
    const right = codeAt(NOW_MS)
    const wrong = String((Number(right) + 1) % 1_000_000).padStart(6, '0')
    for (let i = 0; i < 4; i++) {
      expect(await slot.verify(DEVICE, wrong)).toEqual({ ok: false, reason: 'invalid-code' })
    }
    expect(await slot.verify(DEVICE, wrong)).toEqual({ ok: false, reason: 'locked' })
    expect(await slot.verify(DEVICE, right)).toEqual({ ok: false, reason: 'locked' })
    expect(
      refuseRelayPairedCall(
        { relayPaired: true, framing: 'v2', relayDeviceId: DEVICE },
        { method: 'terminal.create' },
        slot.current(),
        NOW_MS
      )?.[0]
    ).toBe('locked')
  })

  it(
    'logs every attempt by device and outcome, never the submitted code',
    async () => {
      const { plain, hashes } = await mintBackupCodes((n) => randomBytes(n))
      const { slot, lines } = slotWith(record({ backupCodeHashes: hashes }))
      const right = codeAt(NOW_MS)
      const wrong = String((Number(right) + 1) % 1_000_000).padStart(6, '0')
      await slot.verify(DEVICE, wrong)
      await slot.verify(DEVICE, right)
      await slot.verify(DEVICE, plain[1]!)
      expect(lines).toHaveLength(3)
      for (const line of lines) {
        expect(line).toContain(DEVICE)
        for (const secret of [wrong, right, plain[1]!, plain[1]!.replace('-', ''), SEED_BASE32]) {
          expect(line).not.toContain(secret)
        }
      }
    },
    /* Why: each backup mint or consume runs ten scrypt hashes at N=2^15. */ 30_000
  )
})

describe('the websocket path for a relay-paired device', () => {
  const OWN_WSL = 'runtime:wsl-ubuntu'

  afterEach(() => {
    secondFactorEnrollment.attachStore(null)
    vi.mocked(relayRuntimeClientCall).mockClear()
  })

  function desktop() {
    const ran = vi.fn()
    const server = new OrcaRuntimeRpcServer({
      runtime: new OrcaRuntimeService(),
      methods: [
        ...SECOND_FACTOR_METHODS,
        defineMethod({
          name: 'terminal.create',
          permission: 'workspace',
          share: 'not-shared',
          params: null,
          handler: (_params, ctx) => {
            ran(ctx.pairedDeviceId)
            return { ranHere: true }
          }
        }),
        defineMethod({
          name: 'pairing.exchangeTicket',
          permission: 'device-self',
          share: 'not-shared',
          params: null,
          handler: (_params, ctx) => {
            ran(ctx.pairedDeviceId)
            return { exchanged: true }
          }
        })
      ],
      userDataPath: mkdtempSync(join(tmpdir(), 'second-factor-gate-'))
    })
    server['loadPairingIdentity']()
    const forward = vi.fn()
    // oxlint-disable-next-line typescript/consistent-type-assertions -- SAFETY: admission reads only these members of the relay.
    server['mobileDesktopRelay'] = {
      runtimeHosts: { owns: async (id: string) => id === 'wsl-ubuntu' },
      forward,
      localRequestFor: () => null,
      forwardClientCapabilities: () => {},
      phonesChanged: () => {}
    } as never
    const registry = server['deviceRegistry']!
    const socketOf = (
      row: DeviceEntry & { token?: string },
      over: 'relay' | 'direct',
      framing: 'v2' | 'legacy',
      teammateView?: { accountId: string; botId?: string }
    ) =>
      // oxlint-disable-next-line typescript/consistent-type-assertions -- SAFETY: the handler reads only these fields of a signed-in socket.
      ({
        connectionId: `socket-${row.deviceId}`,
        device: {
          ...devicePrincipalOf(row),
          deviceToken: row.token,
          ...(teammateView ? { teammateView } : {})
        },
        transcriptHashB64: framing === 'v2' ? 'transcript' : null,
        clientCapabilities: [],
        transport:
          over === 'relay'
            ? {
                transport: 'relay',
                relayHostId: 'host',
                relayDeviceId: row.deviceId,
                basisConnId: 'conn',
                credentialKind: 'resume'
              }
            : { transport: 'direct' }
      }) as unknown as AuthenticatedMobileSocket
    const call = async (
      row: DeviceEntry,
      method: string,
      socket: {
        over: 'relay' | 'direct'
        framing: 'v2' | 'legacy'
        teammateView?: { accountId: string; botId?: string }
      },
      extra: { executionHost?: string; params?: unknown } = {}
    ) => {
      const replies: { ok: boolean; result?: unknown; error?: { code: string } }[] = []
      await server['handleWebSocketMessage'](
        JSON.stringify({ id: `${method}-${randomUUID()}`, method, ...extra }),
        (reply: string) => void replies.push(JSON.parse(reply)),
        () => true,
        undefined,
        undefined,
        null,
        socketOf(row, socket.over, socket.framing, socket.teammateView)
      )
      return replies.at(-1)
    }
    return { registry, forward, ran, call }
  }

  async function verifyThroughSlot(deviceId: string) {
    secondFactorEnrollment.attachStore(memoryStore(record()))
    // ast-grep-ignore: test-no-wall-clock -- the shared verifier and the dispatch path read the real clock; a code from it is valid for this step.
    expect(await secondFactorEnrollment.verify(deviceId, codeAt(Date.now()))).toEqual({ ok: true })
  }

  it('refuses a verified device that negotiated legacy framing, before any forwarding', async () => {
    const { registry, forward, ran, call } = desktop()
    const laptop = registry.addDevice('Laptop', 'runtime')
    await verifyThroughSlot(laptop.deviceId)
    const legacy = { over: 'relay', framing: 'legacy' } as const
    expect(await call(laptop, 'terminal.create', legacy)).toMatchObject({
      ok: false,
      error: { code: 'forbidden' }
    })
    expect(await call(laptop, 'terminal.create', legacy, { executionHost: OWN_WSL })).toMatchObject(
      { ok: false, error: { code: 'forbidden' } }
    )
    expect(relayRuntimeClientCall).not.toHaveBeenCalled()
    expect(forward).not.toHaveBeenCalled()
    expect(ran).not.toHaveBeenCalled()
    // The same device on v2 framing runs.
    expect(await call(laptop, 'terminal.create', { over: 'relay', framing: 'v2' })).toMatchObject({
      ok: true
    })
  })

  it('allows pairing.exchangeTicket for a relay device only after verification, by exact name', async () => {
    const { registry, ran, call } = desktop()
    const laptop = registry.addDevice('Laptop', 'runtime')
    const v2Relay = { over: 'relay', framing: 'v2' } as const
    expect(await call(laptop, 'pairing.exchangeTicket', v2Relay)).toMatchObject({
      ok: false,
      error: { code: 'second-factor-required' }
    })
    expect(ran).not.toHaveBeenCalled()
    await verifyThroughSlot(laptop.deviceId)
    expect(await call(laptop, 'pairing.exchangeTicket', v2Relay)).toMatchObject({
      ok: true,
      result: { exchanged: true }
    })
    expect(ran).toHaveBeenCalledExactlyOnceWith(laptop.deviceId)
    expect(isRelayPairedMethodAllowed('pairing.provisionRelay')).toBe(false)
    expect(isRelayPairedMethodAllowed('pairing.exchangeTicketX')).toBe(false)
  })

  it('leaves a direct device calling pairing.exchangeTicket ungated', async () => {
    const { registry, call } = desktop()
    const laptop = registry.addDevice('Laptop', 'runtime')
    expect(
      await call(laptop, 'pairing.exchangeTicket', { over: 'direct', framing: 'v2' })
    ).toMatchObject({ ok: true, result: { exchanged: true } })
  })

  it('refuses a gated call naming a host before relayRuntimeClientCall runs', async () => {
    const { registry, forward, call } = desktop()
    const laptop = registry.addDevice('Laptop', 'runtime')
    const v2Relay = { over: 'relay', framing: 'v2' } as const
    expect(
      await call(laptop, 'terminal.create', v2Relay, { executionHost: OWN_WSL })
    ).toMatchObject({ ok: false, error: { code: 'second-factor-required' } })
    expect(relayRuntimeClientCall).not.toHaveBeenCalled()
    // A verified device never sends secondFactor.verify to another host.
    await verifyThroughSlot(laptop.deviceId)
    expect(
      await call(laptop, 'secondFactor.verify', v2Relay, {
        executionHost: OWN_WSL,
        params: { code: '000000' }
      })
    ).toMatchObject({ ok: false, error: { code: 'forbidden' } })
    expect(relayRuntimeClientCall).not.toHaveBeenCalled()
    expect(forward).not.toHaveBeenCalled()
    // A direct device is not gated: its host-named call reaches the relay step.
    await call(
      laptop,
      'terminal.create',
      { over: 'direct', framing: 'legacy' },
      {
        executionHost: OWN_WSL
      }
    )
    expect(relayRuntimeClientCall).toHaveBeenCalledTimes(1)
  })

  it('refuses an unverified device a forwarded status.get, and forwards nothing', async () => {
    const { registry, forward, call } = desktop()
    const laptop = registry.addDevice('Laptop', 'runtime')
    const v2Relay = { over: 'relay', framing: 'v2' } as const
    expect(await call(laptop, 'status.get', v2Relay, { executionHost: OWN_WSL })).toMatchObject({
      ok: false,
      error: { code: 'second-factor-required' }
    })
    expect(relayRuntimeClientCall).not.toHaveBeenCalled()
    expect(forward).not.toHaveBeenCalled()
  })

  it('refuses a direct device sending secondFactor.verify to another host, before relaying', async () => {
    const { registry, forward, call } = desktop()
    const laptop = registry.addDevice('Laptop', 'runtime')
    expect(
      await call(
        laptop,
        'secondFactor.verify',
        { over: 'direct', framing: 'v2' },
        { executionHost: OWN_WSL, params: { code: '000000' } }
      )
    ).toMatchObject({ ok: false, error: { code: 'forbidden' } })
    expect(relayRuntimeClientCall).not.toHaveBeenCalled()
    expect(forward).not.toHaveBeenCalled()
  })

  it('judges the socket device, not the viewed one, on the owner-view path', async () => {
    const { registry, ran, call } = desktop()
    const laptop = registry.addDevice('Laptop', 'runtime')
    await verifyThroughSlot(laptop.deviceId)
    vi.mocked(routeOwnerDeviceViewRequest).mockImplementationOnce((request) => ({
      kind: 'view',
      request,
      deviceId: 'peer-view-device',
      // oxlint-disable-next-line typescript/consistent-type-assertions -- SAFETY: a plain paired scope keeps teammate admission out of this gate test.
      callerScope: { kind: 'runtime-paired', grants: [] } as never,
      view: 'person:teammate'
    }))
    expect(await call(laptop, 'terminal.create', { over: 'relay', framing: 'v2' })).toMatchObject({
      ok: true
    })
    expect(ran).toHaveBeenCalledExactlyOnceWith('peer-view-device')
  })

  describe('a teammate view on a relay-paired socket', () => {
    const VIEW = { accountId: 'teammate', botId: 'bot-1' }

    // The route re-addresses the call to a peer view device, as a real teammate view does.
    function routeToPeerView() {
      vi.mocked(routeOwnerDeviceViewRequest).mockImplementation((request) => ({
        kind: 'view',
        request,
        deviceId: 'peer-view-device',
        // oxlint-disable-next-line typescript/consistent-type-assertions -- SAFETY: a plain paired scope keeps teammate admission out of this gate test.
        callerScope: { kind: 'runtime-paired', grants: [] } as never,
        view: 'person:teammate'
      }))
    }

    afterEach(() => {
      vi.mocked(routeOwnerDeviceViewRequest).mockReset()
    })

    it('refuses status.get before and after verification, and secondFactor.verify', async () => {
      routeToPeerView()
      const { registry, call } = desktop()
      const laptop = registry.addDevice('Laptop', 'runtime')
      const viewing = { over: 'relay', framing: 'v2', teammateView: VIEW } as const
      const refused = {
        ok: false,
        error: {
          code: 'forbidden',
          message: "A device paired over Relay can't open a teammate's view"
        }
      }
      expect(await call(laptop, 'status.get', viewing)).toMatchObject(refused)
      expect(
        await call(laptop, 'secondFactor.verify', viewing, { params: { code: '000000' } })
      ).toMatchObject(refused)
      await verifyThroughSlot(laptop.deviceId)
      expect(await call(laptop, 'status.get', viewing)).toMatchObject(refused)
      expect(await call(laptop, 'terminal.create', viewing)).toMatchObject(refused)
    })

    it('leaves a direct-paired socket with a teammate view to the view route', async () => {
      routeToPeerView()
      const { registry, ran, call } = desktop()
      const laptop = registry.addDevice('Laptop', 'runtime')
      expect(
        await call(laptop, 'terminal.create', { over: 'direct', framing: 'v2', teammateView: VIEW })
      ).toMatchObject({ ok: true })
      expect(ran).toHaveBeenCalledExactlyOnceWith('peer-view-device')
    })
  })
})

describe('the admission prologue', () => {
  it('refuses a relay-paired call without a verification, by the stamped options', async () => {
    const ran = vi.fn()
    const dispatcher = new RpcDispatcher({
      runtime: new OrcaRuntimeService(),
      methods: [
        defineMethod({
          name: 'terminal.create',
          permission: 'workspace',
          share: 'not-shared',
          params: null,
          handler: () => {
            ran()
            return {}
          }
        })
      ]
    })
    const request = { id: 'r1', authToken: '', method: 'terminal.create' }
    const scope = { kind: 'runtime-paired', grants: [] } as const
    expect(
      await dispatcher.dispatch(request, {
        callerScope: scope,
        pairedDeviceId: DEVICE,
        relayPaired: true,
        framing: 'v2',
        relayDeviceId: DEVICE
      })
    ).toMatchObject({ ok: false, error: { code: 'second-factor-required' } })
    expect(ran).not.toHaveBeenCalled()
    // Unstamped, the same call is a direct device's and runs.
    expect(
      await dispatcher.dispatch(request, { callerScope: scope, pairedDeviceId: DEVICE })
    ).toMatchObject({ ok: true })
  })
})
