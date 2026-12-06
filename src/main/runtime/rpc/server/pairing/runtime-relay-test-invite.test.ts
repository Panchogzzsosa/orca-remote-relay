import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, expect, it, vi } from 'vitest'
import {
  encodePairingOffer,
  parsePairingCode
} from '../../../../../shared/remote-runtime/pairing/pairing'
import { relayAccessLinkFromOffer } from '../../../../../shared/remote-runtime/pairing/remote-pairing-address'
import type { MobileRelayPairingProvider } from '../runtime-rpc-pairing-types'
import { withTestRelayInvite } from './runtime-relay-test-invite'
import { pairedRuntimeConnectionFromOffer } from '../../../../../shared/remote-runtime/pairing/paired-runtime-connection'
import { sendRemoteRuntimeRequestOnSocket } from '../../../../../shared/remote-runtime/requests/remote-runtime-request-socket'
import type { RuntimeStatus } from '../../../../../shared/remote-runtime/session-graph/runtime-session-contracts'
import { STATUS_METHODS } from '../../methods/host-management/status'
import { PAIRING_METHODS } from '../../methods/pairing/pairing'
import { OrcaRuntimeService } from '../../../orca-runtime'
import { OrcaRuntimeRpcServer } from '../runtime-rpc'
import { requestRuntimePairingOffer } from './pairing-offer-requests'

// Offers carry invites that expire within 10 minutes of now: pin now.
const NOW = 1_800_000_000_000
afterEach(() => {
  vi.unstubAllEnvs()
  vi.useRealTimers()
})

const offer = {
  deviceId: 'device-1',
  pairingUrl: encodePairingOffer({
    v: 2,
    endpoint: 'ws://127.0.0.1:6768',
    publicKeyB64: Buffer.alloc(32, 1).toString('base64'),
    deviceToken: 'token',
    pairedDeviceId: 'device-1',
    scope: 'runtime'
  })
}
const relay = {
  v: 1 as const,
  directorUrl: 'https://relay.test',
  cellUrl: 'https://cell.test',
  assignmentEpoch: 1,
  relayHostId: 'H'.repeat(16),
  inviteToken: 'I'.repeat(43),
  inviteExpiresAt: NOW + 5 * 60_000,
  e2eeFraming: 2 as const
}
const binding = {
  relayHostId: 'H'.repeat(16),
  relayDeviceId: 'device-1',
  ownerIdentityKey: 'owner'
}

function host(
  createPairingRelay: MobileRelayPairingProvider['createPairingRelay'],
  bound = true,
  remoteAccessEnabled = true
) {
  const provider: Pick<MobileRelayPairingProvider, 'createPairingRelay'> = { createPairingRelay }
  return {
    // oxlint-disable-next-line typescript/consistent-type-assertions -- SAFETY: the invite reads only createPairingRelay
    provider: () => Promise.resolve(provider as MobileRelayPairingProvider),
    bind: vi.fn(() => Promise.resolve(bound)),
    retain: vi.fn(),
    remoteAccessEnabled: () => remoteAccessEnabled
  }
}

it('leaves the offer as is unless the test pairing is on', async () => {
  const mint = vi.fn(() => Promise.resolve({ relay, binding }))
  expect(await withTestRelayInvite(offer, host(mint))).toBe(offer)
  expect(mint).not.toHaveBeenCalled()
})

it('mints no relay access link while remote access is off, and returns the direct offer', async () => {
  vi.stubEnv('ORCA_TEST_RUNTIME_RELAY_PAIRING', '1')
  const mint = vi.fn(() => Promise.resolve({ relay, binding }))
  const off = host(mint, true, false)
  const result = await withTestRelayInvite(offer, off)
  expect(result).toBe(offer)
  expect('relayAccessLink' in result).toBe(false)
  expect(mint).not.toHaveBeenCalled()
  expect(off.bind).not.toHaveBeenCalled()
})

it('a turn-off during the mint retains the minted binding and never binds it', async () => {
  vi.stubEnv('ORCA_TEST_RUNTIME_RELAY_PAIRING', '1')
  vi.useFakeTimers({ now: NOW })
  let on = true
  const racing = host(() => {
    on = false
    return Promise.resolve({ relay, binding })
  })
  racing.remoteAccessEnabled = () => on
  const result = await withTestRelayInvite(offer, racing)
  expect(result).toMatchObject({ available: false, reason: 'relay_mint_failed' })
  expect('relayAccessLink' in result).toBe(false)
  expect(racing.bind).not.toHaveBeenCalled()
  expect(racing.retain).toHaveBeenCalledWith('device-1', binding)
})

it('adds a bound Relay invite, and says so when minting or binding it fails', async () => {
  vi.stubEnv('ORCA_TEST_RUNTIME_RELAY_PAIRING', '1')
  vi.useFakeTimers({ now: NOW })
  const added = await withTestRelayInvite(
    offer,
    host(() => Promise.resolve({ relay, binding }))
  )
  const minted = 'pairingUrl' in added ? parsePairingCode(added.pairingUrl) : null
  expect(minted).toMatchObject({
    v: 3,
    scope: 'runtime',
    relay: { relayHostId: relay.relayHostId }
  })
  expect('relayAccessLink' in added && added.relayAccessLink).toBe(
    relayAccessLinkFromOffer(minted!)
  )

  const failedMint = await withTestRelayInvite(
    offer,
    host(() => Promise.reject(new Error('down')))
  )
  expect(failedMint).toMatchObject({ available: false, reason: 'relay_mint_failed' })

  const unbound = host(() => Promise.resolve({ relay, binding }), false)
  expect(await withTestRelayInvite(offer, unbound)).toMatchObject({
    available: false,
    reason: 'relay_mint_failed'
  })
  // A binding Relay already holds but the host could not store is kept for cleanup.
  expect(unbound.retain).toHaveBeenCalledWith('device-1', binding)
})

it('keeps a desktop paired from a v3 Relay offer at runtime scope once it signs in', async () => {
  vi.stubEnv('ORCA_TEST_RUNTIME_RELAY_PAIRING', '1')
  const userDataPath = mkdtempSync(join(tmpdir(), 'orca-relay-offer-scope-'))
  const server = new OrcaRuntimeRpcServer({
    runtime: new OrcaRuntimeService(),
    userDataPath,
    enableWebSocket: true,
    wsPort: 0,
    methods: [...STATUS_METHODS, ...PAIRING_METHODS]
  })
  await server.start()
  try {
    server.setRemoteAccessGate(() => true)
    server.setMobileRelayPairingProvider({
      createPairingRelay: (relayDeviceId) =>
        Promise.resolve({
          relay: { ...relay, inviteExpiresAt: Date.now() + 5 * 60_000 },
          binding: { ...binding, relayDeviceId }
        }),
      onDeviceRevokeQueued: () => {},
      getEndpoints: () => Promise.reject(new Error('unused')),
      provisionRelay: () => Promise.reject(new Error('unused'))
    })
    // The path mobile:getRuntimePairingUrl takes.
    const direct = await requestRuntimePairingOffer(server, {
      address: '127.0.0.1',
      reach: 'this-computer'
    })
    const minted = direct.available ? await server.withTestRelayInvite(direct) : direct
    if (!minted.available) {
      throw new Error('pairing offer unavailable')
    }
    const offered = parsePairingCode(minted.pairingUrl)!
    expect(offered).toMatchObject({ v: 3, scope: 'runtime' })

    const status = await sendRemoteRuntimeRequestOnSocket<RuntimeStatus>(
      pairedRuntimeConnectionFromOffer(offered),
      'status.get',
      undefined,
      5_000
    )
    expect(status.ok && status.result.deviceScope).toBe('runtime')
    const signedIn = server.getDeviceRegistry()!.validateToken(offered.deviceToken)
    expect(signedIn).toMatchObject({ deviceId: minted.deviceId, scope: 'runtime' })
    expect(signedIn?.relayBinding?.relayHostId).toBe(relay.relayHostId)
    expect(server.isRelayClientDevice(minted.deviceId)).toBe(true)
  } finally {
    await server.stop().catch(() => {})
    rmSync(userDataPath, { recursive: true, force: true })
  }
})
