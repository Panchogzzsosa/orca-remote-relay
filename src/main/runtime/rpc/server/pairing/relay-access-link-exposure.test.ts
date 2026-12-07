import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, expect, it, vi } from 'vitest'
import { parsePairingCode } from '../../../../../shared/remote-runtime/pairing/pairing'
import { pairedRuntimeConnectionFromOffer } from '../../../../../shared/remote-runtime/pairing/paired-runtime-connection'
import { sendRemoteRuntimeRequestOnSocket } from '../../../../../shared/remote-runtime/requests/remote-runtime-request-socket'
import { STATUS_METHODS } from '../../methods/host-management/status'
import { PAIRING_METHODS } from '../../methods/pairing/pairing'
import { OrcaRuntimeService } from '../../../orca-runtime'
import { OrcaRuntimeRpcServer } from '../runtime-rpc'
import { requestRelayAccessLink } from './relay-access-link-request'
import { widensListenerAtStart } from './device-network-reach'

// Task 17 step 3: remote access opens no inbound port. Copying the access link, and a desktop that
// paired from it, leave the runtime listener on loopback, now and after a restart.
// An offer's invite must expire within 10 minutes of now: pin now, and only the clock.
const NOW = 1_800_000_000_000
let userDataPath = ''
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllEnvs()
  rmSync(userDataPath, { recursive: true, force: true })
})

function relayHost(): OrcaRuntimeRpcServer {
  const server = new OrcaRuntimeRpcServer({
    runtime: new OrcaRuntimeService(),
    userDataPath,
    enableWebSocket: true,
    wsPort: 0,
    methods: [...STATUS_METHODS, ...PAIRING_METHODS]
  })
  server.setRemoteAccessGate(() => true)
  server.setMobileRelayPairingProvider({
    createPairingRelay: (relayDeviceId) =>
      Promise.resolve({
        relay: {
          v: 1,
          directorUrl: 'https://relay.test',
          cellUrl: 'https://c1.relay.test',
          assignmentEpoch: 1,
          relayHostId: 'H'.repeat(16),
          inviteToken: 'I'.repeat(43),
          inviteExpiresAt: NOW + 5 * 60_000,
          e2eeFraming: 2
        },
        binding: { relayHostId: 'H'.repeat(16), relayDeviceId, ownerIdentityKey: 'owner' }
      }),
    onDeviceRevokeQueued: () => {},
    getEndpoints: () => Promise.reject(new Error('unused')),
    provisionRelay: () => Promise.reject(new Error('unused'))
  })
  return server
}

it('keeps the listener on loopback when the access link is copied, and after the desktop it paired restarts the host', async () => {
  vi.stubEnv('ORCA_TEST_RUNTIME_RELAY_PAIRING', '1')
  vi.useFakeTimers({ now: NOW, toFake: ['Date'] })
  userDataPath = mkdtempSync(join(tmpdir(), 'orca-relay-link-exposure-'))
  const first = relayHost()
  await first.start()
  let pairingUrl = ''
  try {
    const link = await requestRelayAccessLink(first)
    if (!link.available) {
      throw new Error('access link unavailable')
    }
    pairingUrl = link.pairingUrl
    expect(first.getBoundWebSocketHost()).toBe('127.0.0.1')
    // The desktop signs in once, as it does after pairing.
    const status = await sendRemoteRuntimeRequestOnSocket(
      pairedRuntimeConnectionFromOffer(parsePairingCode(pairingUrl)!),
      'status.get',
      undefined,
      5_000
    )
    expect(status.ok).toBe(true)
  } finally {
    await first.stop().catch(() => {})
  }

  const restarted = relayHost()
  await restarted.start()
  try {
    expect(restarted.getBoundWebSocketHost()).toBe('127.0.0.1')
  } finally {
    await restarted.stop().catch(() => {})
  }
})

it('still widens at start for a relay-bound desktop that has connected over the LAN (R17-1)', () => {
  expect(
    widensListenerAtStart({
      lastSeenAt: 1_800_000_000_000,
      pairingReach: 'network',
      scope: 'runtime',
      relayBinding: {
        relayHostId: 'H'.repeat(16),
        relayDeviceId: 'device-1',
        ownerIdentityKey: 'o'
      },
      lastSourceClass: 'private'
    })
  ).toBe(true)
})

it('never widens at start for a relay-bound desktop seen only over Relay', () => {
  expect(
    widensListenerAtStart({
      lastSeenAt: 1_800_000_000_000,
      pairingReach: 'network',
      scope: 'runtime',
      relayBinding: {
        relayHostId: 'H'.repeat(16),
        relayDeviceId: 'device-1',
        ownerIdentityKey: 'o'
      },
      lastSourceClass: undefined
    })
  ).toBe(false)
})
