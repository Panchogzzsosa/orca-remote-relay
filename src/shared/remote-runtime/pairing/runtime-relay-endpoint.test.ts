import { afterEach, expect, it, vi } from 'vitest'
import {
  redactRuntimeEnvironment,
  type KnownRuntimeEnvironment
} from '../host-catalog/runtime-environments'
import { encodePairingOffer, parsePairingCode } from './pairing'
import {
  isRuntimeRelayEndpoint,
  runtimeRelayEndpoint,
  withTestRelayReach
} from './runtime-relay-endpoint'

const NOW = 1_800_000_000_000
afterEach(() => {
  vi.unstubAllEnvs()
  vi.useRealTimers()
})

it('never shows a Relay endpoint’s invite outside the main process', () => {
  const invite = 'I'.repeat(43)
  const endpoint = runtimeRelayEndpoint({
    v: 1,
    directorUrl: 'https://relay.test',
    cellUrl: 'https://cell.test',
    assignmentEpoch: 1,
    relayHostId: 'H'.repeat(16),
    e2eeFraming: 2,
    inviteToken: invite,
    inviteExpiresAt: 4_102_444_800_000
  })
  const environment: KnownRuntimeEnvironment = {
    id: 'env-1',
    name: 'Desk',
    createdAt: 1,
    updatedAt: 1,
    lastUsedAt: null,
    runtimeId: null,
    preferredEndpointId: 'e1',
    endpoints: [
      {
        id: 'e1',
        kind: 'websocket',
        label: 'Relay',
        endpoint,
        deviceToken: 'device-token',
        publicKeyB64: 'key'
      }
    ]
  }
  const shown = redactRuntimeEnvironment(environment)
  expect(shown.endpoints[0].endpoint).toBe(`orca-relay:${'H'.repeat(16)}`)
  expect(JSON.stringify(shown)).not.toContain(invite)
  expect(JSON.stringify(shown)).not.toContain(
    btoa(JSON.stringify({ inviteToken: invite })).slice(0, 8)
  )
})

it('turns a v3 runtime Relay code into a Relay-only code the client can store', () => {
  vi.stubEnv('ORCA_TEST_RUNTIME_RELAY_PAIRING', '1')
  vi.useFakeTimers({ now: NOW })
  const code = encodePairingOffer({
    v: 3,
    endpoint: 'ws://127.0.0.1:6768',
    deviceToken: 'token',
    publicKeyB64: Buffer.alloc(32, 1).toString('base64'),
    scope: 'runtime',
    relay: {
      v: 1,
      directorUrl: 'https://relay.test',
      cellUrl: 'https://cell.test',
      assignmentEpoch: 1,
      relayHostId: 'H'.repeat(16),
      inviteToken: 'I'.repeat(43),
      inviteExpiresAt: NOW + 60_000,
      e2eeFraming: 2
    }
  })
  const stored = parsePairingCode(withTestRelayReach(code))
  expect(stored).toMatchObject({ scope: 'runtime' })
  expect(stored?.relay).toBeUndefined()
  expect(isRuntimeRelayEndpoint(stored!.endpoint)).toBe(true)
})
