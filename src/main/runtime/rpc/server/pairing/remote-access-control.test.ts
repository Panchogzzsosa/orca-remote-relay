import { afterEach, describe, expect, it, vi } from 'vitest'
import { encodePairingOffer } from '../../../../../shared/remote-runtime/pairing/pairing'
import type { SecondFactorEnrollmentStatus } from '../../../../../shared/remote-runtime/pairing/second-factor-enrollment-contract'
import type { MobileRelayPairingProvider } from '../runtime-rpc-pairing-types'
import { RemoteAccessControl, type RemoteAccessDevice } from './remote-access-control'
import { withTestRelayInvite } from './runtime-relay-test-invite'

const ENROLLED: SecondFactorEnrollmentStatus = {
  supported: true,
  enrolled: true,
  pendingEnrollment: false,
  resetPending: false,
  storage: 'ready'
}
const BINDING = { relayHostId: 'H'.repeat(16), relayDeviceId: 'x', ownerIdentityKey: 'owner' }
const NOW = 1_800_000_000_000
const OFFER = {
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
const RELAY = {
  v: 1 as const,
  directorUrl: 'https://relay.test',
  cellUrl: 'https://cell.test',
  assignmentEpoch: 1,
  relayHostId: 'H'.repeat(16),
  inviteToken: 'I'.repeat(43),
  inviteExpiresAt: NOW + 5 * 60_000,
  e2eeFraming: 2 as const
}

afterEach(() => {
  vi.unstubAllEnvs()
  vi.useRealTimers()
})

/** The server's mint path (runtime-rpc-mobile-pairing.ts) with the control as its gate. */
async function mintThrough(control: RemoteAccessControl) {
  vi.stubEnv('ORCA_TEST_RUNTIME_RELAY_PAIRING', '1')
  vi.useFakeTimers({ now: NOW })
  const createPairingRelay = vi.fn(() => Promise.resolve({ relay: RELAY, binding: BINDING }))
  const provider: Pick<MobileRelayPairingProvider, 'createPairingRelay'> = { createPairingRelay }
  const result = await withTestRelayInvite(OFFER, {
    // oxlint-disable-next-line typescript/consistent-type-assertions -- SAFETY: the invite reads only createPairingRelay
    provider: () => Promise.resolve(provider as MobileRelayPairingProvider),
    bind: () => Promise.resolve(true),
    retain: () => {},
    remoteAccessEnabled: () => control.mayMintAccessLink()
  })
  return { result, minted: createPairingRelay.mock.calls.length > 0 }
}

function setup(opts: {
  enabled?: boolean
  testSwitch?: boolean
  enrollment?: Partial<SecondFactorEnrollmentStatus>
  devices?: RemoteAccessDevice[]
  failRevoke?: string[]
}) {
  let enabled = opts.enabled ?? false
  let enrollment: SecondFactorEnrollmentStatus = { ...ENROLLED, ...opts.enrollment }
  const events: string[] = []
  const writes: boolean[] = []
  let devices = [...(opts.devices ?? [])]
  const revoked: string[] = []
  const control = new RemoteAccessControl({
    enrollmentStatus: () => enrollment,
    testSwitchOn: () => opts.testSwitch ?? true,
    relayStatus: () => ({ status: 'registered' }),
    settings: () => ({
      getSettings: () => ({ remoteAccessEnabled: enabled }),
      updateSettingsAndFlush: async (u) => {
        writes.push(u.remoteAccessEnabled === true)
        events.push(`flag:${u.remoteAccessEnabled === true}`)
        enabled = u.remoteAccessEnabled === true
      }
    }),
    grants: {
      list: () => devices,
      revoke: (deviceId) => {
        if (opts.failRevoke?.includes(deviceId)) {
          return false
        }
        revoked.push(deviceId)
        events.push(`revoke:${deviceId}`)
        devices = devices.filter((d) => d.deviceId !== deviceId)
        return true
      }
    },
    log: () => {}
  })
  const reset = async () => {
    events.push('reset')
    enrollment = { ...enrollment, enrolled: false }
    return { ok: true as const }
  }
  return {
    control,
    writes,
    revoked,
    events,
    reset,
    setEnrollment: (next: Partial<SecondFactorEnrollmentStatus>) => {
      enrollment = { ...enrollment, ...next }
    },
    remaining: () => devices.map((d) => d.deviceId)
  }
}

describe('RemoteAccessControl', () => {
  it('refuses to turn on without a confirmed enrollment, and writes nothing', async () => {
    const { control, writes } = setup({ enrollment: { enrolled: false } })
    expect(await control.enable()).toEqual({ ok: false, reason: 'not-enrolled' })
    const unreadable = setup({ enrollment: { storage: 'unreadable' } })
    expect(await unreadable.control.enable()).toEqual({ ok: false, reason: 'storage-not-ready' })
    const offMac = setup({ enrollment: { supported: false } })
    expect(await offMac.control.enable()).toEqual({ ok: false, reason: 'platform-unsupported' })
    expect([...writes, ...unreadable.writes, ...offMac.writes]).toEqual([])
    expect(control.mayMintAccessLink()).toBe(false)
  })

  it('refuses to turn on while the dev switch is off', async () => {
    const { control, writes } = setup({ testSwitch: false })
    expect(await control.enable()).toEqual({ ok: false, reason: 'test-switch-off' })
    expect(writes).toEqual([])
    expect(control.mayMintAccessLink()).toBe(false)
  })

  it('turns on when every gate passes', async () => {
    const { control, writes } = setup({})
    expect(await control.enable()).toEqual({ ok: true })
    expect(writes).toEqual([true])
    expect(control.mayMintAccessLink()).toBe(true)
  })

  it('turning off revokes only relay-paired grants and keeps the direct one', async () => {
    const { control, writes, revoked, remaining } = setup({
      enabled: true,
      devices: [
        { deviceId: 'direct-desktop', scope: 'runtime' },
        { deviceId: 'relay-desktop', scope: 'runtime', relayBinding: BINDING },
        { deviceId: 'relay-phone', scope: 'mobile', relayBinding: BINDING }
      ]
    })
    expect(await control.disable()).toEqual({ ok: true, revoked: 1 })
    expect(revoked).toEqual(['relay-desktop'])
    expect(remaining()).toEqual(['direct-desktop', 'relay-phone'])
    expect(writes).toEqual([false])
    expect(control.mayMintAccessLink()).toBe(false)
  })

  it('a failed revoke leaves remote access on so the owner can retry', async () => {
    const { control, writes } = setup({
      enabled: true,
      devices: [{ deviceId: 'relay-desktop', scope: 'runtime', relayBinding: BINDING }],
      failRevoke: ['relay-desktop']
    })
    expect(await control.disable()).toEqual({ ok: false, reason: 'revoke-failed', failed: 1 })
    expect(writes).toEqual([])
    expect((await control.status()).enabled).toBe(true)
    expect(control.mayMintAccessLink()).toBe(true)
  })

  it('after a reset made with the flag on, a mint is refused and no link comes back', async () => {
    const { control, reset } = setup({ enabled: true })
    expect((await mintThrough(control)).minted).toBe(true)
    expect(await control.resetEnrollment(reset)).toEqual({ ok: true })
    const { result, minted } = await mintThrough(control)
    expect(minted).toBe(false)
    expect(result).toBe(OFFER)
    expect('relayAccessLink' in result).toBe(false)
  })

  it('with the flag on, a mint is refused when the enrollment is not current at mint time', async () => {
    const { control, setEnrollment } = setup({ enabled: true })
    setEnrollment({ storage: 'unreadable' })
    const unreadable = await mintThrough(control)
    expect(unreadable.minted).toBe(false)
    expect(unreadable.result).toBe(OFFER)
    setEnrollment({ storage: 'ready', enrolled: false })
    const notEnrolled = await mintThrough(control)
    expect(notEnrolled.minted).toBe(false)
    expect(notEnrolled.result).toBe(OFFER)
  })

  it('a reset turns the flag off first, revokes only relay-paired grants, then resets', async () => {
    const { control, reset, events, remaining } = setup({
      enabled: true,
      devices: [
        { deviceId: 'direct-desktop', scope: 'runtime' },
        { deviceId: 'relay-desktop', scope: 'runtime', relayBinding: BINDING }
      ]
    })
    expect(await control.resetEnrollment(reset)).toEqual({ ok: true })
    expect(events).toEqual(['flag:false', 'revoke:relay-desktop', 'reset'])
    expect(remaining()).toEqual(['direct-desktop'])
    expect((await control.status()).enabled).toBe(false)
  })

  it('a reset whose revoke fails keeps the flag off and reports it', async () => {
    const { control, reset, events } = setup({
      enabled: true,
      devices: [{ deviceId: 'relay-desktop', scope: 'runtime', relayBinding: BINDING }],
      failRevoke: ['relay-desktop']
    })
    expect(await control.resetEnrollment(reset)).toEqual({
      ok: false,
      reason: 'revoke-failed',
      failed: 1
    })
    expect(events).toEqual(['flag:false', 'reset'])
    expect((await control.status()).enabled).toBe(false)
  })

  it('a reset with the flag off only resets', async () => {
    const { control, reset, events } = setup({
      devices: [{ deviceId: 'relay-desktop', scope: 'runtime', relayBinding: BINDING }]
    })
    expect(await control.resetEnrollment(reset)).toEqual({ ok: true })
    expect(events).toEqual(['reset'])
  })
})
