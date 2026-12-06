import { describe, expect, it } from 'vitest'
import type { SecondFactorEnrollmentStatus } from '../../../../../shared/remote-runtime/pairing/second-factor-enrollment-contract'
import { RemoteAccessControl, type RemoteAccessDevice } from './remote-access-control'

const ENROLLED: SecondFactorEnrollmentStatus = {
  supported: true,
  enrolled: true,
  pendingEnrollment: false,
  resetPending: false,
  storage: 'ready'
}
const BINDING = { relayHostId: 'H'.repeat(16), relayDeviceId: 'x', ownerIdentityKey: 'owner' }

function setup(opts: {
  enabled?: boolean
  testSwitch?: boolean
  enrollment?: Partial<SecondFactorEnrollmentStatus>
  devices?: RemoteAccessDevice[]
  failRevoke?: string[]
}) {
  let enabled = opts.enabled ?? false
  const writes: boolean[] = []
  let devices = [...(opts.devices ?? [])]
  const revoked: string[] = []
  const control = new RemoteAccessControl({
    enrollmentStatus: async () => ({ ...ENROLLED, ...opts.enrollment }),
    testSwitchOn: () => opts.testSwitch ?? true,
    relayStatus: () => ({ status: 'registered' }),
    settings: () => ({
      getSettings: () => ({ remoteAccessEnabled: enabled }),
      updateSettingsAndFlush: async (u) => {
        writes.push(u.remoteAccessEnabled === true)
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
        devices = devices.filter((d) => d.deviceId !== deviceId)
        return true
      }
    },
    log: () => {}
  })
  return { control, writes, revoked, remaining: () => devices.map((d) => d.deviceId) }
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
})
