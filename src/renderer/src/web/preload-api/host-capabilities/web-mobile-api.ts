import type { PreloadApi } from '../../../../../preload/api-types'
import { noopUnsubscribe } from '../web-storage'

export function createWebMobileApi(): Partial<PreloadApi> {
  return {
    mobile: {
      listNetworkInterfaces: () => Promise.resolve({ interfaces: [] }),
      getPairingQR: () => Promise.resolve({ available: false }),
      getWindowsFirewallStatus: () => Promise.resolve({ supported: false }),
      repairWindowsFirewall: () => Promise.resolve({ ok: false, reason: 'unsupported' }),
      openWindowsNetworkSettings: () => Promise.resolve(false),
      getRuntimePairingUrl: () => Promise.resolve({ available: false }),
      listDevices: () => Promise.resolve({ devices: [] }),
      revokeDevice: () => Promise.resolve({ revoked: false }),
      listRuntimeAccessGrants: () => Promise.resolve({ grants: [] }),
      revokeRuntimeAccess: () => Promise.resolve({ revoked: false }),
      getRelayStatus: () => Promise.resolve({ status: 'offline' as const }),
      onRelayStatusChanged: () => noopUnsubscribe,
      onDevicesChanged: () => noopUnsubscribe,
      consumePendingUnpairedDeviceAuthFailure: () => Promise.resolve(false),
      onUnpairedDeviceAuthFailure: () => noopUnsubscribe,
      consumePendingPairingNotifications: () => Promise.resolve([]),
      onPairingNotification: () => noopUnsubscribe,
      // The browser client is never the Mac that owns remote access.
      remoteAccess: {
        status: () =>
          Promise.resolve({
            available: false,
            supported: false,
            enabled: false,
            enrolled: false,
            relay: { status: 'offline' as const },
            storage: 'unavailable' as const
          }),
        enable: () => Promise.resolve({ ok: false, reason: 'platform-unsupported' as const }),
        disable: () => Promise.resolve({ ok: false, reason: 'settings-unavailable' as const })
      },
      secondFactorEnrollment: {
        status: () =>
          Promise.resolve({
            supported: false,
            enrolled: false,
            pendingEnrollment: false,
            resetPending: false,
            storage: 'unavailable' as const
          }),
        enroll: () => Promise.resolve({ ok: false, reason: 'platform-unsupported' as const }),
        confirm: () => Promise.resolve({ ok: false, reason: 'platform-unsupported' as const }),
        reset: () => Promise.resolve({ ok: false, reason: 'reset-failed' as const })
      }
    }
  }
}
