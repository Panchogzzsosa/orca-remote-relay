import type { MobileRelayStatusDetail } from '../relay/mobile-relay-status'
import type { SecondFactorEnrollmentStatus } from './second-factor-enrollment-contract'

// "Allow remote access", main process <-> renderer. The access link itself comes from mobile:getRuntimePairingUrl.
export const REMOTE_ACCESS_CHANNELS = {
  status: 'remoteAccess:status',
  enable: 'remoteAccess:enable',
  disable: 'remoteAccess:disable'
} as const

export type RemoteAccessStatus = {
  // The dev switch (ORCA_TEST_RUNTIME_RELAY_PAIRING); the renderer hides the toggle when false.
  available: boolean
  supported: boolean
  enabled: boolean
  enrolled: boolean
  relay: MobileRelayStatusDetail
  storage: SecondFactorEnrollmentStatus['storage']
}

export type RemoteAccessEnableResult =
  | { ok: true }
  | {
      ok: false
      reason:
        | 'test-switch-off'
        | 'platform-unsupported'
        | 'storage-not-ready'
        | 'not-enrolled'
        | 'settings-unavailable'
        | 'save-failed'
    }

export type RemoteAccessDisableResult =
  | { ok: true; revoked: number }
  // revoke-failed leaves remote access on so the owner can retry.
  | { ok: false; reason: 'revoke-failed'; failed: number }
  | { ok: false; reason: 'settings-unavailable' | 'save-failed' }
