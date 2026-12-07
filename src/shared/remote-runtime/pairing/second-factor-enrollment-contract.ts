import { z } from 'zod'
import { lazyZodSchema } from '../../schema/lazy-zod-schema'

// Five wrong codes lock every relay device this long; the Linux prompt counts it down (R16-7).
export const LOCKOUT_MS = 15 * 60_000

// The Mac owner's second-factor enrollment, main process <-> renderer.
export const SECOND_FACTOR_ENROLLMENT_CHANNELS = {
  status: 'secondFactorEnrollment:status',
  enroll: 'secondFactorEnrollment:enroll',
  confirm: 'secondFactorEnrollment:confirm',
  reset: 'secondFactorEnrollment:reset'
} as const

export type SecondFactorEnrollmentStatus = {
  // v1 enrolls only on macOS; the renderer hides the section when false.
  supported: boolean
  enrolled: boolean
  pendingEnrollment: boolean
  // A reset whose file removal failed: the old record stays revoked in this process; retry reset.
  resetPending: boolean
  storage: 'ready' | 'unavailable' | 'unreadable'
}

export type SecondFactorEnrollResult =
  | { ok: true; otpauthUri: string }
  | {
      ok: false
      reason:
        | 'already-enrolled'
        | 'enrollment-unreadable'
        | 'secure-storage-unavailable'
        | 'platform-unsupported'
    }

export type SecondFactorConfirmResult =
  | { ok: true; backupCodes: string[] }
  | {
      ok: false
      reason:
        | 'invalid-code'
        | 'locked'
        | 'no-pending-enrollment'
        | 'already-enrolled'
        | 'enrollment-unreadable'
        | 'secure-storage-unavailable'
        | 'save-failed'
        | 'platform-unsupported'
    }

export type SecondFactorResetResult =
  | { ok: true }
  | { ok: false; reason: 'reset-failed' }
  // R15b1-9: the reset went through and remote access is off; retry the revoke with remoteAccess:disable.
  | { ok: false; reason: 'revoke-failed'; failed: number }

// The bound only stops oversized input; the code itself is checked against the pending seed.
export const SecondFactorConfirmRequestSchema = lazyZodSchema(() =>
  z.object({ code: z.string().max(64) }).strict()
)
