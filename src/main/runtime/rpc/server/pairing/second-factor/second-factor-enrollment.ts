import { randomBytes as cryptoRandomBytes } from 'node:crypto'
import type {
  SecondFactorConfirmResult,
  SecondFactorEnrollmentStatus,
  SecondFactorEnrollResult,
  SecondFactorResetResult
} from '../../../../../../shared/remote-runtime/pairing/second-factor-enrollment-contract'
import { mintBackupCodes } from './backup-codes'
import { encodeBase32 } from './base32-codec'
import type { RelayConnectionRegistry } from './relay-connection-registry'
import type { EnrollmentRecord } from './second-factor-enrollment-store'
import type { SecondFactorEnrollmentSlot } from './second-factor-verifier'
import { isLocked, recordAttempt, type LockoutState } from './totp-attempt-lockout'
import { verifyTotpCode } from './totp-code'

const SEED_BYTES = 20
// R15-5: no account identifier goes into the QR.
const OTPAUTH_LABEL = 'Orca:remote-access'

function otpauthUri(seedBase32: string): string {
  return `otpauth://totp/${OTPAUTH_LABEL}?secret=${seedBase32}&issuer=Orca&algorithm=SHA1&digits=6&period=30`
}

type PendingSeed = { seed: Uint8Array; seedBase32: string }

export type SecondFactorEnrollmentDeps = {
  slot: Pick<
    SecondFactorEnrollmentSlot,
    'current' | 'isRevoked' | 'isUnreadable' | 'loadFromDisk' | 'install' | 'clear'
  >
  connections: Pick<RelayConnectionRegistry, 'closeAll'>
  /** False when the OS secret store cannot protect the seed; enroll and confirm then refuse. */
  isSecureStorageAvailable: () => boolean
  platform?: NodeJS.Platform
  randomBytes?: (length: number) => Uint8Array
  nowMs?: () => number
  log?: (line: string) => void
}

/** R15-3: the pending seed stays in memory until a code confirms it, so every stored record is confirmed. */
export class SecondFactorEnrollment {
  private pending: PendingSeed | null = null
  // Why: per process, not per seed, so neither reset nor a new enroll buys more guesses.
  private confirmLockout: LockoutState = { consecutiveFailures: 0, lockedUntilMs: null }
  private queue: Promise<unknown> = Promise.resolve()
  private readonly slot: SecondFactorEnrollmentDeps['slot']
  private readonly connections: SecondFactorEnrollmentDeps['connections']
  private readonly isSecureStorageAvailable: () => boolean
  // Why: v1 relies on the macOS Keychain; the Linux guard would accept a basic_text backend.
  private readonly supported: boolean
  private readonly randomBytes: (length: number) => Uint8Array
  private readonly nowMs: () => number
  private readonly log: (line: string) => void

  constructor(deps: SecondFactorEnrollmentDeps) {
    this.slot = deps.slot
    this.connections = deps.connections
    this.isSecureStorageAvailable = deps.isSecureStorageAvailable
    this.supported = (deps.platform ?? process.platform) === 'darwin'
    this.randomBytes = deps.randomBytes ?? cryptoRandomBytes
    this.nowMs = deps.nowMs ?? Date.now
    this.log = deps.log ?? ((line) => console.info(line))
  }

  status(): SecondFactorEnrollmentStatus {
    return {
      supported: this.supported,
      enrolled: this.slot.current() !== null,
      pendingEnrollment: this.pending !== null,
      resetPending: this.slot.isRevoked(),
      storage: !this.isSecureStorageAvailable()
        ? 'unavailable'
        : this.slot.isUnreadable()
          ? 'unreadable'
          : 'ready'
    }
  }

  enroll(): Promise<SecondFactorEnrollResult> {
    return this.enqueue(async () => {
      if (!this.supported) {
        this.log('[runtime] second-factor enroll refused (platform unsupported)')
        return { ok: false, reason: 'platform-unsupported' }
      }
      if (!this.isSecureStorageAvailable()) {
        this.log('[runtime] second-factor enroll refused (secure storage unavailable)')
        return { ok: false, reason: 'secure-storage-unavailable' }
      }
      if (this.slot.current() === null) {
        const loaded = await this.slot.loadFromDisk()
        if (loaded === 'unreadable') {
          this.log('[runtime] second-factor enroll refused (enrollment unreadable)')
          return { ok: false, reason: 'enrollment-unreadable' }
        }
      }
      if (this.slot.current() !== null) {
        this.log('[runtime] second-factor enroll refused (already enrolled)')
        return { ok: false, reason: 'already-enrolled' }
      }
      const seed = Uint8Array.from(this.randomBytes(SEED_BYTES))
      const seedBase32 = encodeBase32(seed)
      // Why: replacing the pending seed means the previous QR stops confirming at once.
      this.pending = { seed, seedBase32 }
      this.log('[runtime] second-factor enroll started')
      return { ok: true, otpauthUri: otpauthUri(seedBase32) }
    })
  }

  confirm(code: string): Promise<SecondFactorConfirmResult> {
    return this.enqueue(async () => {
      if (!this.supported) {
        this.log('[runtime] second-factor confirm refused (platform unsupported)')
        return { ok: false, reason: 'platform-unsupported' }
      }
      if (!this.isSecureStorageAvailable()) {
        this.log('[runtime] second-factor confirm refused (secure storage unavailable)')
        return { ok: false, reason: 'secure-storage-unavailable' }
      }
      const nowMs = this.nowMs()
      if (isLocked(this.confirmLockout, nowMs)) {
        this.log('[runtime] second-factor confirm refused (locked)')
        return { ok: false, reason: 'locked' }
      }
      const pending = this.pending
      if (!pending) {
        this.log('[runtime] second-factor confirm refused (no pending enrollment)')
        return { ok: false, reason: 'no-pending-enrollment' }
      }
      const totp = verifyTotpCode({
        seed: pending.seed,
        code,
        nowSeconds: Math.floor(nowMs / 1000),
        lastAcceptedStep: null
      })
      this.confirmLockout = recordAttempt(this.confirmLockout, { ok: totp.ok, nowMs })
      if (!totp.ok) {
        const nowLocked = isLocked(this.confirmLockout, nowMs)
        // Never log the code.
        this.log(`[runtime] second-factor confirm rejected${nowLocked ? ', now locked' : ''}`)
        return { ok: false, reason: nowLocked ? 'locked' : 'invalid-code' }
      }
      const backup = await mintBackupCodes(this.randomBytes)
      const record: EnrollmentRecord = {
        seedBase32: pending.seedBase32,
        backupCodeHashes: backup.hashes,
        lockout: { consecutiveFailures: 0, lockedUntilMs: null },
        verifiedDevices: {}
      }
      let installed: Awaited<ReturnType<SecondFactorEnrollmentDeps['slot']['install']>>
      try {
        installed = await this.slot.install(record)
      } catch {
        this.log('[runtime] second-factor confirm accepted but the enrollment was not saved')
        return { ok: false, reason: 'save-failed' }
      }
      if (installed !== 'installed') {
        this.log(`[runtime] second-factor confirm refused (${installed})`)
        if (installed === 'already-enrolled') {
          this.pending = null
          return { ok: false, reason: 'already-enrolled' }
        }
        return {
          ok: false,
          reason: installed === 'unreadable' ? 'enrollment-unreadable' : 'save-failed'
        }
      }
      this.pending = null
      this.log('[runtime] second-factor confirm accepted; enrollment saved')
      // Returned once and never kept: only the hashes are stored.
      return { ok: true, backupCodes: backup.plain }
    })
  }

  /** R15-4: clears disk and slot, closes every relay socket, drops the pending seed. Idempotent. */
  reset(): Promise<SecondFactorResetResult> {
    return this.enqueue(async () => {
      this.pending = null
      let cleared = true
      try {
        await this.slot.clear()
      } catch {
        cleared = false
      }
      // Why: the slot is already null, so every relay socket must re-verify against nothing.
      this.connections.closeAll('second-factor-expired')
      this.log(`[runtime] second-factor reset ${cleared ? 'done' : 'failed (file not removed)'}`)
      return cleared ? { ok: true } : { ok: false, reason: 'reset-failed' }
    })
  }

  private enqueue<T>(operation: () => Promise<T>): Promise<T> {
    // Why: confirm awaits backup-code hashing, so a racing enroll or reset must wait its turn.
    const result = this.queue.then(operation)
    this.queue = result.catch(() => undefined)
    return result
  }
}
