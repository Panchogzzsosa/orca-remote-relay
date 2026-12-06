import { consumeBackupCode } from './backup-codes'
import { decodeBase32 } from './base32-codec'
import { RelayConnectionRegistry } from './relay-connection-registry'
import type {
  EnrollmentRecord,
  SecondFactorEnrollmentStore
} from './second-factor-enrollment-store'
import { isLocked, recordAttempt } from './totp-attempt-lockout'
import { verifyTotpCode } from './totp-code'

export type EnrollmentRecordStore = Pick<SecondFactorEnrollmentStore, 'load' | 'save' | 'clear'>

export type SlotLoadResult = 'enrolled' | 'not-enrolled' | 'unreadable' | 'unavailable' | 'revoked'
export type SlotInstallResult = 'installed' | 'already-enrolled' | 'unreadable' | 'unavailable'

export type SecondFactorVerifyResult =
  | { ok: true }
  | { ok: false; reason: 'invalid-code' | 'locked' | 'unavailable' }

const TOTP_SHAPE = /^\d{6}$/
/** The enrollment the gate reads synchronously, and the one queue every verify attempt runs through.
 *  The slot is filled from disk or a saved success; only a failure count may be ahead of disk. */
export class SecondFactorEnrollmentSlot {
  private record: EnrollmentRecord | null = null
  private store: EnrollmentRecordStore | null = null
  // Why: a reset whose file removal failed must not let a lazy load bring the old record back.
  private revoked = false
  private unreadable = false
  private queue: Promise<unknown> = Promise.resolve()
  private readonly nowMs: () => number
  private readonly log: (line: string) => void
  private readonly connections: RelayConnectionRegistry | undefined

  constructor(
    deps: {
      nowMs?: () => number
      log?: (line: string) => void
      connections?: RelayConnectionRegistry
    } = {}
  ) {
    this.nowMs = deps.nowMs ?? Date.now
    this.log = deps.log ?? ((line) => console.info(line))
    this.connections = deps.connections
  }

  current(): EnrollmentRecord | null {
    return this.record
  }

  /** True after a reset whose file removal failed, until a new record is installed. */
  isRevoked(): boolean {
    return this.revoked
  }

  /** True when the last read of the record file failed to decrypt or parse. */
  isUnreadable(): boolean {
    return this.unreadable
  }

  /** Desktop startup attaches the production store. Attaching (or detaching) clears the slot: default-deny. */
  attachStore(store: EnrollmentRecordStore | null): void {
    this.store = store
    this.record = null
    this.revoked = false
    this.unreadable = false
  }

  verify(deviceId: string, code: string): Promise<SecondFactorVerifyResult> {
    // Why: the store is async, so unserialized attempts could both accept one code or lose a failure.
    return this.enqueue(() => this.verifyNow(deviceId, code))
  }

  /** Startup (R15-11): fills the slot from disk. An unreadable file leaves it null, default deny. */
  loadFromDisk(): Promise<SlotLoadResult> {
    return this.enqueue(async () => {
      const store = this.store
      if (!store) {
        return 'unavailable'
      }
      if (this.revoked) {
        return 'revoked'
      }
      try {
        const record = await store.load()
        if (store === this.store) {
          this.record = record
          this.unreadable = false
          if (record) {
            this.connections?.armMissingExpiries()
          }
        }
        return record ? 'enrolled' : 'not-enrolled'
      } catch {
        if (store === this.store) {
          this.unreadable = true
        }
        // Never log the record or the file's contents.
        this.log('[runtime] second-factor enrollment unreadable; remote access stays refused')
        return 'unreadable'
      }
    })
  }

  /** Saves a newly confirmed enrollment, then sets the slot (R10-8). Never replaces one on disk. */
  install(record: EnrollmentRecord): Promise<SlotInstallResult> {
    return this.enqueue(async () => {
      const store = this.store
      if (!store) {
        return 'unavailable'
      }
      let existing = this.record
      // Why: a revoked record still on disk is one the owner already reset, so it may be replaced.
      if (!existing && !this.revoked) {
        try {
          existing = await store.load()
        } catch {
          // Why: overwriting an unreadable file would destroy the only copy of a seed; reset first.
          return 'unreadable'
        }
      }
      if (existing) {
        return 'already-enrolled'
      }
      await store.save(record)
      if (store === this.store) {
        this.record = record
        this.revoked = false
        this.unreadable = false
      }
      return 'installed'
    })
  }

  /** Removes the enrollment from disk and the slot. Throws when the file could not be removed. */
  clear(): Promise<void> {
    return this.enqueue(async () => {
      this.revoked = true
      // Why: an empty slot only denies, so it may run ahead of disk here.
      this.record = null
      const store = this.store
      if (!store) {
        throw new Error('No second-factor enrollment store to clear')
      }
      await store.clear()
      if (store === this.store) {
        // The file is gone, so a lazy load finds nothing.
        this.revoked = false
        this.unreadable = false
      }
    })
  }

  private enqueue<T>(operation: () => Promise<T>): Promise<T> {
    const result = this.queue.then(operation)
    this.queue = result.catch(() => undefined)
    return result
  }

  /** D7: the lock is per enrollment, so every relay connection closes, after this reply is sent. */
  private closeRelayConnectionsAfterReply(): void {
    const connections = this.connections
    if (connections) {
      setImmediate(() => connections.closeAll('locked'))
    }
  }

  private async verifyNow(deviceId: string, code: string): Promise<SecondFactorVerifyResult> {
    const store = this.store
    const answer = (
      result: SecondFactorVerifyResult,
      outcome: string
    ): SecondFactorVerifyResult => {
      // Never log the code, a backup code, the seed or the record.
      this.log(`[runtime] second-factor verify ${outcome} for device ${deviceId}`)
      return result
    }
    if (!store) {
      return answer({ ok: false, reason: 'unavailable' }, 'unavailable (no enrollment store)')
    }
    let record = this.record
    if (!record && this.revoked) {
      return answer({ ok: false, reason: 'unavailable' }, 'unavailable (enrollment reset)')
    }
    if (!record) {
      try {
        record = await store.load()
      } catch {
        if (store === this.store) {
          this.unreadable = true
        }
        return answer({ ok: false, reason: 'unavailable' }, 'unavailable (enrollment unreadable)')
      }
      if (store === this.store) {
        this.unreadable = false
      }
      if (!record || store !== this.store) {
        return answer({ ok: false, reason: 'unavailable' }, 'unavailable (not enrolled)')
      }
      // Read from disk, so the slot may hold it without running ahead.
      this.record = record
      this.connections?.armMissingExpiries()
      // D7: sockets that authenticated before a lock recorded on disk close as the lock does.
      if (isLocked(record.lockout, this.nowMs())) {
        this.closeRelayConnectionsAfterReply()
      }
    }
    const nowMs = this.nowMs()
    if (isLocked(record.lockout, nowMs)) {
      return answer({ ok: false, reason: 'locked' }, 'refused (locked)')
    }

    const prior = Object.hasOwn(record.verifiedDevices, deviceId)
      ? record.verifiedDevices[deviceId]
      : undefined
    let acceptedStep: number | null = null
    let remainingBackupHashes = record.backupCodeHashes
    // Route by shape: six digits is TOTP, anything else is a backup code.
    const method = TOTP_SHAPE.test(code.trim()) ? 'totp' : 'backup'
    try {
      if (method === 'totp') {
        const totp = verifyTotpCode({
          seed: decodeBase32(record.seedBase32),
          code,
          nowSeconds: Math.floor(nowMs / 1000),
          lastAcceptedStep: prior?.lastAcceptedStep ?? null
        })
        acceptedStep = totp.ok ? totp.step : null
      } else {
        const remaining = await consumeBackupCode(record.backupCodeHashes, code)
        if (remaining) {
          remainingBackupHashes = remaining
          // Why: verified TOTP steps are never negative, so -1 replays nothing and blocks nothing.
          acceptedStep = prior?.lastAcceptedStep ?? -1
        }
      }
    } catch {
      // Why: anything that does not accept the code counts as a failure, or a throw skips the lockout.
      acceptedStep = null
    }

    const lockout = recordAttempt(record.lockout, { ok: acceptedStep !== null, nowMs })
    if (acceptedStep === null) {
      // Why: the count lives in memory even when disk refuses it, so save failures buy no guesses.
      const failed = { ...record, lockout }
      if (store === this.store) {
        this.record = failed
      }
      const nowLocked = isLocked(lockout, nowMs)
      const outcome = nowLocked ? `rejected (${method}), now locked` : `rejected (${method})`
      try {
        await store.save(failed)
      } catch {
        this.log(`[runtime] second-factor verify failure not saved for device ${deviceId}`)
      }
      if (nowLocked) {
        this.closeRelayConnectionsAfterReply()
      }
      return nowLocked
        ? answer({ ok: false, reason: 'locked' }, outcome)
        : answer({ ok: false, reason: 'invalid-code' }, outcome)
    }
    const next: EnrollmentRecord = {
      ...record,
      lockout,
      backupCodeHashes: remainingBackupHashes,
      verifiedDevices: {
        ...record.verifiedDevices,
        [deviceId]: { lastVerifiedMs: nowMs, lastAcceptedStep: acceptedStep }
      }
    }
    try {
      await store.save(next)
    } catch {
      return answer({ ok: false, reason: 'unavailable' }, `unavailable (${method} save failed)`)
    }
    if (store === this.store) {
      this.record = next
    }
    this.connections?.noteVerified(deviceId)
    return answer({ ok: true }, `accepted (${method})`)
  }
}

/** This host's open relay connections, closed on lock or expiry of this host's enrollment (D7). */
export const relayConnections = new RelayConnectionRegistry({
  readLastVerifiedMs: (deviceId) => {
    const verifiedDevices = secondFactorEnrollment.current()?.verifiedDevices
    return verifiedDevices && Object.hasOwn(verifiedDevices, deviceId)
      ? verifiedDevices[deviceId].lastVerifiedMs
      : undefined
  }
})

/** This host's one enrollment. Until a store is attached and loaded, relay calls stay refused. */
export const secondFactorEnrollment = new SecondFactorEnrollmentSlot({
  connections: relayConnections
})
