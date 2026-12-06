import { consumeBackupCode } from './backup-codes'
import type {
  EnrollmentRecord,
  SecondFactorEnrollmentStore
} from './second-factor-enrollment-store'
import { isLocked, recordAttempt } from './totp-attempt-lockout'
import { verifyTotpCode } from './totp-code'

export type EnrollmentRecordStore = Pick<SecondFactorEnrollmentStore, 'load' | 'save'>

export type SecondFactorVerifyResult =
  | { ok: true }
  | { ok: false; reason: 'invalid-code' | 'locked' | 'unavailable' }

const TOTP_SHAPE = /^\d{6}$/
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

function decodeBase32(value: string): Uint8Array {
  const clean = value.replace(/=+$/, '').toUpperCase()
  const bytes: number[] = []
  let bits = 0
  let buffer = 0
  for (const char of clean) {
    const index = BASE32_ALPHABET.indexOf(char)
    if (index === -1) {
      throw new Error('Second-factor seed is not base32')
    }
    buffer = (buffer << 5) | index
    bits += 5
    if (bits >= 8) {
      bits -= 8
      bytes.push((buffer >> bits) & 0xff)
    }
  }
  return Uint8Array.from(bytes)
}

/** The enrollment the gate reads synchronously, and the one queue every verify attempt runs through.
 *  The slot holds only what the store has saved, so it never runs ahead of disk. */
export class SecondFactorEnrollmentSlot {
  private record: EnrollmentRecord | null = null
  private store: EnrollmentRecordStore | null = null
  private queue: Promise<unknown> = Promise.resolve()
  private readonly nowMs: () => number
  private readonly log: (line: string) => void

  constructor(deps: { nowMs?: () => number; log?: (line: string) => void } = {}) {
    this.nowMs = deps.nowMs ?? Date.now
    this.log = deps.log ?? ((line) => console.info(line))
  }

  current(): EnrollmentRecord | null {
    return this.record
  }

  /** Task 15 attaches the production store. Attaching (or detaching) clears the slot: default-deny. */
  attachStore(store: EnrollmentRecordStore | null): void {
    this.store = store
    this.record = null
  }

  verify(deviceId: string, code: string): Promise<SecondFactorVerifyResult> {
    // Why: the store is async, so unserialized attempts could both accept one code or lose a failure.
    const attempt = this.queue.then(() => this.verifyNow(deviceId, code))
    this.queue = attempt.catch(() => undefined)
    return attempt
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
    let record: EnrollmentRecord | null
    try {
      record = await store.load()
    } catch {
      return answer({ ok: false, reason: 'unavailable' }, 'unavailable (enrollment unreadable)')
    }
    if (!record || store !== this.store) {
      return answer({ ok: false, reason: 'unavailable' }, 'unavailable (not enrolled)')
    }
    // Loaded from disk, so the slot may hold it without running ahead.
    this.record = record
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
      return answer({ ok: false, reason: 'unavailable' }, 'unavailable (verification error)')
    }

    const ok = acceptedStep !== null
    const lockout = recordAttempt(record.lockout, { ok, nowMs })
    const next: EnrollmentRecord =
      acceptedStep !== null
        ? {
            ...record,
            lockout,
            backupCodeHashes: remainingBackupHashes,
            verifiedDevices: {
              ...record.verifiedDevices,
              [deviceId]: { lastVerifiedMs: nowMs, lastAcceptedStep: acceptedStep }
            }
          }
        : { ...record, lockout }
    try {
      await store.save(next)
    } catch {
      return answer({ ok: false, reason: 'unavailable' }, `unavailable (${method} save failed)`)
    }
    if (store === this.store) {
      this.record = next
    }
    if (ok) {
      return answer({ ok: true }, `accepted (${method})`)
    }
    return isLocked(lockout, nowMs)
      ? answer({ ok: false, reason: 'locked' }, `rejected (${method}), now locked`)
      : answer({ ok: false, reason: 'invalid-code' }, `rejected (${method})`)
  }
}

/** This host's one enrollment. Nothing attaches a store until Task 15, so relay calls stay refused. */
export const secondFactorEnrollment = new SecondFactorEnrollmentSlot()
