import { describe, expect, it } from 'vitest'
import { LOCKOUT_MS } from '../../../../../../shared/remote-runtime/pairing/second-factor-enrollment-contract'
import {
  MAX_CONSECUTIVE_FAILURES,
  isLocked,
  recordAttempt,
  type LockoutState
} from './totp-attempt-lockout'

const fresh: LockoutState = { consecutiveFailures: 0, lockedUntilMs: null }

function fail(state: LockoutState, nowMs: number, times: number): LockoutState {
  let next = state
  for (let i = 0; i < times; i++) {
    next = recordAttempt(next, { ok: false, nowMs })
  }
  return next
}

describe('totp attempt lockout', () => {
  it('locks on the fifth consecutive failure and not before', () => {
    const four = fail(fresh, 1_000, MAX_CONSECUTIVE_FAILURES - 1)
    expect(isLocked(four, 1_000)).toBe(false)
    const five = recordAttempt(four, { ok: false, nowMs: 1_000 })
    expect(isLocked(five, 1_000)).toBe(true)
    expect(five.lockedUntilMs).toBe(1_000 + LOCKOUT_MS)
  })

  it('unlocks exactly at the 15 minute boundary', () => {
    const locked = fail(fresh, 1_000, MAX_CONSECUTIVE_FAILURES)
    expect(isLocked(locked, 1_000 + LOCKOUT_MS - 1)).toBe(true)
    expect(isLocked(locked, 1_000 + LOCKOUT_MS)).toBe(false)
  })

  it('restarts the counter after an expired lock', () => {
    const locked = fail(fresh, 1_000, MAX_CONSECUTIVE_FAILURES)
    const after = recordAttempt(locked, { ok: false, nowMs: 1_000 + LOCKOUT_MS })
    expect(after).toEqual({ consecutiveFailures: 1, lockedUntilMs: null })
  })

  it('resets the counter on success', () => {
    const four = fail(fresh, 1_000, MAX_CONSECUTIVE_FAILURES - 1)
    const ok = recordAttempt(four, { ok: true, nowMs: 2_000 })
    expect(ok).toEqual(fresh)
    expect(isLocked(fail(ok, 3_000, MAX_CONSECUTIVE_FAILURES - 1), 3_000)).toBe(false)
  })

  it('ignores attempts made during a lock, even a correct code', () => {
    const locked = fail(fresh, 1_000, MAX_CONSECUTIVE_FAILURES)
    expect(recordAttempt(locked, { ok: true, nowMs: 2_000 })).toEqual(locked)
    expect(recordAttempt(locked, { ok: false, nowMs: 2_000 })).toEqual(locked)
  })
})
