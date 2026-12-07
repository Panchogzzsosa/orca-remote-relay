import { LOCKOUT_MS } from '../../../../../../shared/remote-runtime/pairing/second-factor-enrollment-contract'

export type LockoutState = { consecutiveFailures: number; lockedUntilMs: number | null }

export const MAX_CONSECUTIVE_FAILURES = 5

export function isLocked(state: LockoutState, nowMs: number): boolean {
  return state.lockedUntilMs !== null && nowMs < state.lockedUntilMs
}

export function recordAttempt(
  state: LockoutState,
  args: { ok: boolean; nowMs: number }
): LockoutState {
  // An attempt during a lock neither counts nor clears it.
  if (isLocked(state, args.nowMs)) {
    return state
  }
  const base: LockoutState =
    state.lockedUntilMs === null ? state : { consecutiveFailures: 0, lockedUntilMs: null }
  if (args.ok) {
    return { consecutiveFailures: 0, lockedUntilMs: null }
  }
  const consecutiveFailures = base.consecutiveFailures + 1
  return {
    consecutiveFailures,
    lockedUntilMs: consecutiveFailures >= MAX_CONSECUTIVE_FAILURES ? args.nowMs + LOCKOUT_MS : null
  }
}
