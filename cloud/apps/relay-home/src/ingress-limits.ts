export const INGRESS_WINDOW_MS = 60_000
export const INGRESS_MAX_KEYS = 10_000
// Host data-leg upgrades per IP per minute (ruling R5b-8). The host dials one data leg
// per client connection from one address, so reconnect churn would exhaust the 30/min
// pre-auth budget; data legs get their own, larger limiter and stay rate-bounded.
export const DATA_LEG_MAX_PER_MINUTE = 300

export type IpLimiter = {
  // Records an attempt for this key and says whether it is within the limit.
  allow(key: string, nowMs: number): boolean
  size(): number
}

// A sliding 60 s window per key (an IP). Only allowed attempts are recorded, so each
// key holds at most maxPerMinute timestamps and a refused flood does not extend its
// own window. The key map is capped; at the cap the oldest-inserted key is evicted.
export function createIpLimiter(args: { maxPerMinute: number; maxKeys?: number }): IpLimiter {
  const maxKeys = args.maxKeys ?? INGRESS_MAX_KEYS
  const attempts = new Map<string, number[]>()
  return {
    allow(key, nowMs) {
      const cutoff = nowMs - INGRESS_WINDOW_MS
      let times = attempts.get(key)
      if (times) {
        // Timestamps are appended in order, so the stale ones are a prefix.
        let stale = 0
        while (stale < times.length && times[stale]! <= cutoff) stale += 1
        if (stale > 0) times.splice(0, stale)
      } else {
        if (attempts.size >= maxKeys) {
          const oldest = attempts.keys().next().value
          if (oldest !== undefined) attempts.delete(oldest)
        }
        times = []
        attempts.set(key, times)
      }
      if (times.length >= args.maxPerMinute) {
        return false
      }
      times.push(nowMs)
      return true
    },
    size() {
      return attempts.size
    }
  }
}
