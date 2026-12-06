import { RELAY_ADMISSION_BUDGETS } from '@orca-cloud/relay-contract/admission-budgets'
import { describe, expect, it } from 'vitest'
import { createIpLimiter, INGRESS_WINDOW_MS } from './ingress-limits.js'

const MAX = RELAY_ADMISSION_BUDGETS.maxPreAuthAttemptsPerSourcePerMinute

describe('createIpLimiter', () => {
  it('uses the contract budget of 30 per minute and a 60 s window', () => {
    expect(MAX).toBe(30)
    expect(INGRESS_WINDOW_MS).toBe(60_000)
  })

  it('allows 30 attempts from one IP in a minute, refuses the 31st, and still allows another IP', () => {
    const limiter = createIpLimiter({ maxPerMinute: MAX })
    const t0 = 1_000_000
    for (let i = 0; i < MAX; i++) {
      expect(limiter.allow('203.0.113.1', t0 + i)).toBe(true)
    }
    expect(limiter.allow('203.0.113.1', t0 + MAX)).toBe(false)
    expect(limiter.allow('203.0.113.2', t0 + MAX)).toBe(true)
  })

  it('allows the IP again once its attempts are older than 60 s', () => {
    const limiter = createIpLimiter({ maxPerMinute: MAX })
    const t0 = 5_000_000
    for (let i = 0; i < MAX; i++) limiter.allow('198.51.100.7', t0)
    expect(limiter.allow('198.51.100.7', t0 + INGRESS_WINDOW_MS - 1)).toBe(false)
    expect(limiter.allow('198.51.100.7', t0 + INGRESS_WINDOW_MS)).toBe(true)
  })

  it('slides: refused attempts do not extend the window', () => {
    const limiter = createIpLimiter({ maxPerMinute: 2 })
    expect(limiter.allow('a', 0)).toBe(true)
    expect(limiter.allow('a', 30_000)).toBe(true)
    expect(limiter.allow('a', 59_999)).toBe(false)
    // The first attempt aged out; the second is still inside the window.
    expect(limiter.allow('a', 60_000)).toBe(true)
    expect(limiter.allow('a', 60_001)).toBe(false)
  })

  it('never holds more keys than the cap and evicts the oldest first', () => {
    const limiter = createIpLimiter({ maxPerMinute: 1, maxKeys: 100 })
    for (let i = 0; i < 1_000; i++) {
      limiter.allow(`10.0.${Math.floor(i / 256)}.${i % 256}`, 0)
      expect(limiter.size()).toBeLessThanOrEqual(100)
    }
    expect(limiter.size()).toBe(100)
    // The first key was evicted, so it is allowed again; the newest is still counted.
    expect(limiter.allow('10.0.0.0', 1)).toBe(true)
    expect(limiter.allow('10.0.3.231', 1)).toBe(false)
  })

  it('defaults the cap to 10,000 keys', () => {
    const limiter = createIpLimiter({ maxPerMinute: 1 })
    for (let i = 0; i < 10_050; i++) limiter.allow(`k${i}`, 0)
    expect(limiter.size()).toBe(10_000)
  })
})
