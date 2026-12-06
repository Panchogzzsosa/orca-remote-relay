import { describe, expect, it } from 'vitest'
import { totpCodeAt, verifyTotpCode } from './totp-code'

const seed = new TextEncoder().encode('12345678901234567890')
// The RFC seed yields "012345" at this step.
const STEP_WITH_CODE_012345 = 50082404

describe('totpCodeAt', () => {
  it('matches the RFC 6238 SHA-1 vectors truncated to six digits', () => {
    expect(totpCodeAt(seed, 59)).toBe('287082')
    expect(totpCodeAt(seed, 1111111109)).toBe('081804')
    expect(totpCodeAt(seed, 1111111111)).toBe('050471')
    expect(totpCodeAt(seed, 1234567890)).toBe('005924')
    expect(totpCodeAt(seed, 2000000000)).toBe('279037')
    expect(totpCodeAt(seed, 20000000000)).toBe('353130')
  })
})

describe('verifyTotpCode', () => {
  it('accepts a code in the last second of its step and refuses it as a replay afterwards', () => {
    const n = 40000000
    const code = totpCodeAt(seed, n * 30)
    const nowSeconds = (n + 1) * 30 - 1

    expect(verifyTotpCode({ seed, code, nowSeconds, lastAcceptedStep: null })).toEqual({
      ok: true,
      step: n
    })
    expect(verifyTotpCode({ seed, code, nowSeconds, lastAcceptedStep: n })).toEqual({
      ok: false,
      reason: 'replay'
    })
  })

  it('trims the code and refuses anything that is not six digits', () => {
    const nowSeconds = STEP_WITH_CODE_012345 * 30

    expect(verifyTotpCode({ seed, code: ' 012345 ', nowSeconds, lastAcceptedStep: null })).toEqual({
      ok: true,
      step: STEP_WITH_CODE_012345
    })
    expect(verifyTotpCode({ seed, code: '12345', nowSeconds, lastAcceptedStep: null })).toEqual({
      ok: false,
      reason: 'format'
    })
  })

  it('reports clock skew for codes 2 to 10 steps away and mismatch beyond ten', () => {
    const current = 40000000
    const reasonAt = (distance: number): unknown =>
      verifyTotpCode({
        seed,
        code: totpCodeAt(seed, (current + distance) * 30),
        nowSeconds: current * 30,
        lastAcceptedStep: null
      })

    expect(reasonAt(2)).toEqual({ ok: false, reason: 'clock-skew' })
    expect(reasonAt(-5)).toEqual({ ok: false, reason: 'clock-skew' })
    expect(reasonAt(10)).toEqual({ ok: false, reason: 'clock-skew' })
    expect(reasonAt(-11)).toEqual({ ok: false, reason: 'mismatch' })
  })

  it('reports replay for a used step outside the drift window', () => {
    const current = 40000000

    expect(
      verifyTotpCode({
        seed,
        code: totpCodeAt(seed, (current - 3) * 30),
        nowSeconds: current * 30,
        lastAcceptedStep: current - 3
      })
    ).toEqual({ ok: false, reason: 'replay' })
  })

  it('refuses a clock that is not finite or is negative', () => {
    const code = totpCodeAt(seed, 0)

    for (const nowSeconds of [Number.NaN, -1]) {
      expect(verifyTotpCode({ seed, code, nowSeconds, lastAcceptedStep: null })).toEqual({
        ok: false,
        reason: 'mismatch'
      })
    }
  })
})
