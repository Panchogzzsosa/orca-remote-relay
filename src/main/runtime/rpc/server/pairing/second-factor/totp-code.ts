import { createHmac, timingSafeEqual } from 'node:crypto'

const STEP_SECONDS = 30
const DIGITS = 6
const ACCEPTED_DRIFT_STEPS = 1
const CLOCK_SKEW_MAX_STEPS = 10
const CODE_PATTERN = /^\d{6}$/

export type TotpVerification =
  | { ok: true; step: number }
  | { ok: false; reason: 'format' | 'mismatch' | 'replay' | 'clock-skew' }

function codeForStep(seed: Uint8Array, step: number): string {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(step))
  const hmac = createHmac('sha1', seed).update(counter).digest()
  // RFC 4226 dynamic truncation.
  const offset = hmac.readUInt8(hmac.length - 1) & 0x0f
  const binary = hmac.readUInt32BE(offset) & 0x7fffffff
  return String(binary % 10 ** DIGITS).padStart(DIGITS, '0')
}

function stepMatches(seed: Uint8Array, step: number, candidate: Buffer): boolean {
  if (step < 0) {
    return false
  }
  return timingSafeEqual(Buffer.from(codeForStep(seed, step), 'ascii'), candidate)
}

export function totpCodeAt(seed: Uint8Array, unixSeconds: number): string {
  return codeForStep(seed, Math.floor(unixSeconds / STEP_SECONDS))
}

export function verifyTotpCode(args: {
  seed: Uint8Array
  code: string
  nowSeconds: number
  lastAcceptedStep: number | null
}): TotpVerification {
  if (!Number.isFinite(args.nowSeconds) || args.nowSeconds < 0) {
    return { ok: false, reason: 'mismatch' }
  }
  const code = args.code.trim()
  if (!CODE_PATTERN.test(code)) {
    return { ok: false, reason: 'format' }
  }
  const candidate = Buffer.from(code, 'ascii')
  const current = Math.floor(args.nowSeconds / STEP_SECONDS)

  let accepted: number | null = null
  let replayed = false
  for (let offset = -ACCEPTED_DRIFT_STEPS; offset <= ACCEPTED_DRIFT_STEPS; offset++) {
    const step = current + offset
    if (!stepMatches(args.seed, step, candidate)) {
      continue
    }
    if (args.lastAcceptedStep !== null && step <= args.lastAcceptedStep) {
      replayed = true
    } else if (accepted === null) {
      accepted = step
    }
  }
  if (accepted !== null) {
    return { ok: true, step: accepted }
  }
  if (replayed) {
    return { ok: false, reason: 'replay' }
  }

  for (let distance = ACCEPTED_DRIFT_STEPS + 1; distance <= CLOCK_SKEW_MAX_STEPS; distance++) {
    for (const step of [current - distance, current + distance]) {
      if (!stepMatches(args.seed, step, candidate)) {
        continue
      }
      if (args.lastAcceptedStep !== null && step <= args.lastAcceptedStep) {
        return { ok: false, reason: 'replay' }
      }
      return { ok: false, reason: 'clock-skew' }
    }
  }
  return { ok: false, reason: 'mismatch' }
}
