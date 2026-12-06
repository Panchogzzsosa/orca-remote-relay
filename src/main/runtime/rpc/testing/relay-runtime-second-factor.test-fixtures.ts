// The second factor a relay host enrolls, so its desktop verifies before the host pushes the
// desktop's resume credential (D4).
import { vi } from 'vitest'
import { SECOND_FACTOR_VERIFY_METHOD } from '../../../../shared/remote-runtime/pairing/second-factor-verify-contract'
import type { RemoteRuntimeSharedControlConnection } from '../../../../shared/remote-runtime/control/remote-runtime-shared-control-connection'
import type { EnrollmentRecord } from '../server/pairing/second-factor/second-factor-enrollment-store'
import { secondFactorEnrollment } from '../server/pairing/second-factor/second-factor-verifier'
import { totpCodeAt } from '../server/pairing/second-factor/totp-code'

// RFC 6238's SHA-1 seed, "12345678901234567890", in base32.
const SEED_BASE32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
const SEED = Buffer.from('12345678901234567890', 'ascii')

/** Enrolls this host's second factor in memory, detached again by `cleanups`. */
export function enrollRelaySecondFactor(cleanups: (() => Promise<void> | void)[]): void {
  let enrollment: EnrollmentRecord | null = {
    seedBase32: SEED_BASE32,
    backupCodeHashes: [],
    lockout: { consecutiveFailures: 0, lockedUntilMs: null },
    verifiedDevices: {}
  }
  secondFactorEnrollment.attachStore({
    load: async () => structuredClone(enrollment),
    save: async (next) => void (enrollment = structuredClone(next)),
    clear: async () => void (enrollment = null)
  })
  cleanups.push(() => secondFactorEnrollment.attachStore(null))
}

/** The desktop enters the authenticator's current code, as its owner would at the prompt. */
export function verifyRelaySecondFactor(link: RemoteRuntimeSharedControlConnection) {
  return link.request(
    SECOND_FACTOR_VERIFY_METHOD,
    { code: totpCodeAt(SEED, Date.now() / 1000) },
    15_000
  )
}

/** Verifies, then waits until `kept` sees the resume credential the host pushed. */
export async function verifyAndKeepRelayCredential(
  link: RemoteRuntimeSharedControlConnection,
  kept: () => boolean
): Promise<void> {
  const verified = await verifyRelaySecondFactor(link)
  const result: unknown = verified.ok ? verified.result : null
  if (typeof result !== 'object' || result === null || !('ok' in result) || result.ok !== true) {
    throw new Error('second factor not verified')
  }
  await vi.waitFor(
    () => {
      if (!kept()) {
        throw new Error('no resume credential yet')
      }
    },
    { timeout: 15_000 }
  )
}
