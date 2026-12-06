import { z } from 'zod'
import { lazyZodSchema } from '../../schema/lazy-zod-schema'

// The only method a relay-paired runtime client may call before it proves a second factor.
export const SECOND_FACTOR_VERIFY_METHOD = 'secondFactor.verify' as const

// A six-digit TOTP code or a backup code (XXXX-XXXX); the bound only stops oversized input.
export const SecondFactorVerifyParamsSchema = lazyZodSchema(() =>
  z.object({ code: z.string().max(64) }).strict()
)
