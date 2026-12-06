import { defineMethod } from '../../core'
import {
  SECOND_FACTOR_VERIFY_METHOD,
  SecondFactorVerifyParamsSchema
} from '../../../../../shared/remote-runtime/pairing/second-factor-verify-contract'
import { secondFactorEnrollment } from '../../server/pairing/second-factor/second-factor-verifier'

export const SECOND_FACTOR_METHODS = [
  defineMethod({
    name: SECOND_FACTOR_VERIFY_METHOD,
    // A device proves its own second factor; it changes nothing but its own verification.
    permission: 'device-self',
    share: 'not-shared',
    params: SecondFactorVerifyParamsSchema,
    handler: async ({ code }, ctx) => {
      if (!ctx.pairedDeviceId) {
        throw new Error('second_factor_device_unknown')
      }
      const result = await secondFactorEnrollment.verify(ctx.pairedDeviceId, code)
      if (result.ok) {
        ctx.pairing?.afterSecondFactorVerified?.()
      }
      return result
    }
  })
]
