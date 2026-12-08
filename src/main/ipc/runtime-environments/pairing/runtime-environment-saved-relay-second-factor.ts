import { getPreferredPairedRuntimeConnection } from '../../../../shared/remote-runtime/host-catalog/runtime-environments'
import { resolveEnvironment } from '../../../../shared/remote-runtime/host-store/runtime-environment-store'
import type { SavedRelaySecondFactorResult } from '../../../../shared/remote-runtime/pairing/relay-pairing-contract'
import { isRuntimeRelayEndpoint } from '../../../../shared/remote-runtime/pairing/runtime-relay-endpoint'
import { SECOND_FACTOR_VERIFY_METHOD } from '../../../../shared/remote-runtime/pairing/second-factor-verify-contract'
import { clearRelayDialHolds } from '../connections/runtime-environment-relay-link'
import { openSavedRelayVerifyLink } from '../connections/runtime-environment-relay-pairing-link'
import {
  holdForSecondFactor,
  releaseSecondFactorHold
} from '../connections/runtime-environment-second-factor-hold'
import { sendRemoteRuntimeRequestAbortable } from '../requests/runtime-environment-abortable-requests'
import { callOnLink, refusedAsLocked, verifyVerdict } from './runtime-environment-relay-pairing'

const DIRECT_VERIFY_TIMEOUT_MS = 15_000

const FAILED: SavedRelaySecondFactorResult = {
  ok: false,
  state: 'failed',
  message: 'Could not reach the other computer over Relay. Try again, or pair it again.'
}

/**
 * A saved relay server's code, sent on a fresh Relay dial with its saved token and resume
 * credential. A pass lifts the server's hold so its own link redials; the renderer reconnects.
 */
export async function verifySavedRelaySecondFactor(
  userDataPath: string,
  args: { selector: string; code: string }
): Promise<SavedRelaySecondFactorResult> {
  let environmentId: string
  let link: ReturnType<typeof openSavedRelayVerifyLink>
  let connection: ReturnType<typeof getPreferredPairedRuntimeConnection>
  try {
    const environment = await resolveEnvironment(userDataPath, args.selector)
    connection = getPreferredPairedRuntimeConnection(environment)
    environmentId = environment.id
    link = isRuntimeRelayEndpoint(connection.endpoint)
      ? openSavedRelayVerifyLink(environment.id, connection)
      : null
  } catch {
    return FAILED
  }
  try {
    // Why: the gate verifies the device, so a direct link carries the code as well as a Relay dial.
    const response = link
      ? await callOnLink<unknown>(link, SECOND_FACTOR_VERIFY_METHOD, { code: args.code })
      : await sendRemoteRuntimeRequestAbortable(
          connection,
          SECOND_FACTOR_VERIFY_METHOD,
          { code: args.code },
          DIRECT_VERIFY_TIMEOUT_MS
        )
    const verdict = refusedAsLocked(response)
      ? 'locked'
      : response.ok
        ? verifyVerdict(response.result)
        : null
    if (verdict === 'ok') {
      releaseSecondFactorHold(environmentId)
      clearRelayDialHolds(environmentId)
      return { ok: true }
    }
    if (verdict === 'locked') {
      holdForSecondFactor(environmentId, 'locked')
      return { ok: false, state: 'locked' }
    }
    return verdict === 'invalid-code' ? { ok: false, state: 'required', invalidCode: true } : FAILED
  } catch {
    return FAILED
  } finally {
    link?.close()
  }
}
