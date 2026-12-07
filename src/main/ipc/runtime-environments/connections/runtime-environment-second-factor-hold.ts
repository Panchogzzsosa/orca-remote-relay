import type { AuthenticatedRuntimeChannelOpener } from '../../../../shared/remote-runtime/control/remote-runtime-authenticated-channel'
import {
  isSecondFactorClosedError,
  isSecondFactorLockClose,
  secondFactorClosedError
} from '../../../../shared/remote-runtime/pairing/second-factor-close'
import type {
  RuntimeRpcFailure,
  RuntimeRpcResponse
} from '../../../../shared/remote-runtime/rpc/runtime-rpc-envelope'

export type SecondFactorHold = 'required' | 'locked'

// Saved relay servers that wait for the owner's code (R16-13): their link does not redial by
// itself, and their status answers with the hold until a verify passes.
const holds = new Map<string, SecondFactorHold>()

export function secondFactorHold(environmentId: string): SecondFactorHold | null {
  return holds.get(environmentId) ?? null
}

export function holdForSecondFactor(environmentId: string, hold: SecondFactorHold): void {
  holds.set(environmentId, hold)
}

export function releaseSecondFactorHold(environmentId: string): void {
  holds.delete(environmentId)
}

/** The gate's codes for a call it refused before verification, or during a lock. */
export function secondFactorHoldOfResponse(
  response: RuntimeRpcResponse<unknown>
): SecondFactorHold | null {
  if (response.ok) {
    return null
  }
  return response.error.code === 'second-factor-required'
    ? 'required'
    : response.error.code === 'locked'
      ? 'locked'
      : null
}

/** A refused call holds its server for a code. */
export function noteSecondFactorResponse(
  environmentId: string,
  response: RuntimeRpcResponse<unknown>
): void {
  const hold = secondFactorHoldOfResponse(response)
  if (hold) {
    holdForSecondFactor(environmentId, hold)
  }
}

/** What status answers for a held server, in the gate's own codes. */
export function secondFactorHoldResponse(environmentId: string): RuntimeRpcFailure | null {
  const hold = secondFactorHold(environmentId)
  if (!hold) {
    return null
  }
  return {
    id: '',
    ok: false,
    error:
      hold === 'locked'
        ? { code: 'locked', message: 'Remote access is locked after too many wrong codes.' }
        : {
            code: 'second-factor-required',
            message: 'Enter the code from your authenticator app to continue.'
          }
  }
}

/** A saved relay server's opener: a second-factor close holds it, and a held one does not dial. */
export function holdOnSecondFactor(
  environmentId: string,
  open: (clientCapabilities: readonly string[]) => AuthenticatedRuntimeChannelOpener
): (clientCapabilities: readonly string[]) => AuthenticatedRuntimeChannelOpener {
  return (clientCapabilities) => {
    const opener = open(clientCapabilities)
    return (events) => {
      const hold = secondFactorHold(environmentId)
      if (hold) {
        return {
          ok: false,
          error: secondFactorClosedError(hold === 'locked' ? 'locked' : 'second-factor-expired')
        }
      }
      return opener({
        ...events,
        onClosed: (error, cause, close) => {
          if (isSecondFactorClosedError(error)) {
            holdForSecondFactor(
              environmentId,
              isSecondFactorLockClose(error) ? 'locked' : 'required'
            )
          }
          events.onClosed(error, cause, close)
        }
      })
    }
  }
}
