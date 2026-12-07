import {
  RemoteRuntimeClientError,
  type RemoteRuntimePairingStage
} from '../remote-runtime-client-error'
import { formatRemoteRuntimeCloseMessage } from '../remote-runtime-client-handshake'

// The host closes a relay-paired socket with 4001 and one of these reasons (D7). The same code
// also means "unsupported hello", so the reason is read before any 4001 handling.
const SECOND_FACTOR_CLOSE_CODE = 4001
const SECOND_FACTOR_CLOSE_ERRORS = {
  locked: 'second_factor_locked',
  'second-factor-expired': 'second_factor_expired'
} as const

export type SecondFactorCloseReason = keyof typeof SECOND_FACTOR_CLOSE_ERRORS

function isSecondFactorCloseReason(text: string): text is SecondFactorCloseReason {
  return Object.hasOwn(SECOND_FACTOR_CLOSE_ERRORS, text)
}

/** Close reasons are free text: only an exact known reason on 4001 counts. */
export function secondFactorCloseReason(
  code: number,
  reason: string | { toString(): string }
): SecondFactorCloseReason | null {
  const text = typeof reason === 'string' ? reason : reason.toString()
  return code === SECOND_FACTOR_CLOSE_CODE && isSecondFactorCloseReason(text) ? text : null
}

export function secondFactorClosedError(reason: SecondFactorCloseReason): RemoteRuntimeClientError {
  return new RemoteRuntimeClientError(
    SECOND_FACTOR_CLOSE_ERRORS[reason],
    reason === 'locked'
      ? 'Remote access is locked after too many wrong codes.'
      : 'Enter a new code from your authenticator app to keep using this server.',
    { closeCode: SECOND_FACTOR_CLOSE_CODE }
  )
}

/** The client waits for a new code instead of redialing on its own. */
export function isSecondFactorClosedError(error: unknown): boolean {
  return (
    error instanceof RemoteRuntimeClientError &&
    Object.values(SECOND_FACTOR_CLOSE_ERRORS).some((code) => code === error.code)
  )
}

export function isSecondFactorLockClose(error: unknown): boolean {
  return (
    error instanceof RemoteRuntimeClientError && error.code === SECOND_FACTOR_CLOSE_ERRORS.locked
  )
}

/** A direct socket's close before it settled, as the error its caller sees. */
export function remoteRuntimeSocketCloseError(
  code: number,
  reason: Buffer,
  details: { pairingStage?: RemoteRuntimePairingStage; closeCode?: number } = {}
): RemoteRuntimeClientError {
  const secondFactor = secondFactorCloseReason(code, reason)
  return secondFactor
    ? secondFactorClosedError(secondFactor)
    : new RemoteRuntimeClientError(
        'remote_runtime_unavailable',
        formatRemoteRuntimeCloseMessage(code, reason),
        details
      )
}
