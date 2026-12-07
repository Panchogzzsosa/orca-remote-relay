import { randomUUID } from 'node:crypto'
import {
  clearRemoteRuntimeOneLink,
  setRemoteRuntimeOneLink,
  type RemoteRuntimeOneLink
} from '../../../../shared/remote-runtime/control/remote-runtime-one-link'
import type { PairingOffer } from '../../../../shared/remote-runtime/pairing/mobile-relay-pairing-offer'
import {
  encodePairingOffer,
  parsePairingCode
} from '../../../../shared/remote-runtime/pairing/pairing'
import {
  pairedRuntimeConnectionFromOffer,
  type PairedRuntimeConnection
} from '../../../../shared/remote-runtime/pairing/paired-runtime-connection'
import {
  RELAY_LINK_SPENT_ERROR_CODE,
  type RelayPairingCodeRequired,
  type RelayPairingResult
} from '../../../../shared/remote-runtime/pairing/relay-pairing-contract'
import {
  verifyRemotePairingRuntimeStatus,
  type RemotePairingFailure
} from '../../../../shared/remote-runtime/pairing/remote-pairing-verification'
import { exchangeRemotePairingTicket } from '../../../../shared/remote-runtime/pairing/remote-pairing-ticket-exchange'
import { isSecondFactorLockClose } from '../../../../shared/remote-runtime/pairing/second-factor-close'
import { SECOND_FACTOR_VERIFY_METHOD } from '../../../../shared/remote-runtime/pairing/second-factor-verify-contract'
import type { RuntimeRpcResponse } from '../../../../shared/remote-runtime/rpc/runtime-rpc-envelope'
import type { RuntimeStatus } from '../../../../shared/remote-runtime/session-graph/runtime-session-contracts'

const CALL_TIMEOUT_MS = 15_000

/** A Relay connection opened for one pairing attempt. */
export type RelayPairingLink = {
  link: RemoteRuntimeOneLink
  /** Gives the connection's Relay credential to the exchanged token, then closes it. False when
   *  the host pushed none in time: nothing is handed over, and nothing may be saved. */
  handOver: (exchanged: PairedRuntimeConnection) => Promise<boolean>
  /** Forgets the handed-over credential: its server was not saved (R16-18). */
  discardHandOver: () => void
  close: () => void
}

type RelayPairingDeps = {
  /** Dials the link's invite at its cell; the invite stays with the attempt, never saved. */
  open: (connection: PairedRuntimeConnection, inviteToken: string) => RelayPairingLink
  save: (args: {
    name: string
    pairingCode: string
    runtimeStatus: RuntimeStatus
  }) => Promise<RelayPairingResult>
  newId?: () => string
}

// The link's ticket rides in `offer.deviceToken`; it lives here only, in main memory (R16-5a).
type PendingAttempt = {
  name: string
  offer: PairingOffer
  // Null while a lock refused the first status read; read again before the code.
  runtimeStatus: RuntimeStatus | null
  opened: RelayPairingLink
}

/**
 * Pairing attempts from relay access links. Each holds its Relay connection until the owner's
 * code verifies; only then is the ticket exchanged (R16-5b), and the attempt is dropped after the
 * exchange, on a failure and on cancel (R16-5e).
 */
export class RelayPairingAttempts {
  private readonly attempts = new Map<string, PendingAttempt>()

  constructor(private readonly deps: RelayPairingDeps) {}

  pendingCount(): number {
    return this.attempts.size
  }

  /** `offer` is the link as an offer: its endpoint is the Relay reach, its token the ticket. */
  async start(args: {
    name: string
    offer: PairingOffer
    inviteToken: string
  }): Promise<RelayPairingResult> {
    // One attempt at a time: a new paste ends any earlier one and its ticket.
    for (const earlier of Array.from(this.attempts.keys())) {
      this.drop(earlier)
    }
    const attemptId = (this.deps.newId ?? randomUUID)()
    const connection = pairedRuntimeConnectionFromOffer(args.offer)
    const opened = this.deps.open(connection, args.inviteToken)
    setRemoteRuntimeOneLink(oneLinkOwner(attemptId), connection, () => opened.link)
    const attempt: PendingAttempt = {
      name: args.name,
      offer: args.offer,
      runtimeStatus: null,
      opened
    }
    this.attempts.set(attemptId, attempt)
    const status = await this.readStatus(attemptId, attempt)
    // A new pairing always verifies first (spec section 4).
    return status === 'ready' ? codeRequired(attemptId, 'required') : status
  }

  async submitCode(args: { attemptId: string; code: string }): Promise<RelayPairingResult> {
    const attempt = this.attempts.get(args.attemptId)
    if (!attempt) {
      return attemptEnded()
    }
    if (!attempt.runtimeStatus) {
      const status = await this.readStatus(args.attemptId, attempt)
      if (status !== 'ready') {
        return status
      }
    }
    const response = await callOnLink<unknown>(attempt.opened.link, SECOND_FACTOR_VERIFY_METHOD, {
      code: args.code
    })
    if (refusedAsLocked(response)) {
      return codeRequired(args.attemptId, 'locked')
    }
    const verdict = response.ok ? verifyVerdict(response.result) : null
    if (verdict === 'invalid-code') {
      return { ...codeRequired(args.attemptId, 'required'), invalidCode: true }
    }
    if (verdict === 'locked') {
      return codeRequired(args.attemptId, 'locked')
    }
    if (verdict !== 'ok' || !attempt.runtimeStatus) {
      this.drop(args.attemptId)
      return response.ok ? verifyUnavailable() : connectionFailure()
    }
    return await this.exchangeAndSave(args.attemptId, attempt, attempt.runtimeStatus)
  }

  /** `status.get` passes the gate before a code, except during a lock. */
  private async readStatus(
    attemptId: string,
    attempt: PendingAttempt
  ): Promise<'ready' | RelayPairingResult> {
    const response = await callOnLink<RuntimeStatus>(attempt.opened.link, 'status.get', undefined)
    if (refusedAsLocked(response)) {
      return codeRequired(attemptId, 'locked')
    }
    const status = response.ok
      ? verifyRemotePairingRuntimeStatus(response.result)
      : connectionFailure()
    if (!status.ok) {
      this.drop(attemptId)
      return status
    }
    attempt.runtimeStatus = status.runtimeStatus
    return 'ready'
  }

  cancel(attemptId: string): void {
    this.drop(attemptId)
  }

  private async exchangeAndSave(
    attemptId: string,
    attempt: PendingAttempt,
    runtimeStatus: RuntimeStatus
  ): Promise<RelayPairingResult> {
    let pairingCode = encodePairingOffer(attempt.offer)
    let handedOver = false
    try {
      // The direct path's call shape (runtime-environment-pairing-verification.ts); it rides this
      // attempt's one link, and a failure returns the code unchanged.
      pairingCode = await exchangeRemotePairingTicket({
        pairingCode,
        offer: attempt.offer,
        hostCapabilities: runtimeStatus.capabilities
      })
      const exchanged = parsePairingCode(pairingCode)
      if (exchanged) {
        handedOver = await attempt.opened.handOver(pairedRuntimeConnectionFromOffer(exchanged))
      }
    } catch {
      handedOver = false
    } finally {
      this.drop(attemptId)
    }
    // Without a resume credential the saved server could never dial again, and the link is spent:
    // save nothing, and send the owner for a new link.
    if (!handedOver) {
      return handOverFailed()
    }
    const saved = await this.deps.save({
      name: attempt.name,
      pairingCode,
      runtimeStatus
    })
    if (!saved.ok) {
      attempt.opened.discardHandOver()
    }
    return saved
  }

  private drop(attemptId: string): void {
    const attempt = this.attempts.get(attemptId)
    this.attempts.delete(attemptId)
    if (attempt) {
      dropLink(attemptId, attempt.opened)
    }
  }
}

function oneLinkOwner(attemptId: string): string {
  return `relay-pairing:${attemptId}`
}

function dropLink(attemptId: string, opened: RelayPairingLink): void {
  clearRemoteRuntimeOneLink(oneLinkOwner(attemptId))
  opened.close()
}

export async function callOnLink<TResult>(
  link: RemoteRuntimeOneLink,
  method: string,
  params: unknown
): Promise<RuntimeRpcResponse<TResult>> {
  try {
    return await link.request<TResult>(method, params, CALL_TIMEOUT_MS)
  } catch (error) {
    return {
      id: '',
      ok: false,
      error: {
        code: isSecondFactorLockClose(error) ? 'locked' : 'remote_runtime_unavailable',
        message: ''
      }
    }
  }
}

/** The host refuses every call during a lock (second-factor-gate.ts), and closes with 4001 'locked'. */
export function refusedAsLocked(response: RuntimeRpcResponse<unknown>): boolean {
  return !response.ok && response.error.code === 'locked'
}

export function verifyVerdict(result: unknown): 'ok' | 'invalid-code' | 'locked' | 'unavailable' {
  if (typeof result !== 'object' || result === null || !('ok' in result)) {
    return 'unavailable'
  }
  if (result.ok === true) {
    return 'ok'
  }
  const reason = 'reason' in result ? result.reason : undefined
  return reason === 'invalid-code' || reason === 'locked' ? reason : 'unavailable'
}

function codeRequired(
  attemptId: string,
  state: RelayPairingCodeRequired['state']
): RelayPairingCodeRequired {
  return { ok: false, kind: 'second-factor', attemptId, state }
}

// Fixed copy: a transport error's text may name the Relay endpoint, which carries the invite (R16-6).
// A relay access link is spent once dialed, so each failure sends the owner for a new link; the
// renderer shows its own translated text for RELAY_LINK_SPENT_ERROR_CODE.
function connectionFailure(): RemotePairingFailure {
  return {
    ok: false,
    kind: 'connection-interrupted',
    errorCode: RELAY_LINK_SPENT_ERROR_CODE,
    message:
      'The connection to the other computer over Relay was interrupted. Ask its owner for a new access link.'
  }
}

function attemptEnded(): RemotePairingFailure {
  return {
    ok: false,
    kind: 'access-link-invalid',
    errorCode: RELAY_LINK_SPENT_ERROR_CODE,
    message:
      'This pairing attempt ended. Ask the owner for a new access link from the other computer.'
  }
}

function handOverFailed(): RemotePairingFailure {
  return {
    ok: false,
    kind: 'connection-interrupted',
    errorCode: RELAY_LINK_SPENT_ERROR_CODE,
    message:
      'The other computer didn’t finish setting up the Relay connection, so Orca didn’t save it. Ask its owner for a new access link.'
  }
}

function verifyUnavailable(): RemotePairingFailure {
  return {
    ok: false,
    kind: 'connection-interrupted',
    message: 'The other computer could not check the code. Make sure remote access is on there.'
  }
}
