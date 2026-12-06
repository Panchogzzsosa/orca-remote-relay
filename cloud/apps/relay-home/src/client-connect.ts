import { createHash } from 'node:crypto'
import { ASSIGNMENT_LIMITS } from '@orca-cloud/relay-contract/assignment-invariants'
import {
  RELAY_CLOSE_CODE,
  RELAY_PHONE_CLOSE_REASON
} from '@orca-cloud/relay-contract/close-codes'
import type { ConnectionOpen } from '@orca-cloud/relay-contract/control-messages'
import {
  RelayAuthSchema,
  type RelayHello
} from '@orca-cloud/relay-contract/credential-messages'
import { RELAY_PROTOCOL_LIMITS } from '@orca-cloud/relay-contract/protocol-limits'
import type WebSocket from 'ws'
import type { RawData } from 'ws'
import {
  awaitNextFrame,
  closeControlSocket,
  guardSocketStep,
  sendTypedFrame,
  untypedFrame
} from './control-frame.js'
import type { HomeRelayCredentialBinding, HomeRelayCredentialStore } from './credential-store.js'
import type { HostDataLegRegistry } from './host-data-leg.js'
import type { HostSessionRegistry } from './host-session.js'

export type ClientConnectDeps = {
  store: HomeRelayCredentialStore
  sessions: HostSessionRegistry
  dataLegs: HostDataLegRegistry
  now: () => number
  log: (line: string) => void
}

// A client frame that breaks the pre-attach rule (R5b-3).
export const CLIENT_PROTOCOL_VIOLATION_CLOSE_CODE = 1008

// Same prefix production drops (relay-server.ts:806-826): the client always sends
// relay-auth on open, even when its bearer rode in the Authorization header.
const REDUNDANT_RELAY_AUTH_PREFIX = Buffer.from('{"type":"relay-auth"')

type Admission = { kind: 'invite' | 'resume'; binding: HomeRelayCredentialBinding }

// Same digest the store expects: sha256 over the bearer's UTF-8 bytes, base64url.
function hashBearer(bearer: string): string {
  return createHash('sha256').update(bearer).digest('base64url')
}

// A client dialing /v1/connect/:relayHostId. The bearer comes from the upgrade's
// Authorization header, or else from a relay-auth first frame (relay-e2ee-link.ts).
export function runClientConnect(
  socket: WebSocket,
  relayHostId: string,
  headerBearer: string | null,
  deps: ClientConnectDeps
): void {
  if (headerBearer !== null) {
    const auth = { v: 1, mode: 'connect', credential: headerBearer }
    // The relay-auth frame the client sends on open is still to come; it may be dropped.
    guardSocketStep(socket, deps.log, () => admit(socket, relayHostId, auth, true, deps))
    return
  }
  awaitNextFrame(
    socket,
    RELAY_PROTOCOL_LIMITS.firstFrameDeadlineMs,
    (raw, isBinary) =>
      guardSocketStep(socket, deps.log, () =>
        admit(socket, relayHostId, isBinary ? null : untypedFrame(raw, 'relay-auth'), false, deps)
      ),
    () => reject(socket, relayHostId, RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL, 'client', deps)
  )
}

function admit(
  socket: WebSocket,
  relayHostId: string,
  candidate: unknown,
  leadingRelayAuthPending: boolean,
  deps: ClientConnectDeps
): void {
  if (socket.readyState !== socket.OPEN) {
    return
  }
  const auth = RelayAuthSchema.safeParse(candidate)
  if (!auth.success) {
    reject(socket, relayHostId, RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL, 'client', deps)
    return
  }
  const outcome = findCredential(auth.data.credential, relayHostId, deps)
  if (outcome === 'host-offline') {
    reject(socket, relayHostId, RELAY_CLOSE_CODE.HOST_OFFLINE, 'client', deps)
    return
  }
  if (outcome === null) {
    reject(socket, relayHostId, RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL, 'client', deps)
    return
  }
  const admission = outcome
  // findCredential saw the host live and nothing has run since, so this attaches.
  if (!deps.sessions.attachClient(relayHostId, socket)) {
    reject(socket, relayHostId, RELAY_CLOSE_CODE.HOST_OFFLINE, admission.kind, deps)
    return
  }
  const session = deps.sessions.get(relayHostId)!
  // R5b-9: the lease is fixed at admission and carried into the ok hello at attach.
  const hello = okHello(admission, deps.now())
  const gate = gateClientFrames(socket, leadingRelayAuthPending, () => {
    deps.log(
      `relay-home: client-protocol-violation relayHostId=${relayHostId} kind=${admission.kind}`
    )
    closeControlSocket(socket, CLIENT_PROTOCOL_VIOLATION_CLOSE_CODE, 'protocol violation')
  })
  const { connId, connTicket } = deps.dataLegs.open({
    relayHostId,
    hostSocket: session.socket,
    generation: session.generation,
    client: socket,
    nowMs: deps.now(),
    attachDeadlineMs: RELAY_PROTOCOL_LIMITS.hostAttachDeadlineMs,
    onAttach: (dataLeg) => {
      gate.attached()
      // Either side leaving ends the pair. Frames are spliced in Task 5c.
      dataLeg.once('close', () =>
        closeControlSocket(socket, RELAY_CLOSE_CODE.PEER_DROPPED, 'host data closed')
      )
      socket.once('close', () =>
        closeControlSocket(dataLeg, RELAY_CLOSE_CODE.PEER_DROPPED, 'client left')
      )
      // C3: the ok hello goes out only now, once the host data leg is attached.
      sendTypedFrame(socket, 'relay-hello', hello)
      deps.log(`relay-home: client-attached relayHostId=${relayHostId} kind=${admission.kind}`)
    },
    onExpire: () =>
      reject(
        socket,
        relayHostId,
        RELAY_CLOSE_CODE.HOST_OFFLINE,
        admission.kind,
        deps,
        RELAY_PHONE_CLOSE_REASON.HOST_ATTACH_TIMEOUT
      )
  })
  // e2eeHello is omitted: forwarding the host's early e2ee ready to the client is not
  // in scope, so the client sends its e2ee hello after the ok relay-hello.
  const connectionOpen: ConnectionOpen = {
    connId,
    connTicket,
    kind: admission.kind,
    relayDeviceId: admission.binding.relayDeviceId,
    attachDeadlineMs: RELAY_PROTOCOL_LIMITS.hostAttachDeadlineMs
  }
  // Production's wire type (host-session-registry.ts:1028; desktop
  // relay-control-protocol.ts RelayConnectionOpenMessageSchema).
  sendTypedFrame(session.socket, 'conn-open', connectionOpen)
  deps.log(`relay-home: client-admitted relayHostId=${relayHostId} kind=${admission.kind}`)
}

function okHello(admission: Admission, nowMs: number): RelayHello {
  const leaseExpiresAt = nowMs + ASSIGNMENT_LIMITS.activityLeaseMs
  // acceptedAs is always 'current': the client accepts only 'current' or 'grace'
  // (src/shared/remote-runtime/relay/mobile-relay-phone-protocol.ts:43), and a home
  // relay never rotates into a grace credential.
  return admission.kind === 'invite'
    ? { ok: true, credentialKind: 'invite', leaseExpiresAt }
    : {
        ok: true,
        credentialKind: 'resume',
        leaseExpiresAt,
        acceptedCredentialVersion: admission.binding.credentialVersion,
        acceptedAs: 'current',
        resumeExpiresAt: admission.binding.expiresAtMs
      }
}

// The client's frames from admission on (R5a-5, R5b-3). The first frame, when the bearer
// came in the header, is dropped if it is text starting with the relay-auth prefix,
// whether it arrives before or after attach. Any other frame before attach is a protocol
// violation. After attach nothing is forwarded yet (Task 5c splices).
function gateClientFrames(
  socket: WebSocket,
  leadingRelayAuthPending: boolean,
  onViolation: () => void
): { attached: () => void } {
  let leadingPending = leadingRelayAuthPending
  let attached = false
  const onMessage = (raw: RawData, isBinary: boolean): void => {
    if (leadingPending) {
      leadingPending = false
      if (!isBinary && startsWithRelayAuth(raw)) {
        return
      }
    }
    if (!attached) {
      socket.off('message', onMessage)
      onViolation()
    }
  }
  socket.on('message', onMessage)
  socket.once('close', () => socket.off('message', onMessage))
  return {
    attached: () => {
      attached = true
    }
  }
}

function startsWithRelayAuth(raw: RawData): boolean {
  const head = Buffer.isBuffer(raw)
    ? raw
    : Array.isArray(raw)
      ? Buffer.concat(raw)
      : Buffer.from(raw)
  return (
    head.length >= REDUNDANT_RELAY_AUTH_PREFIX.length &&
    head.subarray(0, REDUNDANT_RELAY_AUTH_PREFIX.length).equals(REDUNDANT_RELAY_AUTH_PREFIX)
  )
}

// Order (rulings C2, F1, F2):
// 1. Resume (a read): it must be bound to the dialed host; an offline host is 4404; it
//    must be owned by the live host's owner.
// 2. Invite: a bearer with no live invite for this host is 4401 whatever the host's
//    state, so an unknown bearer learns nothing about presence. A matching invite at
//    an offline host is 4404 and stays unconsumed. Only at a live host is it consumed,
//    and only if its owner is the live host's owner.
// The remaining window, a crash right after the consume, is accepted for v1.
function findCredential(
  bearer: string,
  relayHostId: string,
  deps: ClientConnectDeps
): Admission | 'host-offline' | null {
  const presentedHash = hashBearer(bearer)
  const nowMs = deps.now()
  const resume = deps.store.admitResume({ presentedHash, nowMs })
  if (resume) {
    if (resume.relayHostId !== relayHostId) {
      return null
    }
    const owner = liveHostOwner(relayHostId, deps)
    if (owner === null) {
      return 'host-offline'
    }
    return resume.ownerSub === owner ? { kind: 'resume', binding: resume } : null
  }
  if (!deps.store.findLiveInvite(presentedHash, relayHostId, nowMs)) {
    return null
  }
  const owner = liveHostOwner(relayHostId, deps)
  if (owner === null) {
    return 'host-offline'
  }
  const invite = deps.store.consumeInvite({ presentedHash, relayHostId, ownerSub: owner, nowMs })
  return invite ? { kind: 'invite', binding: invite } : null
}

function liveHostOwner(relayHostId: string, deps: ClientConnectDeps): string | null {
  return deps.sessions.isLive(relayHostId)
    ? (deps.sessions.get(relayHostId)?.identity.userId ?? null)
    : null
}

function reject(
  socket: WebSocket,
  relayHostId: string,
  code: typeof RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL | typeof RELAY_CLOSE_CODE.HOST_OFFLINE,
  kind: string,
  deps: ClientConnectDeps,
  closeReason?: string
): void {
  const event =
    closeReason === RELAY_PHONE_CLOSE_REASON.HOST_ATTACH_TIMEOUT
      ? 'client-attach-timeout'
      : code === RELAY_CLOSE_CODE.HOST_OFFLINE
        ? 'client-host-offline'
        : 'client-refused'
  deps.log(`relay-home: ${event} relayHostId=${relayHostId} kind=${kind}`)
  if (socket.readyState !== socket.OPEN) {
    return
  }
  const hello: RelayHello = { ok: false, code }
  sendTypedFrame(socket, 'relay-hello', hello)
  closeControlSocket(
    socket,
    code,
    closeReason ??
      (code === RELAY_CLOSE_CODE.HOST_OFFLINE ? 'host offline' : 'relay connection rejected')
  )
}
