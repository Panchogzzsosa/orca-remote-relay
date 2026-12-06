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
import {
  closeForwardLink,
  createForwardLink,
  forwardFrame,
  type ForwardPeer,
  type ProcessQueuedByteBudget,
  type ForwardSource
} from './frame-forwarder.js'
import type { HostDataLegRegistry } from './host-data-leg.js'
import type { HostSessionRegistry } from './host-session.js'

export type ClientConnectDeps = {
  store: HomeRelayCredentialStore
  sessions: HostSessionRegistry
  dataLegs: HostDataLegRegistry
  // Shared by every splice in the process (R5d-4).
  processBudget: ProcessQueuedByteBudget
  now: () => number
  log: (line: string) => void
}

// A client frame that breaks the pre-attach rule (R5b-3).
export const CLIENT_PROTOCOL_VIOLATION_CLOSE_CODE = 1008

// Same prefix production drops (relay-server.ts:806-826): the client always sends
// relay-auth on open, even when its bearer rode in the Authorization header.
const REDUNDANT_RELAY_AUTH_PREFIX = Buffer.from('{"type":"relay-auth"')
// Same prefix production drops on the host data leg (host-session-registry.ts:1264-1267,
// R5b-7): the leg's ticket must never reach the client.
const HOST_DATA_AUTH_PREFIX = Buffer.from('{"type":"host-data-auth"')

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
  if (outcome === 'limit-exceeded') {
    reject(socket, relayHostId, RELAY_CLOSE_CODE.LIMIT_EXCEEDED, 'client', deps)
    return
  }
  if (outcome === null) {
    reject(socket, relayHostId, RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL, 'client', deps)
    return
  }
  const admission = outcome
  // findCredential saw the host live with a free slot and nothing has run since, so this
  // admits.
  const admitted = deps.sessions.admitClient(relayHostId, socket)
  if (admitted !== 'admitted') {
    const code =
      admitted === 'limit-exceeded'
        ? RELAY_CLOSE_CODE.LIMIT_EXCEEDED
        : RELAY_CLOSE_CODE.HOST_OFFLINE
    reject(socket, relayHostId, code, admission.kind, deps)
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
      // C3: the ok hello goes out only now, once the host data leg is attached, and
      // before any spliced frame can reach the client.
      sendTypedFrame(socket, 'relay-hello', hello)
      const splice = spliceLegs(socket, dataLeg, deps.processBudget, () =>
        deps.log(
          `relay-home: splice-limit-exceeded relayHostId=${relayHostId} kind=${admission.kind}`
        )
      )
      gate.attached(splice.fromClient)
      // From here the client lives as long as its splice, not its control (R5d-2).
      deps.sessions.markSpliced(relayHostId, socket)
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
// violation. After attach every frame goes to forward, which splices it to the data leg.
// One listener for both phases keeps the frames in order.
function gateClientFrames(
  socket: WebSocket,
  leadingRelayAuthPending: boolean,
  onViolation: () => void
): { attached: (forward: (raw: RawData, isBinary: boolean) => void) => void } {
  let leadingPending = leadingRelayAuthPending
  let forward: ((raw: RawData, isBinary: boolean) => void) | null = null
  const onMessage = (raw: RawData, isBinary: boolean): void => {
    if (leadingPending) {
      leadingPending = false
      if (!isBinary && startsWithPrefix(raw, REDUNDANT_RELAY_AUTH_PREFIX)) {
        return
      }
    }
    if (forward === null) {
      socket.off('message', onMessage)
      onViolation()
      return
    }
    forward(raw, isBinary)
  }
  socket.on('message', onMessage)
  socket.once('close', () => socket.off('message', onMessage))
  return {
    attached: (next) => {
      forward = next
    }
  }
}

// Reads only the first bytes of the frame, to compare a prefix; nothing is decoded.
function startsWithPrefix(raw: RawData, prefix: Buffer): boolean {
  if (!Buffer.isBuffer(raw)) {
    // ws gives a Buffer for every frame: binaryType is never set. Anything else is not
    // the frame this check looks for.
    return false
  }
  return raw.length >= prefix.length && raw.subarray(0, prefix.length).equals(prefix)
}

// Splices an attached client and its host data leg (Task 5c). Each direction has its own
// link: frame and byte caps, pause and resume, wedge timeout (frame-forwarder.ts). Either
// side closing closes the other and ends both links, so no half-open splice is left
// (R5c-4). The data leg's first frame is dropped if it is a text host-data-auth frame
// (R5b-7). Frames are forwarded as ws gave them; the relay never parses them.
function spliceLegs(
  client: WebSocket,
  dataLeg: WebSocket,
  budget: ProcessQueuedByteBudget,
  onLimitExceeded: () => void
): { fromClient: (raw: RawData, isBinary: boolean) => void } {
  const clientEnd = forwardEnd(client)
  const dataLegEnd = forwardEnd(dataLeg)
  const toHost = createForwardLink({ budget, onLimitExceeded })
  const toClient = createForwardLink({ budget, onLimitExceeded })
  let leadingHostFrame = true
  const fromDataLeg = (raw: RawData, isBinary: boolean): void => {
    if (leadingHostFrame) {
      leadingHostFrame = false
      if (!isBinary && startsWithPrefix(raw, HOST_DATA_AUTH_PREFIX)) {
        return
      }
    }
    forward(raw, isBinary, dataLegEnd, clientEnd, toClient)
  }
  dataLeg.on('message', fromDataLeg)
  let tornDown = false
  const teardown = (other: WebSocket, reason: string): void => {
    if (tornDown) {
      return
    }
    tornDown = true
    closeForwardLink(toHost)
    closeForwardLink(toClient)
    dataLeg.off('message', fromDataLeg)
    closeForwardEnd(other, RELAY_CLOSE_CODE.PEER_DROPPED, reason)
  }
  dataLeg.once('close', () => teardown(client, 'host data closed'))
  client.once('close', () => teardown(dataLeg, 'client left'))
  return {
    fromClient: (raw, isBinary) => forward(raw, isBinary, clientEnd, dataLegEnd, toHost)
  }
}

function forward(
  raw: RawData,
  isBinary: boolean,
  from: ForwardSource,
  peer: ForwardPeer,
  link: ReturnType<typeof createForwardLink>
): void {
  if (!Buffer.isBuffer(raw)) {
    // Unreachable while binaryType stays 'nodebuffer'; refuse rather than mis-send (M1).
    from.close(CLIENT_PROTOCOL_VIOLATION_CLOSE_CODE, 'unsupported frame')
    peer.close(CLIENT_PROTOCOL_VIOLATION_CLOSE_CODE, 'unsupported frame')
    return
  }
  forwardFrame({ from, data: raw, isBinary, peer, link })
}

// A WebSocket as the forwarder sees it. pause and resume are ws's public WebSocket
// methods (ws 8.23.1 lib/websocket.js, typed in @types/ws), so no private field is read.
function forwardEnd(socket: WebSocket): ForwardSource & ForwardPeer {
  return {
    send: (data, opts, cb) => socket.send(data, opts, cb),
    get bufferedAmount() {
      return socket.bufferedAmount
    },
    pause: () => socket.pause(),
    resume: () => socket.resume(),
    close: (code, reason) => closeForwardEnd(socket, code, reason)
  }
}

// A paused socket would not read the peer's close reply, so it is resumed first, as
// production does on splice cleanup (splice-forwarder.ts:121).
function closeForwardEnd(socket: WebSocket, code: number, reason: string): void {
  socket.resume()
  closeControlSocket(socket, code, reason)
}

// Order (rulings C2, F1, F2):
// 1. Resume (a read): it must be bound to the dialed host; an offline host is 4404; it
//    must be owned by the live host's owner.
// 2. Invite: a bearer with no live invite for this host is 4401 whatever the host's
//    state, so an unknown bearer learns nothing about presence. A matching invite at
//    an offline host is 4404 and stays unconsumed. Only at a live host is it consumed,
//    and only if its owner is the live host's owner.
// 3. The per-host limit (R5d-1) is checked only once the credential is proven for this
//    host and owner, so a stranger learns nothing, and before an invite is consumed, so a
//    refused invite stays usable (production fails the reservation instead).
// The remaining window, a crash right after the consume, is accepted for v1.
function findCredential(
  bearer: string,
  relayHostId: string,
  deps: ClientConnectDeps
): Admission | 'host-offline' | 'limit-exceeded' | null {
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
    if (resume.ownerSub !== owner) {
      return null
    }
    return deps.sessions.hasClientSlot(relayHostId)
      ? { kind: 'resume', binding: resume }
      : 'limit-exceeded'
  }
  const liveInvite = deps.store.findLiveInvite(presentedHash, relayHostId, nowMs)
  if (!liveInvite) {
    return null
  }
  const owner = liveHostOwner(relayHostId, deps)
  if (owner === null) {
    return 'host-offline'
  }
  if (liveInvite.ownerSub !== owner) {
    return null
  }
  if (!deps.sessions.hasClientSlot(relayHostId)) {
    return 'limit-exceeded'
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
  code:
    | typeof RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL
    | typeof RELAY_CLOSE_CODE.HOST_OFFLINE
    | typeof RELAY_CLOSE_CODE.LIMIT_EXCEEDED,
  kind: string,
  deps: ClientConnectDeps,
  closeReason?: string
): void {
  const event =
    closeReason === RELAY_PHONE_CLOSE_REASON.HOST_ATTACH_TIMEOUT
      ? 'client-attach-timeout'
      : code === RELAY_CLOSE_CODE.HOST_OFFLINE
        ? 'client-host-offline'
        : code === RELAY_CLOSE_CODE.LIMIT_EXCEEDED
          ? 'client-limit-exceeded'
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
      (code === RELAY_CLOSE_CODE.HOST_OFFLINE
        ? 'host offline'
        : code === RELAY_CLOSE_CODE.LIMIT_EXCEEDED
          ? 'host connection limit'
          : 'relay connection rejected')
  )
}
