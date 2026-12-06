import { createHash } from 'node:crypto'
import { ASSIGNMENT_LIMITS } from '@orca-cloud/relay-contract/assignment-invariants'
import { RELAY_CLOSE_CODE } from '@orca-cloud/relay-contract/close-codes'
import {
  RelayAuthSchema,
  type RelayHello
} from '@orca-cloud/relay-contract/credential-messages'
import { RELAY_PROTOCOL_LIMITS } from '@orca-cloud/relay-contract/protocol-limits'
import type WebSocket from 'ws'
import {
  awaitNextFrame,
  closeControlSocket,
  guardSocketStep,
  sendTypedFrame,
  untypedFrame
} from './control-frame.js'
import type { HomeRelayCredentialBinding, HomeRelayCredentialStore } from './credential-store.js'
import type { HostSessionRegistry } from './host-session.js'

export type ClientConnectDeps = {
  store: HomeRelayCredentialStore
  sessions: HostSessionRegistry
  now: () => number
  log: (line: string) => void
}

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
    guardSocketStep(socket, deps.log, () => admit(socket, relayHostId, auth, deps))
    return
  }
  awaitNextFrame(
    socket,
    RELAY_PROTOCOL_LIMITS.firstFrameDeadlineMs,
    (raw, isBinary) =>
      guardSocketStep(socket, deps.log, () =>
        admit(socket, relayHostId, isBinary ? null : untypedFrame(raw, 'relay-auth'), deps)
      ),
    () => reject(socket, relayHostId, RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL, 'client', deps)
  )
}

function admit(
  socket: WebSocket,
  relayHostId: string,
  candidate: unknown,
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
  const leaseExpiresAt = deps.now() + ASSIGNMENT_LIMITS.activityLeaseMs
  // acceptedAs is always 'current': the client accepts only 'current' or 'grace'
  // (src/shared/remote-runtime/relay/mobile-relay-phone-protocol.ts:43), and a home
  // relay never rotates into a grace credential.
  const hello: RelayHello =
    admission.kind === 'invite'
      ? { ok: true, credentialKind: 'invite', leaseExpiresAt }
      : {
          ok: true,
          credentialKind: 'resume',
          leaseExpiresAt,
          acceptedCredentialVersion: admission.binding.credentialVersion,
          acceptedAs: 'current',
          resumeExpiresAt: admission.binding.expiresAtMs
        }
  sendTypedFrame(socket, 'relay-hello', hello)
  deps.log(`relay-home: client-admitted relayHostId=${relayHostId} kind=${admission.kind}`)
}

// Resume first: it is a read. Only a bearer that is not a live resume credential is
// tried as an invite, and only after the dialed host is live; consumeInvite then
// consumes it only if it is bound to that host. So an offline or misdialed host never
// burns an invite. The one remaining window, a crash right after the consume, is
// accepted for v1 (controller ruling C2).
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
    return deps.sessions.isLive(relayHostId) ? { kind: 'resume', binding: resume } : 'host-offline'
  }
  if (!deps.sessions.isLive(relayHostId)) {
    return 'host-offline'
  }
  const invite = deps.store.consumeInvite({ presentedHash, relayHostId, nowMs })
  return invite ? { kind: 'invite', binding: invite } : null
}

function reject(
  socket: WebSocket,
  relayHostId: string,
  code: typeof RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL | typeof RELAY_CLOSE_CODE.HOST_OFFLINE,
  kind: string,
  deps: ClientConnectDeps
): void {
  const event = code === RELAY_CLOSE_CODE.HOST_OFFLINE ? 'client-host-offline' : 'client-refused'
  deps.log(`relay-home: ${event} relayHostId=${relayHostId} kind=${kind}`)
  if (socket.readyState !== socket.OPEN) {
    return
  }
  const hello: RelayHello = { ok: false, code }
  sendTypedFrame(socket, 'relay-hello', hello)
  closeControlSocket(
    socket,
    code,
    code === RELAY_CLOSE_CODE.HOST_OFFLINE ? 'host offline' : 'relay connection rejected'
  )
}
