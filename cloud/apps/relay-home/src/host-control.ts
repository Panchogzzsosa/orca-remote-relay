import { randomBytes } from 'node:crypto'
import { ASSIGNMENT_LIMITS } from '@orca-cloud/relay-contract/assignment-invariants'
import { RELAY_CLOSE_CODE } from '@orca-cloud/relay-contract/close-codes'
import {
  HostChallengeAckSchema,
  HostHelloSchema,
  type HostHelloAck
} from '@orca-cloud/relay-contract/control-messages'
import { RELAY_PROTOCOL_LIMITS } from '@orca-cloud/relay-contract/protocol-limits'
import type WebSocket from 'ws'
import { RELAY_HOME_ASSIGNMENT_EPOCH } from './assignment-epoch.js'
import {
  awaitNextFrame,
  closeControlSocket,
  guardSocketStep,
  sendTypedFrame,
  untypedFrame
} from './control-frame.js'
import type { HomeRelayCredentialStore } from './credential-store.js'
import {
  decodeCanonicalBase64,
  HOST_CHALLENGE_WINDOW_MS,
  issueHostChallenge,
  relayHostIdForKey
} from './host-challenge.js'
import type { HostSessionRegistry } from './host-session.js'
import type { OrcaIdentity } from './orca-identity.js'

export type HostControlDeps = {
  publicOrigin: string
  store: HomeRelayCredentialStore
  sessions: HostSessionRegistry
  now: () => number
  log: (line: string) => void
}

// Runs on a control socket whose upgrade bearer already verified as `identity`:
// host-hello, admission against the store, host-challenge, then the session.
export function runHostControl(
  socket: WebSocket,
  identity: OrcaIdentity,
  deps: HostControlDeps
): void {
  const refuse = (relayHostId: string | null, reason: string): void => {
    deps.log(`relay-home: host-refused relayHostId=${relayHostId ?? '-'} kind=host`)
    closeControlSocket(socket, RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL, reason)
  }
  awaitNextFrame(
    socket,
    RELAY_PROTOCOL_LIMITS.firstFrameDeadlineMs,
    (raw, isBinary) => guardSocketStep(socket, deps.log, () => {
      const hello = HostHelloSchema.safeParse(isBinary ? null : untypedFrame(raw, 'host-hello'))
      if (!hello.success) {
        refuse(null, 'invalid host hello')
        return
      }
      const { relayHostId } = hello.data
      // One cell, one epoch: a hello for any other assignment is for another relay.
      if (hello.data.assignmentEpoch !== RELAY_HOME_ASSIGNMENT_EPOCH) {
        deps.log(`relay-home: host-refused relayHostId=${relayHostId} kind=host`)
        closeControlSocket(socket, RELAY_CLOSE_CODE.WRONG_CELL, 'wrong assignment epoch')
        return
      }
      const hostPublicKey = decodeCanonicalBase64(hello.data.hostPublicKeyB64, 32)
      if (!hostPublicKey || relayHostIdForKey(hostPublicKey) !== relayHostId) {
        refuse(relayHostId, 'host key binding mismatch')
        return
      }
      if (!deps.store.hasLiveHostCredential(relayHostId, identity.userId, deps.now())) {
        refuse(relayHostId, 'host not provisioned')
        return
      }
      // Only what the transcript says; activate decides the rebind again (F3).
      const resumeRequested = deps.sessions.isRebind({
        relayHostId,
        identity,
        controlResumeSecret: hello.data.controlResumeSecret
      })
      const challenge = issueHostChallenge({
        relayOrigin: deps.publicOrigin,
        identity,
        relayHostId,
        hostPublicKey,
        assignmentEpoch: hello.data.assignmentEpoch,
        previousGeneration: hello.data.previousGeneration,
        resumeRequested,
        nowMs: deps.now()
      })
      sendTypedFrame(socket, 'host-challenge', challenge.frame)
      awaitNextFrame(
        socket,
        HOST_CHALLENGE_WINDOW_MS,
        (ackRaw, ackIsBinary) => guardSocketStep(socket, deps.log, () => {
          const ack = HostChallengeAckSchema.safeParse(
            ackIsBinary ? null : untypedFrame(ackRaw, 'host-challenge-ack')
          )
          if (!ack.success || !challenge.verify(ack.data, deps.now())) {
            refuse(relayHostId, 'invalid host proof')
            return
          }
          activate(socket, identity, relayHostId, hello.data.controlResumeSecret, deps)
        }),
        () => refuse(relayHostId, 'host proof timeout')
      )
    }),
    () => refuse(null, 'host hello timeout')
  )
}

function activate(
  socket: WebSocket,
  identity: OrcaIdentity,
  relayHostId: string,
  presentedResumeSecret: string | undefined,
  deps: HostControlDeps
): void {
  if (socket.readyState !== socket.OPEN) {
    return
  }
  // A revoke or expiry between hello and proof refuses the host.
  if (!deps.store.hasLiveHostCredential(relayHostId, identity.userId, deps.now())) {
    deps.log(`relay-home: host-refused relayHostId=${relayHostId} kind=host`)
    closeControlSocket(socket, RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL, 'host not provisioned')
    return
  }
  // Decided now, against the session that is current at activation: another hello may
  // have replaced the one this host asked to resume while its proof was in flight.
  const previous = deps.sessions.get(relayHostId)
  const rebind = deps.sessions.isRebind({
    relayHostId,
    identity,
    controlResumeSecret: presentedResumeSecret
  })
  const generation = deps.sessions.nextGeneration(relayHostId, rebind)
  const controlResumeSecret =
    rebind && previous ? previous.controlResumeSecret : randomBytes(32).toString('base64url')
  deps.sessions.install({
    relayHostId,
    identity,
    socket,
    generation,
    controlResumeSecret,
    clients: new Set()
  })
  socket.once('close', () => {
    if (deps.sessions.removeIfCurrent(relayHostId, socket)) {
      deps.log(`relay-home: host-disconnected relayHostId=${relayHostId} kind=host`)
    }
  })
  const ack: HostHelloAck = {
    v: 1,
    generation,
    controlResumeSecret,
    leaseExpiresAt: deps.now() + ASSIGNMENT_LIMITS.activityLeaseMs,
    activeConnIds: [],
    pendingConns: []
  }
  sendTypedFrame(socket, 'host-hello-ack', ack)
  deps.log(
    `relay-home: host-${previous ? 'replaced' : 'connected'} relayHostId=${relayHostId} kind=host`
  )
}
