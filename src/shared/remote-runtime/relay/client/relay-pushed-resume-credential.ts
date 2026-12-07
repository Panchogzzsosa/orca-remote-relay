import { hashRelayCredential } from '../relay-credential-hash'
import {
  RELAY_RESUME_CREDENTIAL_KEPT,
  RELAY_RESUME_CREDENTIAL_PUSH,
  RelayResumeCredentialPushSchema,
  parseTypedFrame
} from '../relay-resume-credential-push'
import type { SharedHostLinkEntry } from './shared-host-relay-link'

export type PushedRelayResumeCredential =
  | { kind: 'not-a-push' }
  | { kind: 'refused'; reason: 'unauthenticated' | 'malformed' | 'unexpected' }
  /** Keep `entry` before sending `kept`: the host installs only once the desktop holds the token. */
  | { kind: 'pending'; entry: SharedHostLinkEntry; kept: string }
  | { kind: 'committed'; entry: SharedHostLinkEntry }
  | { kind: 'failed'; reqId: string }

/** What a host's push does to this device's entry. Only the authenticated e2ee channel may carry one. */
export function acceptPushedRelayResumeCredential(
  plaintext: string,
  channel: { authenticated: boolean },
  entry: SharedHostLinkEntry | undefined
): PushedRelayResumeCredential {
  const frame = parseTypedFrame(plaintext, RELAY_RESUME_CREDENTIAL_PUSH)
  if (frame === null) {
    return { kind: 'not-a-push' }
  }
  if (!channel.authenticated) {
    return { kind: 'refused', reason: 'unauthenticated' }
  }
  const parsed = RelayResumeCredentialPushSchema.safeParse(frame)
  if (!parsed.success) {
    return { kind: 'refused', reason: 'malformed' }
  }
  const push = parsed.data
  if (!entry) {
    return { kind: 'refused', reason: 'unexpected' }
  }
  if (push.stage === 'pending') {
    return {
      kind: 'pending',
      entry: {
        ...entry,
        pendingResume: {
          token: push.token,
          hash: hashRelayCredential(push.token),
          reqId: push.reqId,
          relay: linkCell(entry)
        }
      },
      kept: JSON.stringify({ type: RELAY_RESUME_CREDENTIAL_KEPT, v: 1, reqId: push.reqId })
    }
  }
  if (entry.pendingResume?.reqId !== push.reqId) {
    return { kind: 'refused', reason: 'unexpected' }
  }
  if (push.stage === 'failed') {
    return { kind: 'failed', reqId: push.reqId }
  }
  return {
    kind: 'committed',
    entry: withPromotedResume(entry, entry.pendingResume, push.version, push.relay)
  }
}

// The cell this link reaches its host on: its resume's, else its offer's.
function linkCell(
  entry: SharedHostLinkEntry
): { cellUrl: string; relayHostId: string } | undefined {
  const relay = entry.resume?.relay ?? entry.offer?.relay
  return relay ? { cellUrl: relay.cellUrl, relayHostId: relay.relayHostId } : undefined
}

/** The pending credential Relay now holds becomes the one this device resumes with. */
export function withPromotedResume(
  entry: SharedHostLinkEntry,
  pending: NonNullable<SharedHostLinkEntry['pendingResume']>,
  version: number,
  relay: { cellUrl: string; relayHostId: string }
): SharedHostLinkEntry {
  return {
    ...entry,
    // Installing spent the invite: a refused resume must not fall back to dialing it.
    refusedInvite: entry.offer?.relay.inviteToken ?? entry.refusedInvite,
    pendingResume: undefined,
    resume: {
      token: pending.token,
      hash: pending.hash,
      version,
      relay: { cellUrl: relay.cellUrl, relayHostId: relay.relayHostId }
    }
  }
}
