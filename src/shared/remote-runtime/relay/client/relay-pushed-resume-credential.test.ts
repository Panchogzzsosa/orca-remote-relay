// The resume credential a host pushes to its relay-paired desktop (D4): kept only when it arrives
// over the authenticated end-to-end channel.
import { describe, expect, it } from 'vitest'
import { hashRelayCredential } from '../relay-credential-hash'
import { RELAY_RESUME_CREDENTIAL_PUSH } from '../relay-resume-credential-push'
import { acceptPushedRelayResumeCredential } from './relay-pushed-resume-credential'
import type { SharedHostLinkEntry } from './shared-host-relay-link'

const TOKEN = 'T'.repeat(43)
const INVITE = 'I'.repeat(43)
const RELAY = { cellUrl: 'https://cell.test', relayHostId: 'H'.repeat(16) }
const ENTRY: SharedHostLinkEntry = {
  offer: {
    relay: { ...RELAY, inviteToken: INVITE, inviteExpiresAt: 4_102_444_800_000 },
    hostPublicKeyB64: 'key',
    deviceId: 'device-1'
  }
}

const pending = JSON.stringify({
  type: RELAY_RESUME_CREDENTIAL_PUSH,
  v: 1,
  stage: 'pending',
  reqId: 'runtime-1',
  token: TOKEN
})
const committed = JSON.stringify({
  type: RELAY_RESUME_CREDENTIAL_PUSH,
  v: 1,
  stage: 'committed',
  reqId: 'runtime-1',
  version: 3,
  relay: RELAY
})

describe('a pushed relay resume credential', () => {
  it('is kept, by its own hash, when it arrives over the authenticated channel', () => {
    const kept = acceptPushedRelayResumeCredential(pending, { authenticated: true }, ENTRY)
    expect(kept).toMatchObject({ kind: 'pending' })
    const entry = kept.kind === 'pending' ? kept.entry : undefined
    expect(entry?.pendingResume).toEqual({
      token: TOKEN,
      hash: hashRelayCredential(TOKEN),
      reqId: 'runtime-1',
      // The cell it dials, kept with it (R16-19).
      relay: { cellUrl: ENTRY.offer!.relay.cellUrl, relayHostId: ENTRY.offer!.relay.relayHostId }
    })
    const promoted = acceptPushedRelayResumeCredential(committed, { authenticated: true }, entry)
    expect(promoted.kind === 'committed' ? promoted.entry : undefined).toEqual({
      ...ENTRY,
      refusedInvite: INVITE,
      pendingResume: undefined,
      resume: { token: TOKEN, hash: hashRelayCredential(TOKEN), version: 3, relay: RELAY }
    })
  })

  it('is refused when it arrives before the channel authenticated', () => {
    expect(acceptPushedRelayResumeCredential(pending, { authenticated: false }, ENTRY)).toEqual({
      kind: 'refused',
      reason: 'unauthenticated'
    })
    const withPending = { ...ENTRY, pendingResume: { token: TOKEN, hash: 'h', reqId: 'runtime-1' } }
    expect(
      acceptPushedRelayResumeCredential(committed, { authenticated: false }, withPending)
    ).toEqual({ kind: 'refused', reason: 'unauthenticated' })
  })

  it('never promotes a commit for a credential this device was not pushed', () => {
    expect(acceptPushedRelayResumeCredential(committed, { authenticated: true }, ENTRY)).toEqual({
      kind: 'refused',
      reason: 'unexpected'
    })
  })
})
