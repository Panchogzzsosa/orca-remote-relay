import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { HomeRelayCredentialStore } from './credential-store.js'

// sha256 over UTF-8 bytes, base64url, no padding (same as relay-credential-hash.ts).
const RESUME_BEARER = 'test-resume-bearer'
const RESUME_HASH = 'y3D1MLF3XPIabbHlTNoawn77wcv7ITziloucyWLxtNE'
const INVITE_HASH = 'invite-hash-literal-0001'

describe('HomeRelayCredentialStore', () => {
  let dir: string
  let file: string
  let store: HomeRelayCredentialStore

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'relay-home-store-'))
    file = join(dir, 'relay.sqlite')
    store = new HomeRelayCredentialStore(file)
  })
  afterEach(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })

  it('persists the hash and never the plaintext bearer', () => {
    store.provision({
      relayHostId: 'host-1',
      kind: 'resume',
      credentialHash: RESUME_HASH,
      expiresAtMs: null
    })
    store.close()
    const bytes = readFileSync(file).toString('latin1')
    expect(bytes).toContain(RESUME_HASH)
    expect(bytes).not.toContain(RESUME_BEARER)
    // Reopen so afterEach can close the store unconditionally.
    store = new HomeRelayCredentialStore(file)
  })

  it('keeps credentials across a restart', () => {
    store.provision({
      relayHostId: 'host-1',
      kind: 'resume',
      credentialHash: RESUME_HASH,
      expiresAtMs: null
    })
    store.close()
    store = new HomeRelayCredentialStore(file)
    expect(store.admitResume({ presentedHash: RESUME_HASH, nowMs: 1000 })).toEqual({
      relayHostId: 'host-1'
    })
  })

  it('refuses an expired resume credential and honors the boundary', () => {
    store.provision({
      relayHostId: 'host-1',
      kind: 'resume',
      credentialHash: RESUME_HASH,
      expiresAtMs: 1000
    })
    expect(store.admitResume({ presentedHash: RESUME_HASH, nowMs: 1000 })).toEqual({
      relayHostId: 'host-1'
    })
    expect(store.admitResume({ presentedHash: RESUME_HASH, nowMs: 1001 })).toBeNull()
  })

  it('consumes an invite exactly once', () => {
    store.provision({
      relayHostId: 'host-1',
      kind: 'invite',
      credentialHash: INVITE_HASH,
      expiresAtMs: null
    })
    expect(store.consumeInvite({ presentedHash: INVITE_HASH, nowMs: 1 })).toEqual({
      relayHostId: 'host-1'
    })
    expect(store.consumeInvite({ presentedHash: INVITE_HASH, nowMs: 2 })).toBeNull()
  })

  it('refuses an expired invite without consuming it', () => {
    store.provision({
      relayHostId: 'host-1',
      kind: 'invite',
      credentialHash: INVITE_HASH,
      expiresAtMs: 10
    })
    expect(store.consumeInvite({ presentedHash: INVITE_HASH, nowMs: 11 })).toBeNull()
  })

  it('refuses a hash presented under the wrong kind', () => {
    store.provision({
      relayHostId: 'host-1',
      kind: 'invite',
      credentialHash: INVITE_HASH,
      expiresAtMs: null
    })
    store.provision({
      relayHostId: 'host-1',
      kind: 'resume',
      credentialHash: RESUME_HASH,
      expiresAtMs: null
    })
    expect(store.admitResume({ presentedHash: INVITE_HASH, nowMs: 1 })).toBeNull()
    expect(store.consumeInvite({ presentedHash: RESUME_HASH, nowMs: 1 })).toBeNull()
  })

  it('refuses every credential of a host after revoke, and leaves other hosts alone', () => {
    store.provision({
      relayHostId: 'host-1',
      kind: 'invite',
      credentialHash: INVITE_HASH,
      expiresAtMs: null
    })
    store.provision({
      relayHostId: 'host-1',
      kind: 'resume',
      credentialHash: RESUME_HASH,
      expiresAtMs: null
    })
    store.provision({
      relayHostId: 'host-2',
      kind: 'resume',
      credentialHash: 'other-host-hash',
      expiresAtMs: null
    })
    store.revoke('host-1')
    expect(store.admitResume({ presentedHash: RESUME_HASH, nowMs: 1 })).toBeNull()
    expect(store.consumeInvite({ presentedHash: INVITE_HASH, nowMs: 1 })).toBeNull()
    expect(store.admitResume({ presentedHash: 'other-host-hash', nowMs: 1 })).toEqual({
      relayHostId: 'host-2'
    })
  })

  it('returns null for an unknown hash', () => {
    expect(store.admitResume({ presentedHash: 'nope', nowMs: 1 })).toBeNull()
    expect(store.consumeInvite({ presentedHash: 'nope', nowMs: 1 })).toBeNull()
  })
})
