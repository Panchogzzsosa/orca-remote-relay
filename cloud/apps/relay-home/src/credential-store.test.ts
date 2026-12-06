import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { HomeRelayCredentialStore } from './credential-store.js'

// sha256 over UTF-8 bytes, base64url, no padding (same as relay-credential-hash.ts).
const RESUME_BEARER = 'test-resume-bearer'
const RESUME_HASH = 'y3D1MLF3XPIabbHlTNoawn77wcv7ITziloucyWLxtNE'
const INVITE_HASH = 'invite-hash-literal-0001'
const OWNER = 'user-sub-1'
const FAR_FUTURE = 10_000_000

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

  function provision(
    overrides: Partial<Parameters<HomeRelayCredentialStore['provision']>[0]> = {}
  ): void {
    store.provision({
      relayHostId: 'host-1',
      kind: 'resume',
      credentialHash: RESUME_HASH,
      expiresAtMs: FAR_FUTURE,
      ownerSub: OWNER,
      ...overrides
    })
  }

  function consume(presentedHash: string, nowMs: number) {
    return store.consumeInvite({ presentedHash, relayHostId: 'host-1', nowMs })
  }

  it('persists the hash and never the plaintext bearer', () => {
    provision()
    store.close()
    const bytes = readFileSync(file).toString('latin1')
    expect(bytes).toContain(RESUME_HASH)
    expect(bytes).not.toContain(RESUME_BEARER)
    // Reopen so afterEach can close the store unconditionally.
    store = new HomeRelayCredentialStore(file)
  })

  it('keeps credentials across a restart', () => {
    provision()
    store.close()
    store = new HomeRelayCredentialStore(file)
    expect(store.admitResume({ presentedHash: RESUME_HASH, nowMs: 1000 })).toEqual({
      relayHostId: 'host-1',
      credentialVersion: 1,
      expiresAtMs: FAR_FUTURE,
      ownerSub: OWNER
    })
  })

  it('refuses an expired resume credential and honors the boundary', () => {
    provision({ expiresAtMs: 1000 })
    expect(store.admitResume({ presentedHash: RESUME_HASH, nowMs: 1000 })).toEqual({
      relayHostId: 'host-1',
      credentialVersion: 1,
      expiresAtMs: 1000,
      ownerSub: OWNER
    })
    expect(store.admitResume({ presentedHash: RESUME_HASH, nowMs: 1001 })).toBeNull()
  })

  it('refuses to provision a credential without an expiry', () => {
    for (const kind of ['resume', 'invite'] as const) {
      expect(() =>
        store.provision({
          relayHostId: 'host-1',
          kind,
          credentialHash: `${kind}-no-expiry`,
          expiresAtMs: null as unknown as number,
          ownerSub: OWNER
        })
      ).toThrow()
    }
  })

  it('assigns credential versions per host as max plus one', () => {
    provision({ credentialHash: 'h1' })
    provision({ credentialHash: 'h2', kind: 'invite' })
    provision({ credentialHash: 'h3' })
    provision({ credentialHash: 'other', relayHostId: 'host-2' })
    expect(store.admitResume({ presentedHash: 'h1', nowMs: 1 })?.credentialVersion).toBe(1)
    expect(consume('h2', 1)?.credentialVersion).toBe(2)
    expect(store.admitResume({ presentedHash: 'h3', nowMs: 1 })?.credentialVersion).toBe(3)
    expect(store.admitResume({ presentedHash: 'other', nowMs: 1 })?.credentialVersion).toBe(1)
  })

  it('consumes an invite exactly once', () => {
    provision({ kind: 'invite', credentialHash: INVITE_HASH })
    expect(consume(INVITE_HASH, 1)).toEqual({
      relayHostId: 'host-1',
      credentialVersion: 1,
      expiresAtMs: FAR_FUTURE,
      ownerSub: OWNER
    })
    expect(consume(INVITE_HASH, 2)).toBeNull()
  })

  it('refuses an invite presented for another host without consuming it', () => {
    provision({ kind: 'invite', credentialHash: INVITE_HASH })
    expect(
      store.consumeInvite({ presentedHash: INVITE_HASH, relayHostId: 'host-2', nowMs: 1 })
    ).toBeNull()
    expect(
      consume(INVITE_HASH, 1)
    ).not.toBeNull()
  })

  it('refuses an expired invite without consuming it', () => {
    provision({ kind: 'invite', credentialHash: INVITE_HASH, expiresAtMs: 10 })
    expect(consume(INVITE_HASH, 11)).toBeNull()
  })

  it('refuses a hash presented under the wrong kind', () => {
    provision({ kind: 'invite', credentialHash: INVITE_HASH })
    provision()
    expect(store.admitResume({ presentedHash: INVITE_HASH, nowMs: 1 })).toBeNull()
    expect(consume(RESUME_HASH, 1)).toBeNull()
  })

  it('refuses every credential of a host after revoke, and leaves other hosts alone', () => {
    provision({ kind: 'invite', credentialHash: INVITE_HASH })
    provision()
    provision({ relayHostId: 'host-2', credentialHash: 'other-host-hash' })
    store.revoke('host-1')
    expect(store.admitResume({ presentedHash: RESUME_HASH, nowMs: 1 })).toBeNull()
    expect(consume(INVITE_HASH, 1)).toBeNull()
    expect(store.admitResume({ presentedHash: 'other-host-hash', nowMs: 1 })).toEqual({
      relayHostId: 'host-2',
      credentialVersion: 1,
      expiresAtMs: FAR_FUTURE,
      ownerSub: OWNER
    })
  })

  it('returns null for an unknown hash', () => {
    expect(store.admitResume({ presentedHash: 'nope', nowMs: 1 })).toBeNull()
    expect(consume('nope', 1)).toBeNull()
  })

  describe('hasLiveHostCredential', () => {
    it('is true for an unrevoked, unexpired resume credential, up to the boundary', () => {
      provision({ expiresAtMs: 1000 })
      expect(store.hasLiveHostCredential('host-1', OWNER, 1000)).toBe(true)
      expect(store.hasLiveHostCredential('host-1', OWNER, 1001)).toBe(false)
    })

    it('is false when the credential belongs to another owner', () => {
      provision()
      expect(store.hasLiveHostCredential('host-1', 'someone-else', 1)).toBe(false)
      expect(store.hasLiveHostCredential('host-1', OWNER, 1)).toBe(true)
    })

    it('is false for an unknown host, a revoked host, or a host with only an invite', () => {
      expect(store.hasLiveHostCredential('host-1', OWNER, 1)).toBe(false)
      provision({ relayHostId: 'host-invite', kind: 'invite', credentialHash: INVITE_HASH })
      expect(store.hasLiveHostCredential('host-invite', OWNER, 1)).toBe(false)
      provision()
      store.revoke('host-1')
      expect(store.hasLiveHostCredential('host-1', OWNER, 1)).toBe(false)
    })
  })
})
