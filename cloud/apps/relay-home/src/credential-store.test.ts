import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { HomeRelayCredentialStore } from './credential-store.js'

// sha256 over UTF-8 bytes, base64url, no padding (same as relay-credential-hash.ts).
const RESUME_BEARER = 'test-resume-bearer'
const RESUME_HASH = 'y3D1MLF3XPIabbHlTNoawn77wcv7ITziloucyWLxtNE'
const INVITE_HASH = 'invite-hash-literal-0001'
const OWNER = 'user-sub-1'
const DEVICE = 'relay-device-1'
const HOST_HASH = 'host-hash-literal-0001'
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
      relayDeviceId: DEVICE,
      credentialHash: RESUME_HASH,
      expiresAtMs: FAR_FUTURE,
      ownerSub: OWNER,
      ...overrides
    } as Parameters<HomeRelayCredentialStore['provision']>[0])
  }

  // The host's own credential: kind host, no relay device.
  function provisionHost(overrides: { relayHostId?: string; expiresAtMs?: number; ownerSub?: string } = {}): void {
    store.provision({
      relayHostId: 'host-1',
      kind: 'host',
      relayDeviceId: null,
      credentialHash: HOST_HASH,
      expiresAtMs: FAR_FUTURE,
      ownerSub: OWNER,
      ...overrides
    })
  }

  function consume(presentedHash: string, nowMs: number, ownerSub = OWNER) {
    return store.consumeInvite({ presentedHash, relayHostId: 'host-1', ownerSub, nowMs })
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
      ownerSub: OWNER,
      relayDeviceId: DEVICE
    })
  })

  it('refuses an expired resume credential and honors the boundary', () => {
    provision({ expiresAtMs: 1000 })
    expect(store.admitResume({ presentedHash: RESUME_HASH, nowMs: 1000 })).toEqual({
      relayHostId: 'host-1',
      credentialVersion: 1,
      expiresAtMs: 1000,
      ownerSub: OWNER,
      relayDeviceId: DEVICE
    })
    expect(store.admitResume({ presentedHash: RESUME_HASH, nowMs: 1001 })).toBeNull()
  })

  it('refuses to provision a credential without an expiry', () => {
    for (const kind of ['resume', 'invite'] as const) {
      expect(() =>
        store.provision({
          relayHostId: 'host-1',
          kind,
          relayDeviceId: DEVICE,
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

  it('returns the credential version it assigned', () => {
    const base = {
      relayHostId: 'host-1',
      kind: 'resume' as const,
      relayDeviceId: DEVICE,
      expiresAtMs: FAR_FUTURE,
      ownerSub: OWNER
    }
    expect(store.provision({ ...base, credentialHash: 'h1' })).toBe(1)
    expect(store.provision({ ...base, credentialHash: 'h2', kind: 'invite' })).toBe(2)
    expect(store.provision({ ...base, credentialHash: 'other', relayHostId: 'host-2' })).toBe(1)
  })

  it('consumes an invite exactly once', () => {
    provision({ kind: 'invite', credentialHash: INVITE_HASH })
    expect(consume(INVITE_HASH, 1)).toEqual({
      relayHostId: 'host-1',
      credentialVersion: 1,
      expiresAtMs: FAR_FUTURE,
      ownerSub: OWNER,
      relayDeviceId: DEVICE
    })
    expect(consume(INVITE_HASH, 2)).toBeNull()
  })

  it('refuses an invite presented for another host without consuming it', () => {
    provision({ kind: 'invite', credentialHash: INVITE_HASH })
    expect(
      store.consumeInvite({
        presentedHash: INVITE_HASH,
        relayHostId: 'host-2',
        ownerSub: OWNER,
        nowMs: 1
      })
    ).toBeNull()
    expect(consume(INVITE_HASH, 1)).not.toBeNull()
  })

  it('refuses an invite presented for another owner without consuming it', () => {
    provision({ kind: 'invite', credentialHash: INVITE_HASH })
    expect(consume(INVITE_HASH, 1, 'someone-else')).toBeNull()
    expect(consume(INVITE_HASH, 1)).not.toBeNull()
  })

  it('refuses to provision a host under a second owner', () => {
    provision()
    expect(() => provision({ credentialHash: 'second', ownerSub: 'someone-else' })).toThrow()
    expect(() => provision({ credentialHash: 'third', kind: 'invite' })).not.toThrow()
  })

  describe('findLiveInvite', () => {
    it('reads a live invite for its host without consuming it', () => {
      provision({ kind: 'invite', credentialHash: INVITE_HASH, expiresAtMs: 10 })
      const found = store.findLiveInvite(INVITE_HASH, 'host-1', 10)
      expect(found).toEqual({
        relayHostId: 'host-1',
        credentialVersion: 1,
        expiresAtMs: 10,
        ownerSub: OWNER,
        relayDeviceId: DEVICE
      })
      expect(store.findLiveInvite(INVITE_HASH, 'host-1', 10)).toEqual(found)
      expect(consume(INVITE_HASH, 10)).not.toBeNull()
    })

    it('finds nothing for another host, an expired, consumed, revoked or resume row', () => {
      provision({ kind: 'invite', credentialHash: INVITE_HASH, expiresAtMs: 10 })
      provision({ credentialHash: RESUME_HASH })
      expect(store.findLiveInvite(INVITE_HASH, 'host-2', 1)).toBeNull()
      expect(store.findLiveInvite(INVITE_HASH, 'host-1', 11)).toBeNull()
      expect(store.findLiveInvite(RESUME_HASH, 'host-1', 1)).toBeNull()
      consume(INVITE_HASH, 1)
      expect(store.findLiveInvite(INVITE_HASH, 'host-1', 1)).toBeNull()
      provision({ kind: 'invite', credentialHash: 'revoked-invite' })
      store.revoke('host-1')
      expect(store.findLiveInvite('revoked-invite', 'host-1', 1)).toBeNull()
    })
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
      ownerSub: OWNER,
      relayDeviceId: DEVICE
    })
  })

  it('returns null for an unknown hash', () => {
    expect(store.admitResume({ presentedHash: 'nope', nowMs: 1 })).toBeNull()
    expect(consume('nope', 1)).toBeNull()
  })

  describe('hasLiveHostCredential', () => {
    it('is true for an unrevoked, unexpired host credential, up to the boundary', () => {
      provisionHost({ expiresAtMs: 1000 })
      expect(store.hasLiveHostCredential('host-1', OWNER, 1000)).toBe(true)
      expect(store.hasLiveHostCredential('host-1', OWNER, 1001)).toBe(false)
    })

    it('is false when the credential belongs to another owner', () => {
      provisionHost()
      expect(store.hasLiveHostCredential('host-1', 'someone-else', 1)).toBe(false)
      expect(store.hasLiveHostCredential('host-1', OWNER, 1)).toBe(true)
    })

    it('is false for an unknown host, a revoked host, or a host with only client credentials', () => {
      expect(store.hasLiveHostCredential('host-1', OWNER, 1)).toBe(false)
      provision({ relayHostId: 'host-invite', kind: 'invite', credentialHash: INVITE_HASH })
      expect(store.hasLiveHostCredential('host-invite', OWNER, 1)).toBe(false)
      provision({ relayHostId: 'host-resume', credentialHash: 'client-resume' })
      expect(store.hasLiveHostCredential('host-resume', OWNER, 1)).toBe(false)
      provisionHost()
      store.revoke('host-1')
      expect(store.hasLiveHostCredential('host-1', OWNER, 1)).toBe(false)
    })
  })

  // Raw inserts that bypass provision's JS guard, so only the table's CHECK decides.
  describe('database constraints', () => {
    function insertRaw(kind: string, relayDeviceId: string | null, credentialHash: string): void {
      const db = new DatabaseSync(file)
      try {
        db.prepare(
          `INSERT INTO credentials
             (credential_hash, relay_host_id, kind, owner_sub, relay_device_id,
              credential_version, expires_at_ms)
           VALUES (?, 'host-1', ?, ?, ?, 1, ?)`
        ).run(credentialHash, kind, OWNER, relayDeviceId, FAR_FUTURE)
      } finally {
        db.close()
      }
    }

    it('refuses a client row without a device id and a host row with one', () => {
      expect(() => insertRaw('resume', null, 'raw-resume-null')).toThrow(/CHECK/)
      expect(() => insertRaw('invite', null, 'raw-invite-null')).toThrow(/CHECK/)
      expect(() => insertRaw('host', DEVICE, 'raw-host-device')).toThrow(/CHECK/)
    })

    it('refuses a device id outside 1 to 128 characters', () => {
      expect(() => insertRaw('resume', '', 'raw-resume-empty')).toThrow(/CHECK/)
      expect(() => insertRaw('invite', 'x'.repeat(129), 'raw-invite-long')).toThrow(/CHECK/)
    })

    it('accepts a client row with a device id and a host row without one', () => {
      insertRaw('resume', DEVICE, 'raw-resume-ok')
      insertRaw('invite', 'x'.repeat(128), 'raw-invite-max')
      insertRaw('host', null, 'raw-host-ok')
      expect(store.admitResume({ presentedHash: 'raw-resume-ok', nowMs: 1 })?.relayDeviceId).toBe(
        DEVICE
      )
      expect(store.hasLiveHostCredential('host-1', OWNER, 1)).toBe(true)
    })
  })

  describe('relay device binding', () => {
    it('never admits a host credential as a client resume or invite', () => {
      provisionHost()
      expect(store.admitResume({ presentedHash: HOST_HASH, nowMs: 1 })).toBeNull()
      expect(consume(HOST_HASH, 1)).toBeNull()
      expect(store.findLiveInvite(HOST_HASH, 'host-1', 1)).toBeNull()
    })

    it('returns the relay device of the admitted resume and invite rows', () => {
      provision({ relayDeviceId: 'device-resume' })
      provision({ kind: 'invite', credentialHash: INVITE_HASH, relayDeviceId: 'device-invite' })
      expect(store.admitResume({ presentedHash: RESUME_HASH, nowMs: 1 })?.relayDeviceId).toBe(
        'device-resume'
      )
      expect(consume(INVITE_HASH, 1)?.relayDeviceId).toBe('device-invite')
    })

    it('refuses a client credential without a device and a host credential with one', () => {
      expect(() => provision({ relayDeviceId: null })).toThrow()
      expect(() =>
        provision({ kind: 'invite', credentialHash: INVITE_HASH, relayDeviceId: null })
      ).toThrow()
      expect(() =>
        store.provision({
          relayHostId: 'host-1',
          kind: 'host',
          relayDeviceId: DEVICE,
          credentialHash: HOST_HASH,
          expiresAtMs: FAR_FUTURE,
          ownerSub: OWNER
        } as unknown as Parameters<HomeRelayCredentialStore['provision']>[0])
      ).toThrow()
      expect(store.admitResume({ presentedHash: RESUME_HASH, nowMs: 1 })).toBeNull()
      expect(store.hasLiveHostCredential('host-1', OWNER, 1)).toBe(false)
    })
  })
})
