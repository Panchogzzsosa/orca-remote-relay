import { DatabaseSync } from 'node:sqlite'

// host: the Mac's own credential for its control socket; it carries no relay device.
// invite and resume: client credentials, each bound to the relay device the Mac paired.
export type HomeRelayCredentialKind = 'host' | 'invite' | 'resume'

// A client credential the store admitted. Only invite and resume rows are ever
// returned, so the relay device is always present.
export type HomeRelayCredentialBinding = {
  relayHostId: string
  credentialVersion: number
  expiresAtMs: number
  ownerSub: string
  relayDeviceId: string
}

type BindingRow = {
  relay_host_id: string
  credential_version: number
  expires_at_ms: number
  owner_sub: string
  relay_device_id: string
}

// provision throws exactly this message when a host already belongs to another owner;
// the provisioning route maps it to 409.
export const RELAY_HOST_OWNER_CONFLICT_MESSAGE = 'relay host already belongs to another owner'

const BINDING_COLUMNS =
  'relay_host_id, credential_version, expires_at_ms, owner_sub, relay_device_id'

function toBinding(row: BindingRow): HomeRelayCredentialBinding {
  return {
    relayHostId: row.relay_host_id,
    credentialVersion: Number(row.credential_version),
    expiresAtMs: Number(row.expires_at_ms),
    ownerSub: row.owner_sub,
    relayDeviceId: row.relay_device_id
  }
}

// Stores credential hashes only. Callers hash bearer text (sha256, base64url)
// before calling; this store never sees or computes plaintext digests.
export class HomeRelayCredentialStore {
  private readonly db: DatabaseSync

  constructor(dataFile: string) {
    this.db = new DatabaseSync(dataFile)
    this.db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;')
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS credentials (
        credential_hash TEXT PRIMARY KEY,
        relay_host_id TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('host', 'invite', 'resume')),
        owner_sub TEXT NOT NULL,
        relay_device_id TEXT,
        credential_version INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        consumed INTEGER NOT NULL DEFAULT 0,
        revoked INTEGER NOT NULL DEFAULT 0,
        -- A host row has no relay device; every client row has one, 1 to 128 characters
        -- (relay-contract OpaqueIdSchema).
        CHECK ((kind = 'host') = (relay_device_id IS NULL)),
        CHECK (relay_device_id IS NULL OR length(relay_device_id) BETWEEN 1 AND 128)
      );
      CREATE INDEX IF NOT EXISTS credentials_relay_host_id ON credentials (relay_host_id);
    `)
  }

  // The version is max+1 over every credential this host has ever had, so a newer
  // credential always outranks an older one. One statement keeps it atomic, and it
  // returns the version it assigned.
  provision(args: {
    relayHostId: string
    kind: HomeRelayCredentialKind
    // null for a host credential; the paired relay device for invite and resume.
    relayDeviceId: string | null
    credentialHash: string
    expiresAtMs: number
    ownerSub: string
  }): number {
    if ((args.kind === 'host') !== (args.relayDeviceId === null)) {
      throw new Error('only client credentials carry a relay device, and they must')
    }
    if (!Number.isSafeInteger(args.expiresAtMs) || args.expiresAtMs < 0) {
      throw new Error('credential expiry must be a non-negative integer epoch ms')
    }
    if (args.ownerSub.length === 0) {
      throw new Error('credential owner must be non-empty')
    }
    // One owner per host: a host's credentials all belong to the account that owns it.
    if (this.hasForeignOwner(args.relayHostId, args.ownerSub)) {
      throw new Error(RELAY_HOST_OWNER_CONFLICT_MESSAGE)
    }
    const inserted = this.db
      .prepare(
        `INSERT INTO credentials
           (credential_hash, relay_host_id, kind, owner_sub, relay_device_id, credential_version,
            expires_at_ms)
         SELECT ?, ?, ?, ?, ?, COALESCE(MAX(credential_version), 0) + 1, ?
         FROM credentials WHERE relay_host_id = ?
         RETURNING credential_version`
      )
      .get(
        args.credentialHash,
        args.relayHostId,
        args.kind,
        args.ownerSub,
        args.relayDeviceId,
        args.expiresAtMs,
        args.relayHostId
      ) as { credential_version: number | bigint }
    return Number(inserted.credential_version)
  }

  admitResume(args: { presentedHash: string; nowMs: number }): HomeRelayCredentialBinding | null {
    const row = this.db
      .prepare(
        `SELECT ${BINDING_COLUMNS} FROM credentials
         WHERE credential_hash = ? AND kind = 'resume' AND revoked = 0 AND expires_at_ms >= ?`
      )
      .get(args.presentedHash, args.nowMs) as BindingRow | undefined
    return row ? toBinding(row) : null
  }

  // Read-only: the live, unconsumed invite for this hash and host, or null.
  findLiveInvite(
    presentedHash: string,
    relayHostId: string,
    nowMs: number
  ): HomeRelayCredentialBinding | null {
    const row = this.db
      .prepare(
        `SELECT ${BINDING_COLUMNS} FROM credentials
         WHERE credential_hash = ? AND relay_host_id = ? AND kind = 'invite' AND consumed = 0
           AND revoked = 0 AND expires_at_ms >= ?`
      )
      .get(presentedHash, relayHostId, nowMs) as BindingRow | undefined
    return row ? toBinding(row) : null
  }

  // Atomic: the UPDATE flips consumed only if still unconsumed, so concurrent
  // presenters cannot both succeed. An invite presented for another host or owner is
  // left unconsumed, so a misdial does not burn it.
  consumeInvite(args: {
    presentedHash: string
    relayHostId: string
    ownerSub: string
    nowMs: number
  }): HomeRelayCredentialBinding | null {
    const result = this.db
      .prepare(
        `UPDATE credentials SET consumed = 1
         WHERE credential_hash = ? AND relay_host_id = ? AND owner_sub = ? AND kind = 'invite'
           AND consumed = 0 AND revoked = 0 AND expires_at_ms >= ?`
      )
      .run(args.presentedHash, args.relayHostId, args.ownerSub, args.nowMs)
    if (Number(result.changes) !== 1) {
      return null
    }
    const row = this.db
      .prepare(`SELECT ${BINDING_COLUMNS} FROM credentials WHERE credential_hash = ?`)
      .get(args.presentedHash) as BindingRow
    return toBinding(row)
  }

  // The owner is required so a caller cannot admit a host without binding it to the
  // verified account (controller ruling R1: credential owner must equal the token sub).
  hasLiveHostCredential(relayHostId: string, ownerSub: string, nowMs: number): boolean {
    const row = this.db
      .prepare(
        `SELECT 1 AS live FROM credentials
         WHERE relay_host_id = ? AND owner_sub = ? AND kind = 'host' AND revoked = 0
           AND expires_at_ms >= ?
         LIMIT 1`
      )
      .get(relayHostId, ownerSub, nowMs)
    return row !== undefined
  }

  // The provisioning owner check: some credential of this host belongs to another account.
  hasForeignOwner(relayHostId: string, ownerSub: string): boolean {
    const row = this.db
      .prepare(
        'SELECT 1 AS found FROM credentials WHERE relay_host_id = ? AND owner_sub <> ? LIMIT 1'
      )
      .get(relayHostId, ownerSub)
    return row !== undefined
  }

  // The host has credentials, and every one belongs to this account (revoke, R5d-3).
  ownsHost(relayHostId: string, ownerSub: string): boolean {
    const own = this.db
      .prepare('SELECT 1 AS found FROM credentials WHERE relay_host_id = ? AND owner_sub = ? LIMIT 1')
      .get(relayHostId, ownerSub)
    return own !== undefined && !this.hasForeignOwner(relayHostId, ownerSub)
  }

  revoke(relayHostId: string): void {
    this.db.prepare('UPDATE credentials SET revoked = 1 WHERE relay_host_id = ?').run(relayHostId)
  }

  close(): void {
    this.db.close()
  }
}
