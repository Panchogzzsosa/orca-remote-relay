import { DatabaseSync } from 'node:sqlite'

export type HomeRelayCredentialKind = 'invite' | 'resume'

type Binding = { relayHostId: string }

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
        kind TEXT NOT NULL CHECK (kind IN ('invite', 'resume')),
        expires_at_ms INTEGER,
        consumed INTEGER NOT NULL DEFAULT 0,
        revoked INTEGER NOT NULL DEFAULT 0
      );
      CREATE INDEX IF NOT EXISTS credentials_relay_host_id ON credentials (relay_host_id);
    `)
  }

  provision(args: {
    relayHostId: string
    kind: HomeRelayCredentialKind
    credentialHash: string
    expiresAtMs: number | null
  }): void {
    this.db
      .prepare(
        'INSERT INTO credentials (credential_hash, relay_host_id, kind, expires_at_ms) VALUES (?, ?, ?, ?)'
      )
      .run(args.credentialHash, args.relayHostId, args.kind, args.expiresAtMs)
  }

  admitResume(args: { presentedHash: string; nowMs: number }): Binding | null {
    const row = this.db
      .prepare(
        `SELECT relay_host_id FROM credentials
         WHERE credential_hash = ? AND kind = 'resume' AND revoked = 0
           AND (expires_at_ms IS NULL OR expires_at_ms >= ?)`
      )
      .get(args.presentedHash, args.nowMs) as { relay_host_id: string } | undefined
    return row ? { relayHostId: row.relay_host_id } : null
  }

  // Atomic: the UPDATE flips consumed only if still unconsumed, so concurrent
  // presenters cannot both succeed.
  consumeInvite(args: { presentedHash: string; nowMs: number }): Binding | null {
    const result = this.db
      .prepare(
        `UPDATE credentials SET consumed = 1
         WHERE credential_hash = ? AND kind = 'invite' AND consumed = 0 AND revoked = 0
           AND (expires_at_ms IS NULL OR expires_at_ms >= ?)`
      )
      .run(args.presentedHash, args.nowMs)
    if (Number(result.changes) !== 1) {
      return null
    }
    const row = this.db
      .prepare('SELECT relay_host_id FROM credentials WHERE credential_hash = ?')
      .get(args.presentedHash) as { relay_host_id: string }
    return { relayHostId: row.relay_host_id }
  }

  revoke(relayHostId: string): void {
    this.db.prepare('UPDATE credentials SET revoked = 1 WHERE relay_host_id = ?').run(relayHostId)
  }

  close(): void {
    this.db.close()
  }
}
