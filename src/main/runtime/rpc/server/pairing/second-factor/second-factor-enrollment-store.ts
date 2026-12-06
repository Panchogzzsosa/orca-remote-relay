import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import type { LockoutState } from './totp-attempt-lockout'

export type EnrollmentRecord = {
  seedBase32: string
  backupCodeHashes: string[]
  lockout: LockoutState
  verifiedDevices: Record<string, { lastVerifiedMs: number; lastAcceptedStep: number }>
}

// Why: encrypt/decrypt are injected so this module never touches Electron.
// Production callers must route them through guardedSafeStorage, not raw safeStorage.
export class SecondFactorEnrollmentStore {
  private readonly filePath: string
  private readonly encrypt: (plain: string) => Buffer
  private readonly decrypt: (cipher: Buffer) => string

  constructor(args: {
    filePath: string
    encrypt: (plain: string) => Buffer
    decrypt: (cipher: Buffer) => string
  }) {
    this.filePath = args.filePath
    this.encrypt = args.encrypt
    this.decrypt = args.decrypt
  }

  save(record: EnrollmentRecord): void {
    const tmpPath = `${this.filePath}.tmp`
    // Why: write-then-rename so a crash never leaves a torn file over the only seed copy.
    writeFileSync(tmpPath, this.encrypt(JSON.stringify(record)), { mode: 0o600 })
    renameSync(tmpPath, this.filePath)
  }

  load(): EnrollmentRecord | null {
    // Why: null means "not enrolled". A present-but-unreadable file must throw, or a
    // re-enrollment would overwrite the only copy of the seed.
    if (!existsSync(this.filePath)) {
      return null
    }
    const record: EnrollmentRecord = JSON.parse(this.decrypt(readFileSync(this.filePath)))
    return record
  }
}
