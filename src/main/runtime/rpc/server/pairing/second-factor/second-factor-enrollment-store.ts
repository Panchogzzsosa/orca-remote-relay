import { open, readFile, rename, rm } from 'node:fs/promises'
import type { LockoutState } from './totp-attempt-lockout'

export type EnrollmentRecord = {
  seedBase32: string
  backupCodeHashes: string[]
  lockout: LockoutState
  verifiedDevices: Record<string, { lastVerifiedMs: number; lastAcceptedStep: number }>
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value)
}

function isEnrollmentRecord(value: unknown): value is EnrollmentRecord {
  if (!isObject(value)) {
    return false
  }
  const { seedBase32, backupCodeHashes, lockout, verifiedDevices } = value
  if (typeof seedBase32 !== 'string') {
    return false
  }
  if (!Array.isArray(backupCodeHashes) || !backupCodeHashes.every((h) => typeof h === 'string')) {
    return false
  }
  if (
    !isObject(lockout) ||
    typeof lockout.consecutiveFailures !== 'number' ||
    !Number.isInteger(lockout.consecutiveFailures) ||
    lockout.consecutiveFailures < 0 ||
    !(lockout.lockedUntilMs === null || isFiniteNumber(lockout.lockedUntilMs))
  ) {
    return false
  }
  if (!isObject(verifiedDevices)) {
    return false
  }
  return Object.values(verifiedDevices).every(
    (d) => isObject(d) && isFiniteNumber(d.lastVerifiedMs) && isFiniteNumber(d.lastAcceptedStep)
  )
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

  async save(record: EnrollmentRecord): Promise<void> {
    const tmpPath = `${this.filePath}.tmp`
    const data = this.encrypt(JSON.stringify(record))
    // Why: a leftover tmp keeps its old mode; removing it makes 0600 apply to a new file.
    await rm(tmpPath, { force: true })
    const handle = await open(tmpPath, 'wx', 0o600)
    try {
      await handle.writeFile(data)
      // Why: fsync before rename so a crash cannot publish a file whose data is not on disk.
      // On macOS fsync does not flush the drive cache; that is a platform limit.
      await handle.sync()
    } finally {
      await handle.close()
    }
    // Why: rename is atomic, so a crash never leaves a torn file over the only seed copy.
    await rename(tmpPath, this.filePath)
  }

  /** Never reads the file, so a corrupt or undecryptable record can still be reset. */
  async clear(): Promise<void> {
    await rm(this.filePath, { force: true })
    await rm(`${this.filePath}.tmp`, { force: true })
  }

  async load(): Promise<EnrollmentRecord | null> {
    let cipher: Buffer
    try {
      cipher = await readFile(this.filePath)
    } catch (error) {
      // Why: null means "not enrolled", so only a missing file may return it. Anything
      // else must throw or a re-enrollment would overwrite the only copy of the seed.
      if (isObject(error) && error.code === 'ENOENT') {
        return null
      }
      throw error
    }
    const parsed: unknown = JSON.parse(this.decrypt(cipher))
    // Why: a missing lockout field would load as undefined and isLocked would fail open.
    if (!isEnrollmentRecord(parsed)) {
      throw new Error('Second-factor enrollment file has an invalid shape')
    }
    return parsed
  }
}
