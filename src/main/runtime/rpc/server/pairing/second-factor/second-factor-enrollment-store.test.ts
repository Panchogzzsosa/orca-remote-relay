import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import {
  SecondFactorEnrollmentStore,
  type EnrollmentRecord
} from './second-factor-enrollment-store'

// Reversible test codec: XOR with a key byte, so the bytes are not plaintext.
const KEY = 0x5a
const encrypt = (plain: string): Buffer =>
  Buffer.from(Buffer.from(plain, 'utf8').map((b) => b ^ KEY))
const decrypt = (cipher: Buffer): string => Buffer.from(cipher.map((b) => b ^ KEY)).toString('utf8')
const failingDecrypt = (): string => {
  throw new Error('decrypt failed')
}

const record: EnrollmentRecord = {
  seedBase32: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
  backupCodeHashes: ['hash-a', 'hash-b'],
  lockout: { consecutiveFailures: 2, lockedUntilMs: null },
  verifiedDevices: { 'device-1': { lastVerifiedMs: 1000, lastAcceptedStep: 42 } }
}

describe('SecondFactorEnrollmentStore', () => {
  let dir: string
  let filePath: string
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'sf-store-'))
    filePath = join(dir, 'enrollment.bin')
  })
  afterEach(() => rmSync(dir, { recursive: true, force: true }))

  const make = (d = decrypt) => new SecondFactorEnrollmentStore({ filePath, encrypt, decrypt: d })

  it('round-trips a record and writes it with mode 0600', async () => {
    const store = make()
    await store.save(record)
    expect(await store.load()).toEqual(record)
    if (process.platform !== 'win32') {
      expect(statSync(filePath).mode & 0o777).toBe(0o600)
    }
  })

  it('writes exactly the encrypt output and never the seed in plaintext', async () => {
    await make().save(record)
    const bytes = readFileSync(filePath)
    expect(bytes.equals(encrypt(JSON.stringify(record)))).toBe(true)
    expect(bytes.includes(Buffer.from(record.seedBase32))).toBe(false)
  })

  it('applies 0600 even when a loose leftover tmp file exists', async () => {
    writeFileSync(`${filePath}.tmp`, 'stale', { mode: 0o644 })
    await make().save(record)
    if (process.platform !== 'win32') {
      expect(statSync(filePath).mode & 0o777).toBe(0o600)
    }
  })

  it('returns null only when the file is absent', async () => {
    expect(await make().load()).toBeNull()
  })

  it('throws on non-ENOENT read errors', async () => {
    mkdirSync(filePath)
    await expect(make().load()).rejects.toThrow()
  })

  it('throws when an existing file fails to decrypt or parse', async () => {
    await make().save(record)
    await expect(make(failingDecrypt).load()).rejects.toThrow()
    writeFileSync(filePath, encrypt('not json'))
    await expect(make().load()).rejects.toThrow()
  })

  it('clear removes a corrupt record without reading it, and is idempotent', async () => {
    const store = make(failingDecrypt)
    writeFileSync(filePath, 'not an enrollment')
    await store.clear()
    expect(await store.load()).toBeNull()
    await store.clear()
    expect(await store.load()).toBeNull()
  })

  it('throws when the record shape is invalid', async () => {
    const { lockedUntilMs: _omit, ...badLockout } = record.lockout
    writeFileSync(filePath, encrypt(JSON.stringify({ ...record, lockout: badLockout })))
    await expect(make().load()).rejects.toThrow()
  })
})
