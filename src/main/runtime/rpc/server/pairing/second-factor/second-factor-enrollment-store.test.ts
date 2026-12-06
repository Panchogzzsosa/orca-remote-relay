import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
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
const decrypt = (cipher: Buffer): string => {
  const plain = Buffer.from(cipher.map((b) => b ^ KEY)).toString('utf8')
  JSON.parse(plain) // mimic a real codec rejecting garbage
  return plain
}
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

  it('round-trips a record and writes it with mode 0600', () => {
    const store = new SecondFactorEnrollmentStore({ filePath, encrypt, decrypt })
    store.save(record)
    expect(store.load()).toEqual(record)
    if (process.platform !== 'win32') {
      expect(statSync(filePath).mode & 0o777).toBe(0o600)
    }
  })

  it('never writes the seed in plaintext', () => {
    new SecondFactorEnrollmentStore({ filePath, encrypt, decrypt }).save(record)
    expect(readFileSync(filePath).includes(Buffer.from(record.seedBase32))).toBe(false)
  })

  it('returns null only when the file is absent', () => {
    expect(new SecondFactorEnrollmentStore({ filePath, encrypt, decrypt }).load()).toBeNull()
  })

  it('throws when an existing file fails to decrypt or parse', () => {
    new SecondFactorEnrollmentStore({ filePath, encrypt, decrypt }).save(record)
    expect(() =>
      new SecondFactorEnrollmentStore({ filePath, encrypt, decrypt: failingDecrypt }).load()
    ).toThrow()
    writeFileSync(filePath, encrypt('not json'))
    expect(() => new SecondFactorEnrollmentStore({ filePath, encrypt, decrypt }).load()).toThrow()
  })
})
