import { randomBytes } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { consumeBackupCode, mintBackupCodes } from './backup-codes'

describe('backup codes', () => {
  it('stores hashes that reveal neither the code nor its normalized form', () => {
    const { plain, hashes } = mintBackupCodes(randomBytes)
    expect(plain).toHaveLength(10)
    expect(hashes).toHaveLength(10)
    for (let i = 0; i < plain.length; i++) {
      expect(plain[i]).toMatch(/^[^-]{4}-[^-]{4}$/)
      expect(hashes[i]).not.toContain(plain[i])
      expect(hashes[i]).not.toContain(plain[i].replace('-', ''))
    }
    expect(new Set(hashes).size).toBe(10)
  })

  it('accepts a code once, in any case and with or without the hyphen', () => {
    const { plain, hashes } = mintBackupCodes(randomBytes)
    const remaining = consumeBackupCode(hashes, ` ${plain[3].toLowerCase().replace('-', ' ')} `)
    expect(remaining).toEqual(hashes.filter((_, i) => i !== 3))
    expect(consumeBackupCode(remaining!, plain[3])).toBeNull()
    expect(consumeBackupCode(remaining!, plain[4])).not.toBeNull()
  })

  it('rejects codes that are not in the stored list', () => {
    const { hashes } = mintBackupCodes(randomBytes)
    expect(consumeBackupCode(hashes, 'ZZZZ-ZZZZ')).toBeNull()
  })
})
