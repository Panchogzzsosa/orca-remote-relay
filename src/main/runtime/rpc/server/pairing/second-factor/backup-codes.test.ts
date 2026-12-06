import { randomBytes } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { consumeBackupCode, mintBackupCodes } from './backup-codes'

describe('backup codes', () => {
  it('stores hashes that reveal neither the code nor its normalized form', async () => {
    const { plain, hashes } = await mintBackupCodes(randomBytes)
    expect(plain).toHaveLength(10)
    expect(hashes).toHaveLength(10)
    for (let i = 0; i < plain.length; i++) {
      expect(plain[i]).toMatch(/^[^-]{4}-[^-]{4}$/)
      expect(hashes[i]).not.toContain(plain[i])
      expect(hashes[i]).not.toContain(plain[i].replace('-', ''))
    }
    expect(new Set(hashes).size).toBe(10)
  })

  it('accepts a code once, in any case and with or without the hyphen', async () => {
    const { plain, hashes } = await mintBackupCodes(randomBytes)
    const remaining = await consumeBackupCode(
      hashes,
      ` ${plain[3].toLowerCase().replace('-', ' ')} `
    )
    expect(remaining).toEqual(hashes.filter((_, i) => i !== 3))
    expect(await consumeBackupCode(remaining!, plain[3])).toBeNull()
    expect(await consumeBackupCode(remaining!, plain[4])).not.toBeNull()
  })

  it('rejects codes that are not in the stored list', async () => {
    const { hashes } = await mintBackupCodes(randomBytes)
    expect(await consumeBackupCode(hashes, 'ZZZZ-ZZZZ')).toBeNull()
  })
})
