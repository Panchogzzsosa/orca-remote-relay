import { scrypt, timingSafeEqual } from 'node:crypto'

const ALPHABET = '23456789ABCDEFGHJKMNPQRSTVWXYZ'
const CODE_COUNT = 10
const CODE_SYMBOLS = 8
const SALT_BYTES = 16
const KEY_BYTES = 32
const SCRYPT_OPTIONS = { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }
const NORMALIZED_PATTERN = /^[23456789ABCDEFGHJKMNPQRSTVWXYZ]{8}$/

function scryptHash(normalized: string, salt: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(normalized, salt, KEY_BYTES, SCRYPT_OPTIONS, (error, key) =>
      error ? reject(error) : resolve(key)
    )
  })
}

function normalizeCode(code: string): string {
  return code.replace(/[\s-]/g, '').toUpperCase()
}

// The alphabet has 30 symbols, so masked values 30 and 31 are redrawn to stay unbiased.
function drawSymbols(randomBytes: (length: number) => Uint8Array): string {
  let symbols = ''
  let bytes = randomBytes(CODE_SYMBOLS)
  let cursor = 0
  while (symbols.length < CODE_SYMBOLS) {
    if (cursor === bytes.length) {
      bytes = randomBytes(CODE_SYMBOLS)
      cursor = 0
    }
    const index = bytes[cursor++] & 31
    if (index < ALPHABET.length) {
      symbols += ALPHABET[index]
    }
  }
  return symbols
}

export async function mintBackupCodes(randomBytes: (length: number) => Uint8Array): Promise<{
  plain: string[]
  hashes: string[]
}> {
  const plain: string[] = []
  const hashes: string[] = []
  for (let i = 0; i < CODE_COUNT; i++) {
    const symbols = drawSymbols(randomBytes)
    const salt = Buffer.from(randomBytes(SALT_BYTES))
    plain.push(`${symbols.slice(0, 4)}-${symbols.slice(4)}`)
    hashes.push(
      `scrypt$${salt.toString('hex')}$${(await scryptHash(symbols, salt)).toString('hex')}`
    )
  }
  return { plain, hashes }
}

export async function consumeBackupCode(hashes: string[], code: string): Promise<string[] | null> {
  const normalized = normalizeCode(code)
  if (!NORMALIZED_PATTERN.test(normalized)) {
    return null
  }
  let matchIndex = -1
  for (let i = 0; i < hashes.length; i++) {
    const [scheme, saltHex, hashHex] = hashes[i].split('$')
    if (scheme !== 'scrypt' || !saltHex || !hashHex) {
      continue
    }
    const expected = Buffer.from(hashHex, 'hex')
    const actual = await scryptHash(normalized, Buffer.from(saltHex, 'hex'))
    if (expected.length === actual.length && timingSafeEqual(expected, actual) && matchIndex < 0) {
      matchIndex = i
    }
  }
  return matchIndex < 0 ? null : hashes.filter((_, i) => i !== matchIndex)
}
