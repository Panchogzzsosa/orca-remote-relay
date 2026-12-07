// Mac enrollment: only confirmed seeds reach disk, reset denies, confirmation has its own lockout.
import { randomBytes as cryptoRandomBytes } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { RelayConnectionRegistry } from './relay-connection-registry'
import { SecondFactorEnrollment } from './second-factor-enrollment'
import {
  SecondFactorEnrollmentStore,
  type EnrollmentRecord
} from './second-factor-enrollment-store'
import { refuseRelayPairedCall } from './second-factor-gate'
import { SecondFactorEnrollmentSlot } from './second-factor-verifier'
import { LOCKOUT_MS } from '../../../../../../shared/remote-runtime/pairing/second-factor-enrollment-contract'
import { totpCodeAt } from './totp-code'

const KEY = 0x5a
const encrypt = (plain: string): Buffer =>
  Buffer.from(Buffer.from(plain, 'utf8').map((b) => b ^ KEY))
const decrypt = (cipher: Buffer): string => Buffer.from(cipher.map((b) => b ^ KEY)).toString('utf8')

// RFC 6238's SHA-1 seed, "12345678901234567890"; base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ.
const SEED_A = Buffer.from('12345678901234567890', 'ascii')
const SEED_B = Buffer.from('abcdefghijabcdefghij', 'ascii')
const NOW_MS = 1_800_000_000_000
// Not the code of SEED_A or SEED_B at NOW_MS or its neighbouring steps.
const WRONG_CODE = '000000'

const codeAt = (seed: Uint8Array, ms: number) => totpCodeAt(seed, Math.floor(ms / 1000))

describe('SecondFactorEnrollment', () => {
  let dir: string
  let filePath: string
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'sf-enroll-'))
    filePath = join(dir, 'second-factor-enrollment.bin')
  })
  afterEach(() => rmSync(dir, { recursive: true, force: true }))

  function harness(
    seeds: Uint8Array[],
    options: { clearFails?: boolean; platform?: NodeJS.Platform } = {}
  ) {
    let nowMs = NOW_MS
    const lines: string[] = []
    const fileStore = new SecondFactorEnrollmentStore({ filePath, encrypt, decrypt })
    const store = {
      load: () => fileStore.load(),
      save: (record: EnrollmentRecord) => fileStore.save(record),
      clear: async () => {
        if (options.clearFails) {
          throw new Error('EACCES')
        }
        await fileStore.clear()
      }
    }
    const connections = new RelayConnectionRegistry({ readLastVerifiedMs: () => undefined })
    const slot = new SecondFactorEnrollmentSlot({
      nowMs: () => nowMs,
      log: (line) => lines.push(line),
      connections
    })
    slot.attachStore(store)
    const pendingSeeds = [...seeds]
    const enrollment = new SecondFactorEnrollment({
      slot,
      connections,
      isSecureStorageAvailable: () => true,
      platform: options.platform ?? 'darwin',
      // The 20-byte draw is the seed; backup codes draw 8 and 16 bytes.
      randomBytes: (length) => (length === 20 ? pendingSeeds.shift()! : cryptoRandomBytes(length)),
      nowMs: () => nowMs,
      log: (line) => lines.push(line)
    })
    return { store, connections, slot, enrollment, lines, setNow: (ms: number) => (nowMs = ms) }
  }

  it('writes nothing and leaves the slot null on a wrong confirm code', async () => {
    const { enrollment, slot } = harness([SEED_A])
    expect(await enrollment.enroll()).toEqual({
      ok: true,
      otpauthUri:
        'otpauth://totp/Orca:remote-access?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Orca&algorithm=SHA1&digits=6&period=30'
    })
    expect([-30_000, 0, 30_000].map((d) => codeAt(SEED_A, NOW_MS + d))).not.toContain(WRONG_CODE)
    expect(await enrollment.confirm(WRONG_CODE)).toEqual({ ok: false, reason: 'invalid-code' })
    expect(existsSync(filePath)).toBe(false)
    expect(slot.current()).toBeNull()
    expect(enrollment.status()).toEqual({
      supported: true,
      enrolled: false,
      pendingEnrollment: true,
      resetPending: false,
      storage: 'ready'
    })
  })

  it('saves a confirmed record with 10 backup hashes and no plain code, then fills the slot', async () => {
    const { enrollment, slot, store, lines } = harness([SEED_A])
    await enrollment.enroll()
    const result = await enrollment.confirm(codeAt(SEED_A, NOW_MS))
    if (!result.ok) {
      throw new Error(`confirm refused: ${result.reason}`)
    }
    expect(result.backupCodes).toHaveLength(10)

    const saved = await store.load()
    expect(saved?.seedBase32).toBe('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')
    expect(saved?.backupCodeHashes).toHaveLength(10)
    expect(saved?.lockout).toEqual({ consecutiveFailures: 0, lockedUntilMs: null })
    expect(saved?.verifiedDevices).toEqual({})
    const plainFile = decrypt(readFileSync(filePath))
    for (const code of result.backupCodes) {
      expect(plainFile).not.toContain(code)
      expect(plainFile).not.toContain(code.replace('-', ''))
    }
    expect(slot.current()).toEqual(saved)
    expect(enrollment.status()).toEqual({
      supported: true,
      enrolled: true,
      pendingEnrollment: false,
      resetPending: false,
      storage: 'ready'
    })
    // Never log a code, the seed or a backup code.
    const logged = lines.join('\n')
    expect(logged).not.toContain('GEZDGNBVGY3TQOJQ')
    expect(logged).not.toContain(codeAt(SEED_A, NOW_MS))
    for (const code of result.backupCodes) {
      expect(logged).not.toContain(code)
    }
  })

  it('reset removes the record, leaves the slot null and closes every relay socket', async () => {
    const { enrollment, slot, connections } = harness([SEED_A])
    await enrollment.enroll()
    expect((await enrollment.confirm(codeAt(SEED_A, NOW_MS))).ok).toBe(true)
    const closed: [number, string][] = []
    const socket = { close: (code: number, reason: string) => closed.push([code, reason]) }
    connections.register('device-1', socket)
    connections.register('device-2', { ...socket })

    expect(await enrollment.reset()).toEqual({ ok: true })
    expect(existsSync(filePath)).toBe(false)
    expect(slot.current()).toBeNull()
    expect(closed).toEqual([
      [4001, 'second-factor-expired'],
      [4001, 'second-factor-expired']
    ])
    expect(
      refuseRelayPairedCall(
        { relayPaired: true, framing: 'v2', relayDeviceId: 'device-1' },
        { method: 'terminal.create' },
        slot.current(),
        NOW_MS
      )?.[0]
    ).toBe('second-factor-required')
    expect(enrollment.status()).toEqual({
      supported: true,
      enrolled: false,
      pendingEnrollment: false,
      resetPending: false,
      storage: 'ready'
    })

    // A corrupt file still resets, and resetting again is harmless.
    writeFileSync(filePath, 'not an enrollment')
    expect(await enrollment.reset()).toEqual({ ok: true })
    expect(existsSync(filePath)).toBe(false)
    expect(await enrollment.reset()).toEqual({ ok: true })
  })

  it('refuses to enroll off macOS and writes nothing', async () => {
    const { enrollment, slot } = harness([SEED_A], { platform: 'linux' })
    expect(await enrollment.enroll()).toEqual({ ok: false, reason: 'platform-unsupported' })
    expect(await enrollment.confirm(codeAt(SEED_A, NOW_MS))).toEqual({
      ok: false,
      reason: 'platform-unsupported'
    })
    expect(existsSync(filePath)).toBe(false)
    expect(slot.current()).toBeNull()
    expect(enrollment.status()).toEqual({
      supported: false,
      enrolled: false,
      pendingEnrollment: false,
      resetPending: false,
      storage: 'ready'
    })
  })

  it('a failed reset keeps the old enrollment revoked in this process', async () => {
    const { enrollment, slot, connections } = harness([SEED_A], { clearFails: true })
    await enrollment.enroll()
    expect((await enrollment.confirm(codeAt(SEED_A, NOW_MS))).ok).toBe(true)
    const closed: [number, string][] = []
    connections.register('device-1', {
      close: (code: number, reason: string) => closed.push([code, reason])
    })

    expect(await enrollment.reset()).toEqual({ ok: false, reason: 'reset-failed' })
    expect(existsSync(filePath)).toBe(true)
    expect(closed).toEqual([[4001, 'second-factor-expired']])
    // The old seed's code must not lazy-load the record back from disk.
    expect((await slot.verify('device-1', codeAt(SEED_A, NOW_MS))).ok).toBe(false)
    expect(
      refuseRelayPairedCall(
        { relayPaired: true, framing: 'v2', relayDeviceId: 'device-1' },
        { method: 'terminal.create' },
        slot.current(),
        NOW_MS
      )?.[0]
    ).toBe('second-factor-required')
    expect(enrollment.status()).toMatchObject({ enrolled: false, resetPending: true })
  })

  it('status reports unreadable while a lazy load fails, and ready once it succeeds', async () => {
    const { enrollment, slot, store, setNow } = harness([SEED_A])
    await enrollment.enroll()
    expect((await enrollment.confirm(codeAt(SEED_A, NOW_MS))).ok).toBe(true)
    const saved = await store.load()
    // Reattaching empties the slot, so the next verify lazy-loads from disk.
    slot.attachStore(store)
    writeFileSync(filePath, 'not an enrollment')
    expect(await slot.verify('device-1', codeAt(SEED_A, NOW_MS))).toEqual({
      ok: false,
      reason: 'unavailable'
    })
    expect(enrollment.status()).toEqual({
      supported: true,
      enrolled: false,
      pendingEnrollment: false,
      resetPending: false,
      storage: 'unreadable'
    })

    await store.save(saved!)
    setNow(NOW_MS + 30_000)
    expect(await slot.verify('device-1', codeAt(SEED_A, NOW_MS + 30_000))).toEqual({ ok: true })
    expect(enrollment.status()).toEqual({
      supported: true,
      enrolled: true,
      pendingEnrollment: false,
      resetPending: false,
      storage: 'ready'
    })
  })

  it('after a reset, a new confirm installs a record that verifies', async () => {
    const { enrollment, slot, setNow } = harness([SEED_A, SEED_B])
    await enrollment.enroll()
    expect((await enrollment.confirm(codeAt(SEED_A, NOW_MS))).ok).toBe(true)
    expect(await enrollment.reset()).toEqual({ ok: true })

    await enrollment.enroll()
    expect((await enrollment.confirm(codeAt(SEED_B, NOW_MS))).ok).toBe(true)
    setNow(NOW_MS + 30_000)
    expect(await slot.verify('device-1', codeAt(SEED_B, NOW_MS + 30_000))).toEqual({ ok: true })
    expect(
      refuseRelayPairedCall(
        { relayPaired: true, framing: 'v2', relayDeviceId: 'device-1' },
        { method: 'terminal.create' },
        slot.current(),
        NOW_MS + 30_000
      )
    ).toBeNull()
  })

  it('locks confirmation for 15 minutes after five wrong codes', async () => {
    const { enrollment, setNow } = harness([SEED_A, SEED_A])
    await enrollment.enroll()
    const results: unknown[] = []
    for (let i = 0; i < 5; i++) {
      results.push(await enrollment.confirm(WRONG_CODE))
    }
    expect(results).toEqual([
      { ok: false, reason: 'invalid-code' },
      { ok: false, reason: 'invalid-code' },
      { ok: false, reason: 'invalid-code' },
      { ok: false, reason: 'invalid-code' },
      { ok: false, reason: 'locked' }
    ])
    expect(await enrollment.confirm(codeAt(SEED_A, NOW_MS))).toEqual({
      ok: false,
      reason: 'locked'
    })
    // Neither a reset nor a new enroll lifts the lock.
    await enrollment.reset()
    await enrollment.enroll()
    setNow(NOW_MS + LOCKOUT_MS - 1)
    expect(await enrollment.confirm(codeAt(SEED_A, NOW_MS + LOCKOUT_MS - 1))).toEqual({
      ok: false,
      reason: 'locked'
    })
    setNow(NOW_MS + LOCKOUT_MS)
    expect((await enrollment.confirm(codeAt(SEED_A, NOW_MS + LOCKOUT_MS))).ok).toBe(true)
  })

  it('a second enroll before confirm stops the first seed from confirming', async () => {
    const { enrollment } = harness([SEED_A, SEED_B])
    await enrollment.enroll()
    expect(await enrollment.enroll()).toEqual({
      ok: true,
      otpauthUri:
        'otpauth://totp/Orca:remote-access?secret=MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK&issuer=Orca&algorithm=SHA1&digits=6&period=30'
    })
    expect(await enrollment.confirm(codeAt(SEED_A, NOW_MS))).toEqual({
      ok: false,
      reason: 'invalid-code'
    })
    expect((await enrollment.confirm(codeAt(SEED_B, NOW_MS))).ok).toBe(true)
  })
})
