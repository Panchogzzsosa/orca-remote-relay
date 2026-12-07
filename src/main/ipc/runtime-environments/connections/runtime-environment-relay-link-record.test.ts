import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import type { SharedHostLinkEntry } from '../../../../shared/remote-runtime/relay/client/shared-host-relay-link'
import {
  _resetSecretStoreForTests,
  setSecretStore
} from '../../../../shared/secure-storage/secret-store'
import {
  _forgetRelayLinkRecordsForTests,
  flushRelayLinkRecords,
  getRelayLinksPath,
  loadRelayLinkRecords
} from './runtime-environment-relay-link-record'
import {
  forgetSavedRelayLink,
  persistedRelayLinkStore
} from './runtime-environment-relay-link-store'

const RESUME_TOKEN = 'resume-token-7f3a9c1e5b2d8f4a6c0e'
const RESUME_HASH = 'resume-hash-2b4d6f8a0c1e3a5c7e9b'
const PENDING_TOKEN = 'pending-token-9e8d7c6b5a4f3e2d1c0b'
const ENTRY: SharedHostLinkEntry = {
  resume: {
    token: RESUME_TOKEN,
    hash: RESUME_HASH,
    version: 1,
    relay: { cellUrl: 'https://c1.relay.test', relayHostId: 'H'.repeat(16) }
  },
  pendingResume: { token: PENDING_TOKEN, hash: 'pending-hash-1a2b3c4d', reqId: 'req-1' }
}

// Reversible but unreadable: each byte flipped, as a keyring's cipher hides the text.
const flip = (bytes: Buffer): Buffer => Buffer.from(bytes.map((byte) => byte ^ 0xa5))

let userDataPath: string
beforeEach(() => {
  userDataPath = mkdtempSync(join(tmpdir(), 'orca-relay-link-record-'))
  setSecretStore({
    isEncryptionAvailable: () => true,
    encryptString: (text) => flip(Buffer.from(text, 'utf8')),
    decryptString: (cipher) => flip(cipher).toString('utf8'),
    describeProtectionGap: () => null
  })
})
afterEach(() => {
  _forgetRelayLinkRecordsForTests()
  _resetSecretStoreForTests()
  rmSync(userDataPath, { recursive: true, force: true })
})

// Everything saved reaches disk, then the app restarts: what it knew is gone; the file is read again.
async function restart(): Promise<void> {
  await flushRelayLinkRecords(userDataPath)
  _forgetRelayLinkRecordsForTests()
  await loadRelayLinkRecords(userDataPath)
}

// A store as the app builds one after a restart: an empty cache, nothing staged in memory.
function freshStore(identity = 'device-token-1') {
  return persistedRelayLinkStore({
    userDataPath: () => userDataPath,
    environmentId: 'env-1',
    identity,
    cache: new Map(),
    staged: () => undefined,
    rebuild: (persisted) => persisted,
    assertStorable: () => {}
  })
}

describe('a saved relay server keeps its resume credential across a restart (R16-14)', () => {
  it('reads it back from disk, where it is sealed', async () => {
    await loadRelayLinkRecords(userDataPath)
    freshStore().save(ENTRY)
    await restart()

    expect(freshStore().entry()).toEqual(ENTRY)
    const onDisk = readFileSync(getRelayLinksPath(userDataPath), 'utf8')
    for (const secret of [RESUME_TOKEN, RESUME_HASH, PENDING_TOKEN]) {
      expect(onDisk).not.toContain(secret)
    }
    // A re-paired server (another token) never reads the old pairing's credential.
    expect(freshStore('device-token-2').entry()).toBeUndefined()
  })

  it('drops a refused resume on disk too', async () => {
    await loadRelayLinkRecords(userDataPath)
    freshStore().save(ENTRY)
    await restart()
    freshStore().save({ ...ENTRY, resume: undefined })
    await restart()

    expect(freshStore().entry()?.resume).toBeUndefined()
  })
})

describe('a saved pending resume keeps the cell it dials (R16-19)', () => {
  it('reads the pending resume’s cell back after a restart', async () => {
    await loadRelayLinkRecords(userDataPath)
    const relay = { cellUrl: 'https://c7.relay.test', relayHostId: 'H'.repeat(16) }
    freshStore().save({ pendingResume: { token: PENDING_TOKEN, hash: 'h', reqId: 'r', relay } })
    await restart()

    expect(freshStore().entry()?.pendingResume?.relay).toEqual(relay)
  })
})

describe('a removed or re-paired relay server leaves no sealed record behind', () => {
  it('deletes the record from the file when its server is removed', async () => {
    await loadRelayLinkRecords(userDataPath)
    freshStore().save(ENTRY)
    await flushRelayLinkRecords(userDataPath)
    expect(readFileSync(getRelayLinksPath(userDataPath), 'utf8')).toContain('env-1')

    await forgetSavedRelayLink(userDataPath, 'env-1')
    await restart()

    expect(JSON.parse(readFileSync(getRelayLinksPath(userDataPath), 'utf8')).links).toEqual({})
    expect(freshStore().entry()).toBeUndefined()
  })

  it('deletes the old pairing’s record when a new link replaced it', async () => {
    await loadRelayLinkRecords(userDataPath)
    freshStore('device-token-1').save(ENTRY)

    await forgetSavedRelayLink(userDataPath, 'env-1', 'device-token-2')
    await restart()

    expect(JSON.parse(readFileSync(getRelayLinksPath(userDataPath), 'utf8')).links).toEqual({})
  })

  it('keeps the new pairing’s own record when a new link replaced the old one', async () => {
    await loadRelayLinkRecords(userDataPath)
    freshStore('device-token-2').save(ENTRY)

    await forgetSavedRelayLink(userDataPath, 'env-1', 'device-token-2')
    await restart()

    expect(freshStore('device-token-2').entry()).toEqual(ENTRY)
  })
})
