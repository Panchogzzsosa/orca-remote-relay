import '../../../../shared/remote-runtime/host-store/environment-store-worker-test-fixture'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { getPreferredPairedRuntimeConnection } from '../../../../shared/remote-runtime/host-catalog/runtime-environments'
import { resolveEnvironment } from '../../../../shared/remote-runtime/host-store/runtime-environment-store'
import { getEnvironmentStorePath } from '../../../../shared/remote-runtime/host-store/runtime-environment-store-records'
import { encodePairingOffer } from '../../../../shared/remote-runtime/pairing/pairing'
import { pairedRuntimeConnectionToken } from '../../../../shared/remote-runtime/pairing/paired-runtime-connection'
import type { RuntimeStatus } from '../../../../shared/remote-runtime/session-graph/runtime-session-contracts'
import {
  _resetSecretStoreForTests,
  setSecretStore
} from '../../../../shared/secure-storage/secret-store'
import { saveVerifiedRelayPairing } from './runtime-environment-pairing-verification'

// The token the exchange returned; hex, as a real one is.
const TOKEN = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718'
const RELAY_ENDPOINT = `orca-relay:${btoa(
  JSON.stringify({
    cellUrl: 'https://c1.relay.test',
    relayHostId: 'H'.repeat(16),
    directorUrl: 'https://relay.test'
  })
)}`
const STATUS: RuntimeStatus = {
  runtimeId: 'runtime-1',
  rendererGraphEpoch: 0,
  graphStatus: 'ready',
  authoritativeWindowId: null,
  liveTabCount: 0,
  liveLeafCount: 0
}

// Reversible but unreadable: each byte flipped, as a keyring's cipher hides the text.
const flip = (bytes: Buffer): Buffer => Buffer.from(bytes.map((byte) => byte ^ 0xa5))

let userDataPath: string
beforeEach(() => {
  userDataPath = mkdtempSync(join(tmpdir(), 'orca-relay-token-seal-'))
})
afterEach(() => {
  _resetSecretStoreForTests()
  rmSync(userDataPath, { recursive: true, force: true })
})

describe('a saved relay pairing seals its token (R16-12)', () => {
  it('writes no plaintext token, and the connection reads the token back', async () => {
    setSecretStore({
      isEncryptionAvailable: () => true,
      encryptString: (text) => flip(Buffer.from(text, 'utf8')),
      decryptString: (cipher) => flip(cipher).toString('utf8'),
      describeProtectionGap: () => null
    })
    const saved = await saveVerifiedRelayPairing(userDataPath, {
      name: 'Mac',
      pairingCode: encodePairingOffer({
        v: 2,
        endpoint: RELAY_ENDPOINT,
        deviceToken: TOKEN,
        publicKeyB64: Buffer.alloc(32, 9).toString('base64'),
        scope: 'runtime'
      }),
      runtimeStatus: STATUS
    })
    expect(saved.ok).toBe(true)

    expect(readFileSync(getEnvironmentStorePath(userDataPath), 'utf8')).not.toContain(TOKEN)
    const environment = await resolveEnvironment(userDataPath, 'Mac')
    expect(pairedRuntimeConnectionToken(getPreferredPairedRuntimeConnection(environment))).toBe(
      TOKEN
    )
  })

  it('refuses to save without a keyring, rather than in plain text', async () => {
    _resetSecretStoreForTests()
    const saved = await saveVerifiedRelayPairing(userDataPath, {
      name: 'Mac',
      pairingCode: encodePairingOffer({
        v: 2,
        endpoint: RELAY_ENDPOINT,
        deviceToken: TOKEN,
        publicKeyB64: Buffer.alloc(32, 9).toString('base64'),
        scope: 'runtime'
      }),
      runtimeStatus: STATUS
    })
    expect(saved).toMatchObject({ ok: false, kind: 'environment-save-failed' })
  })
})
