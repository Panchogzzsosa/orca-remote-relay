import '../../../../shared/remote-runtime/host-store/environment-store-worker-test-fixture'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { getPreferredPairedRuntimeConnection } from '../../../../shared/remote-runtime/host-catalog/runtime-environments'
import { getEnvironmentStorePath } from '../../../../shared/remote-runtime/host-store/runtime-environment-store-records'
import { encodePairingOffer } from '../../../../shared/remote-runtime/pairing/pairing'
import { pairedRuntimeConnectionToken } from '../../../../shared/remote-runtime/pairing/paired-runtime-connection'
import type { RuntimeStatus } from '../../../../shared/remote-runtime/session-graph/runtime-session-contracts'
import {
  _resetSecretStoreForTests,
  setSecretStore
} from '../../../../shared/secure-storage/secret-store'
import { saveVerifiedRelayPairing } from './runtime-environment-pairing-verification'
import { sealedRelayPairingCode } from './runtime-environment-relay-pairing-code-seal'
import {
  addEnvironmentFromPairingCode,
  resolveEnvironment
} from '../../../../shared/remote-runtime/host-store/runtime-environment-store'
import { runtimeRelayEndpoint } from '../../../../shared/remote-runtime/pairing/runtime-relay-endpoint'
import { runtimeRelayLinkEntry } from '../../../../shared/remote-runtime/control/remote-runtime-relay-link-entry'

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

describe('a saved relay endpoint seals its invite (R16-16)', () => {
  it('writes no plaintext invite, and the dial reads the invite back', async () => {
    setSecretStore({
      isEncryptionAvailable: () => true,
      encryptString: (text) => flip(Buffer.from(text, 'utf8')),
      decryptString: (cipher) => flip(cipher).toString('utf8'),
      describeProtectionGap: () => null
    })
    const invite = 'V'.repeat(43)
    await addEnvironmentFromPairingCode(userDataPath, {
      name: 'Mac',
      pairingCode: sealedRelayPairingCode(
        encodePairingOffer({
          v: 2,
          endpoint: runtimeRelayEndpoint({
            v: 1,
            directorUrl: 'https://relay.test',
            cellUrl: 'https://c1.relay.test',
            assignmentEpoch: 0,
            relayHostId: 'H'.repeat(16),
            e2eeFraming: 2,
            inviteToken: invite,
            inviteExpiresAt: 4_102_444_800_000
          }),
          deviceToken: TOKEN,
          publicKeyB64: Buffer.alloc(32, 9).toString('base64'),
          scope: 'runtime',
          pairedDeviceId: 'device-1'
        })
      )
    })

    // A relay endpoint is base64 JSON: read it decoded, as anyone opening the file could.
    const onDisk = readFileSync(getEnvironmentStorePath(userDataPath), 'utf8')
    const reaches = [...onDisk.matchAll(/orca-relay:([A-Za-z0-9+/=]+)/g)].map((m) => atob(m[1]!))
    expect(reaches).not.toHaveLength(0)
    expect([onDisk, ...reaches].join('\n')).not.toContain(invite)
    const connection = getPreferredPairedRuntimeConnection(
      await resolveEnvironment(userDataPath, 'Mac')
    )
    expect(runtimeRelayLinkEntry(connection)?.offer?.relay.inviteToken).toBe(invite)
  })
})
