import { createHash, randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { RELAY_PROTOCOL_LIMITS } from '@orca-cloud/relay-contract/protocol-limits'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import type { HomeRelayConfig } from './config.js'
import { HomeRelayCredentialStore } from './credential-store.js'
import { OrcaIdentityError, type OrcaIdentity } from './orca-identity.js'
import { createHomeRelayServer, type HomeRelayServer } from './server.js'

const ORIGIN = 'https://relay.example.com'
const MINUTE_MS = 60 * 1000
const DAY_MS = 24 * 60 * MINUTE_MS
const HOST_ID = 'AAAAAAAAAAAAAAAA'
const DEVICE_ID = 'relay-device-1'

// Two verified accounts, so a test can show that a second owner is refused.
const IDENTITIES: Record<string, OrcaIdentity> = {
  'token-owner': { userId: 'user-1', profileId: 'profile-1', organizationId: 'org-1' },
  'token-other': { userId: 'user-2', profileId: 'profile-2', organizationId: 'org-2' }
}

function newHash(): string {
  return createHash('sha256').update(randomBytes(32)).digest('base64url')
}

describe('POST /v1/provision', () => {
  let dir: string
  let dataFile: string
  let store: HomeRelayCredentialStore
  let server: HomeRelayServer
  let logs: string[]

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), 'relay-home-provision-'))
    dataFile = join(dir, 'relay.sqlite')
    store = new HomeRelayCredentialStore(dataFile)
    logs = []
    const config: HomeRelayConfig = {
      port: 0,
      publicOrigin: ORIGIN,
      dataFile,
      orcaIssuer: 'https://orca.example.com',
      orcaJwksUrl: 'https://orca.example.com/.well-known/jwks.json',
      orcaAudience: 'orca-home-relay'
    }
    server = createHomeRelayServer({
      config,
      store,
      verifyIdentity: async (token) => {
        const identity = IDENTITIES[token]
        if (!identity) throw new OrcaIdentityError()
        return identity
      },
      log: (line) => logs.push(line)
    })
    await server.listen()
  })

  afterEach(async () => {
    await server.close()
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })

  function url(): string {
    return `http://127.0.0.1:${server.port()}/v1/provision`
  }

  function resumeBody(extra: Record<string, unknown> = {}): Record<string, unknown> {
    return {
      relayHostId: HOST_ID,
      kind: 'resume',
      relayDeviceId: DEVICE_ID,
      credentialHash: newHash(),
      expiresAtMs: Date.now() + DAY_MS,
      ...extra
    }
  }

  // The host's own credential carries no relay device.
  function hostBody(extra: Record<string, unknown> = {}): Record<string, unknown> {
    return {
      relayHostId: HOST_ID,
      kind: 'host',
      credentialHash: newHash(),
      expiresAtMs: Date.now() + DAY_MS,
      ...extra
    }
  }

  function provision(body: unknown, token: string | null = 'token-owner'): Promise<Response> {
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    if (token !== null) headers.authorization = `Bearer ${token}`
    return fetch(url(), {
      method: 'POST',
      headers,
      body: typeof body === 'string' ? body : JSON.stringify(body)
    })
  }

  function storedOwners(): string[] {
    const db = new DatabaseSync(dataFile, { readOnly: true })
    try {
      const rows = db
        .prepare('SELECT owner_sub FROM credentials WHERE relay_host_id = ?')
        .all(HOST_ID) as { owner_sub: string }[]
      return rows.map((row) => row.owner_sub)
    } finally {
      db.close()
    }
  }

  it('refuses a request with no bearer with a bare 401', async () => {
    const response = await provision(resumeBody(), null)
    expect(response.status).toBe(401)
    expect(await response.text()).toBe('')
    expect(storedOwners()).toEqual([])
  })

  it('refuses a bearer that fails verification with a bare 401', async () => {
    const response = await provision(resumeBody(), 'token-forged')
    expect(response.status).toBe(401)
    expect(await response.text()).toBe('')
    expect(storedOwners()).toEqual([])
  })

  it('provisions a resume credential for the verified owner: 201 with credentialVersion 1', async () => {
    const response = await provision(resumeBody())
    expect(response.status).toBe(201)
    expect(await response.json()).toEqual({ credentialVersion: 1 })
    expect(storedOwners()).toEqual(['user-1'])
    expect(logs).toEqual([`relay-home: provisioned relayHostId=${HOST_ID} kind=resume`])
  })

  it('returns the next credentialVersion for the same host and owner', async () => {
    expect((await provision(resumeBody())).status).toBe(201)
    const response = await provision({
      ...resumeBody(),
      kind: 'invite',
      expiresAtMs: Date.now() + 5 * MINUTE_MS
    })
    expect(response.status).toBe(201)
    expect(await response.json()).toEqual({ credentialVersion: 2 })
  })

  it('ignores an ownerSub in the body: the owner is the token sub', async () => {
    const response = await provision(hostBody({ ownerSub: 'user-2', owner: 'user-2' }))
    expect(response.status).toBe(201)
    expect(storedOwners()).toEqual(['user-1'])
    expect(store.hasLiveHostCredential(HOST_ID, 'user-1', Date.now())).toBe(true)
    expect(store.hasLiveHostCredential(HOST_ID, 'user-2', Date.now())).toBe(false)
  })

  it('refuses a second owner for the same host with 409', async () => {
    expect((await provision(resumeBody())).status).toBe(201)
    const response = await provision(resumeBody(), 'token-other')
    expect(response.status).toBe(409)
    expect(storedOwners()).toEqual(['user-1'])
  })

  it('answers any other store error with a fixed 500 and logs nothing', async () => {
    const body = resumeBody()
    expect((await provision(body)).status).toBe(201)
    logs.length = 0
    // Same hash again: the primary-key constraint throws inside the store.
    const response = await provision(body)
    expect(response.status).toBe(500)
    expect(await response.json()).toEqual({ error: 'internal_error' })
    expect(logs).toEqual([])
  })

  it('refuses an invite that expires 11 minutes out with 400', async () => {
    const response = await provision(
      resumeBody({ kind: 'invite', expiresAtMs: Date.now() + 11 * MINUTE_MS })
    )
    expect(response.status).toBe(400)
    expect(storedOwners()).toEqual([])
  })

  it('refuses a resume that expires 31 days out with 400', async () => {
    const response = await provision(resumeBody({ expiresAtMs: Date.now() + 31 * DAY_MS }))
    expect(response.status).toBe(400)
    expect(storedOwners()).toEqual([])
  })

  it('refuses an expiry that is not in the future or not an integer with 400', async () => {
    for (const expiresAtMs of [Date.now() - 1, Date.now() + 1.5, '123', null, undefined]) {
      const response = await provision(resumeBody({ expiresAtMs }))
      expect(response.status).toBe(400)
    }
    expect(storedOwners()).toEqual([])
  })

  it('refuses a hash that is not 43 base64url characters with 400', async () => {
    for (const credentialHash of [
      'A'.repeat(42),
      'A'.repeat(44),
      `${'A'.repeat(42)}=`,
      `${'A'.repeat(42)}+`
    ]) {
      const response = await provision(resumeBody({ credentialHash }))
      expect(response.status).toBe(400)
    }
    expect(storedOwners()).toEqual([])
  })

  it('refuses a bad relayHostId, an unknown kind, a missing body and non-JSON with 400', async () => {
    for (const body of [
      resumeBody({ relayHostId: 'short' }),
      resumeBody({ kind: 'admin' }),
      '',
      'not json'
    ]) {
      const response = await provision(body)
      expect(response.status).toBe(400)
    }
    expect(storedOwners()).toEqual([])
  })

  it('refuses an invite or resume without a valid relayDeviceId with 400', async () => {
    for (const body of [
      resumeBody({ kind: 'invite', relayDeviceId: undefined, expiresAtMs: Date.now() + MINUTE_MS }),
      resumeBody({ relayDeviceId: undefined }),
      resumeBody({ relayDeviceId: '' }),
      resumeBody({ relayDeviceId: 'x'.repeat(129) }),
      resumeBody({ relayDeviceId: 42 })
    ]) {
      const response = await provision(body)
      expect(response.status).toBe(400)
    }
    expect(storedOwners()).toEqual([])
  })

  it('refuses a host credential that carries a relayDeviceId with 400', async () => {
    for (const relayDeviceId of [DEVICE_ID, null, '']) {
      const response = await provision(hostBody({ relayDeviceId }))
      expect(response.status).toBe(400)
    }
    expect(storedOwners()).toEqual([])
  })

  it('provisions a host credential without a relayDeviceId and binds a client one to its device', async () => {
    expect((await provision(hostBody())).status).toBe(201)
    expect(store.hasLiveHostCredential(HOST_ID, 'user-1', Date.now())).toBe(true)
    const credentialHash = newHash()
    expect((await provision(resumeBody({ credentialHash }))).status).toBe(201)
    expect(
      store.admitResume({ presentedHash: credentialHash, nowMs: Date.now() })?.relayDeviceId
    ).toBe(DEVICE_ID)
  })

  it('refuses a body over the limit with 413', async () => {
    const status = await new Promise<number>((resolve, reject) => {
      const request = httpRequest(
        {
          host: '127.0.0.1',
          port: server.port(),
          path: '/v1/provision',
          method: 'POST',
          headers: {
            authorization: 'Bearer token-owner',
            'content-type': 'application/json',
            'transfer-encoding': 'chunked'
          }
        },
        (response) => {
          response.resume()
          resolve(response.statusCode ?? 0)
        }
      )
      request.on('error', reject)
      const chunk = 'x'.repeat(1024)
      for (let sent = 0; sent <= RELAY_PROTOCOL_LIMITS.maxHttpBodyBytes; sent += chunk.length) {
        request.write(chunk)
      }
      request.end()
    })
    expect(status).toBe(413)
    expect(storedOwners()).toEqual([])
  })

  it('never logs the bearer, the hash or the expiry', async () => {
    const body = resumeBody()
    expect((await provision(body)).status).toBe(201)
    await provision(resumeBody(), 'token-other')
    const joined = logs.join('\n')
    expect(joined).not.toContain('token-owner')
    expect(joined).not.toContain('token-other')
    expect(joined).not.toContain(body.credentialHash as string)
    expect(joined).not.toContain(String(body.expiresAtMs))
    expect(logs).toHaveLength(1)
  })
})
