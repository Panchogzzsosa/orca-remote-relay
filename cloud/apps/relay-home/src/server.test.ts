import { createHash, createHmac, randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { RELAY_ADMISSION_BUDGETS } from '@orca-cloud/relay-contract/admission-budgets'
import { RELAY_CLOSE_CODE } from '@orca-cloud/relay-contract/close-codes'
import {
  HostChallengeSchema,
  HostHelloAckSchema,
  type HostChallenge
} from '@orca-cloud/relay-contract/control-messages'
import { RelayHelloSchema } from '@orca-cloud/relay-contract/credential-messages'
import { ResolveResponseSchema } from '@orca-cloud/relay-contract/director-messages'
import { RELAY_PROTOCOL_LIMITS } from '@orca-cloud/relay-contract/protocol-limits'
import { buildHostProofMacInput } from '@orca-cloud/relay-contract/host-proof-transcript'
import nacl from 'tweetnacl'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import WebSocket from 'ws'
import { RELAY_HOME_ASSIGNMENT_EPOCH } from './assignment-epoch.js'
import type { HomeRelayConfig } from './config.js'
import { HomeRelayCredentialStore } from './credential-store.js'
import { HostSessionRegistry } from './host-session.js'
import { OrcaIdentityError, type OrcaIdentity } from './orca-identity.js'
import { createHomeRelayServer, type HomeRelayServer } from './server.js'

const ORIGIN = 'https://relay.example.com'
const GOOD_TOKEN = 'good-host-token'
const IDENTITY: OrcaIdentity = {
  userId: 'user-1',
  profileId: 'profile-1',
  organizationId: 'org-1'
}
const DAY_MS = 24 * 60 * 60 * 1000

function hashBearer(bearer: string): string {
  return createHash('sha256').update(bearer).digest('base64url')
}

function newBearer(): string {
  return randomBytes(32).toString('base64url')
}

type HostKeys = { publicKey: Uint8Array; secretKey: Uint8Array; relayHostId: string }

function newHostKeys(): HostKeys {
  const pair = nacl.box.keyPair()
  const relayHostId = createHash('sha256').update(pair.publicKey).digest('base64url').slice(0, 16)
  return { ...pair, relayHostId }
}

// Records every frame and the close so tests can await them in order.
class Peer {
  readonly frames: Record<string, unknown>[] = []
  closed: { code: number; reason: string } | null = null
  upgradeStatus: number | null = null
  private waiters: (() => void)[] = []

  constructor(readonly socket: WebSocket) {
    socket.on('message', (raw) => {
      this.frames.push(JSON.parse(raw.toString()) as Record<string, unknown>)
      this.wake()
    })
    socket.on('close', (code, reason) => {
      this.closed = { code, reason: reason.toString() }
      this.wake()
    })
    socket.on('unexpected-response', (_request, response) => {
      this.upgradeStatus = response.statusCode ?? null
      this.closed = { code: 1006, reason: '' }
      this.wake()
    })
    socket.on('error', () => this.wake())
  }

  private wake(): void {
    const waiters = this.waiters
    this.waiters = []
    for (const waiter of waiters) waiter()
  }

  async until(check: () => boolean, label: string): Promise<void> {
    const deadline = Date.now() + 3_000
    while (!check()) {
      if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`)
      await new Promise<void>((resolve) => {
        this.waiters.push(resolve)
        setTimeout(resolve, 50)
      })
    }
  }

  async frame(index: number): Promise<Record<string, unknown>> {
    await this.until(() => this.frames.length > index || this.closed !== null, `frame ${index}`)
    const frame = this.frames[index]
    if (!frame) {
      throw new Error(`socket closed before frame ${index}: ${JSON.stringify(this.closed)}`)
    }
    return frame
  }

  async close(): Promise<{ code: number; reason: string }> {
    await this.until(() => this.closed !== null, 'close')
    return this.closed!
  }
}

function strip(frame: Record<string, unknown>, type: string): Record<string, unknown> {
  const { type: actual, ...rest } = frame
  expect(actual).toBe(type)
  return rest
}

// The desktop's side of the challenge (relay-host-proof.ts): open the box, check the
// transcript binds this relay and identity, and HMAC the transcript with the secret.
function answerChallenge(challenge: HostChallenge, keys: HostKeys): string {
  const plaintext = nacl.box.open(
    Buffer.from(challenge.ciphertextB64, 'base64'),
    Buffer.from(challenge.nonceB64, 'base64'),
    Buffer.from(challenge.relayEphemeralPublicKeyB64, 'base64'),
    keys.secretKey
  )
  if (!plaintext) throw new Error('challenge did not open with the host key')
  const prefix = Buffer.from('orca-relay-host-challenge/v1\0')
  const bytes = Buffer.from(plaintext)
  expect(bytes.subarray(0, prefix.length).equals(prefix)).toBe(true)
  const length = bytes.readUInt32BE(prefix.length)
  const transcript = bytes.subarray(prefix.length + 4, prefix.length + 4 + length)
  const secret = bytes.subarray(prefix.length + 4 + length)
  expect(secret.length).toBe(32)
  const fields = parseTranscript(transcript)
  expect(fields.get('relayOrigin')).toBe(ORIGIN)
  expect(fields.get('userId')).toBe(IDENTITY.userId)
  expect(fields.get('profileId')).toBe(IDENTITY.profileId)
  expect(fields.get('organizationId')).toBe(IDENTITY.organizationId)
  expect(fields.get('relayHostId')).toBe(keys.relayHostId)
  return createHmac('sha256', secret).update(buildHostProofMacInput(transcript)).digest('base64')
}

function parseTranscript(transcript: Buffer): Map<string, string> {
  const fields = new Map<string, string>()
  let offset = 0
  while (offset < transcript.length) {
    const nameLength = transcript.readUInt32BE(offset)
    const name = transcript.subarray(offset + 4, offset + 4 + nameLength).toString()
    offset += 4 + nameLength
    const valueLength = transcript.readUInt32BE(offset)
    fields.set(name, transcript.subarray(offset + 4, offset + 4 + valueLength).toString())
    offset += 4 + valueLength
  }
  return fields
}

describe('home relay server', () => {
  let dir: string
  let store: HomeRelayCredentialStore
  let sessions: HostSessionRegistry
  let server: HomeRelayServer
  let logs: string[]
  let peers: Peer[]

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), 'relay-home-server-'))
    store = new HomeRelayCredentialStore(join(dir, 'relay.sqlite'))
    sessions = new HostSessionRegistry()
    logs = []
    peers = []
    const config: HomeRelayConfig = {
      port: 0,
      publicOrigin: ORIGIN,
      dataFile: join(dir, 'relay.sqlite'),
      orcaIssuer: 'https://orca.example.com',
      orcaJwksUrl: 'https://orca.example.com/.well-known/jwks.json',
      orcaAudience: 'orca-home-relay'
    }
    server = createHomeRelayServer({
      config,
      store,
      sessions,
      verifyIdentity: async (token) => {
        if (token !== GOOD_TOKEN) throw new OrcaIdentityError()
        return IDENTITY
      },
      log: (line) => logs.push(line)
    })
    await server.listen()
  })

  afterEach(async () => {
    for (const peer of peers) peer.socket.terminate()
    await server.close()
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })

  function base(): string {
    return `127.0.0.1:${server.port()}`
  }

  function open(path: string, headers: Record<string, string> = {}): Peer {
    const peer = new Peer(new WebSocket(`ws://${base()}${path}`, { headers }))
    peers.push(peer)
    return peer
  }

  // Returns the host credential's bearer so a test can present it where it must fail.
  function provisionHost(keys: HostKeys, ownerSub = IDENTITY.userId): string {
    const bearer = newBearer()
    store.provision({
      relayHostId: keys.relayHostId,
      kind: 'host',
      relayDeviceId: null,
      credentialHash: hashBearer(bearer),
      expiresAtMs: Date.now() + DAY_MS,
      ownerSub
    })
    return bearer
  }

  function hostHello(keys: HostKeys, extra: Record<string, unknown> = {}): string {
    return JSON.stringify({
      type: 'host-hello',
      v: 1,
      relayHostId: keys.relayHostId,
      assignmentEpoch: RELAY_HOME_ASSIGNMENT_EPOCH,
      hostPublicKeyB64: Buffer.from(keys.publicKey).toString('base64'),
      appVersion: '1.0.0-test',
      ...extra
    })
  }

  // Sends the hello and returns once the challenge arrives, without answering it.
  async function helloHost(
    keys: HostKeys,
    extra: Record<string, unknown> = {}
  ): Promise<{ host: Peer; challenge: HostChallenge }> {
    const host = open('/v1/host/control', { authorization: `Bearer ${GOOD_TOKEN}` })
    await host.until(() => host.socket.readyState === WebSocket.OPEN, 'host open')
    host.socket.send(hostHello(keys, extra))
    const challenge = HostChallengeSchema.parse(strip(await host.frame(0), 'host-challenge'))
    return { host, challenge }
  }

  function answerHost(host: Peer, challenge: HostChallenge, keys: HostKeys): void {
    host.socket.send(
      JSON.stringify({
        type: 'host-challenge-ack',
        challengeId: challenge.challengeId,
        proofB64: answerChallenge(challenge, keys)
      })
    )
  }

  async function connectHost(keys: HostKeys): Promise<Peer> {
    const { host, challenge } = await helloHost(keys)
    answerHost(host, challenge, keys)
    return host
  }

  // Writes a credential row directly, bypassing provision's one-owner-per-host rule,
  // to stand in for a row that rule would reject (defense in depth for F1).
  function insertForeignOwnerRow(
    relayHostId: string,
    kind: 'invite' | 'resume',
    bearer: string,
    ownerSub: string
  ): void {
    const db = new DatabaseSync(join(dir, 'relay.sqlite'))
    try {
      db.prepare(
        `INSERT INTO credentials
           (credential_hash, relay_host_id, kind, owner_sub, credential_version, expires_at_ms,
            relay_device_id)
         VALUES (?, ?, ?, ?, 99, ?, ?)`
      ).run(hashBearer(bearer), relayHostId, kind, ownerSub, Date.now() + DAY_MS, 'relay-device-1')
    } finally {
      db.close()
    }
  }

  function inviteConsumed(bearer: string): boolean {
    const db = new DatabaseSync(join(dir, 'relay.sqlite'))
    try {
      const row = db
        .prepare('SELECT consumed FROM credentials WHERE credential_hash = ?')
        .get(hashBearer(bearer)) as { consumed: number }
      return Number(row.consumed) === 1
    } finally {
      db.close()
    }
  }

  async function dialClient(
    relayHostId: string,
    bearer: string,
    via: 'header' | 'frame' = 'header'
  ): Promise<Peer> {
    const client =
      via === 'header'
        ? open(`/v1/connect/${relayHostId}`, { authorization: `Bearer ${bearer}` })
        : open(`/v1/connect/${relayHostId}`)
    // A refused client may be closed before the test sees it open.
    await client.until(
      () => client.socket.readyState === WebSocket.OPEN || client.closed !== null,
      'client open or closed'
    )
    if (via === 'frame') {
      client.socket.send(
        JSON.stringify({ type: 'relay-auth', v: 1, mode: 'connect', credential: bearer })
      )
    }
    return client
  }

  it('answers GET /healthz with 200', async () => {
    const response = await fetch(`http://${base()}/healthz`)
    expect(response.status).toBe(200)
    expect((await response.text()).length).toBeLessThan(64)
  })

  it('answers the director with its own origin in the shape the client parses', async () => {
    const response = await fetch(`http://${base()}/v1/resolve`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ v: 1, relayHostId: 'AAAAAAAAAAAAAAAA', resumeToken: newBearer() })
    })
    expect(response.status).toBe(200)
    expect(ResolveResponseSchema.parse(await response.json()).cellUrl).toBe(ORIGIN)
  })

  it('refuses a chunked /v1/resolve body over the limit with 413', async () => {
    const status = await new Promise<number>((resolve, reject) => {
      const request = httpRequest(
        {
          host: '127.0.0.1',
          port: server.port(),
          path: '/v1/resolve',
          method: 'POST',
          headers: { 'content-type': 'application/json', 'transfer-encoding': 'chunked' }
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
  })

  describe('host control', () => {
    it('admits a provisioned host after the challenge, acking in contract shape', async () => {
      const keys = newHostKeys()
      provisionHost(keys)
      const host = await connectHost(keys)
      const ack = HostHelloAckSchema.parse(strip(await host.frame(1), 'host-hello-ack'))
      expect(ack.generation).toBe(1)
      expect(sessions.size).toBe(1)
      expect(sessions.get(keys.relayHostId)?.generation).toBe(1)
    })

    it('refuses an upgrade without a valid identity token', async () => {
      const missing = open('/v1/host/control')
      const forged = open('/v1/host/control', { authorization: 'Bearer forged' })
      await missing.close()
      await forged.close()
      expect(missing.upgradeStatus).toBe(401)
      expect(forged.upgradeStatus).toBe(401)
      expect(sessions.size).toBe(0)
    })

    it('refuses a hello for an unprovisioned relayHostId and closes the socket', async () => {
      const keys = newHostKeys()
      const host = open('/v1/host/control', { authorization: `Bearer ${GOOD_TOKEN}` })
      await host.until(() => host.socket.readyState === WebSocket.OPEN, 'open')
      host.socket.send(hostHello(keys))
      expect((await host.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
      expect(host.frames).toEqual([])
      expect(sessions.size).toBe(0)
    })

    it('refuses a host whose credential belongs to another account', async () => {
      const keys = newHostKeys()
      provisionHost(keys, 'someone-else')
      const host = open('/v1/host/control', { authorization: `Bearer ${GOOD_TOKEN}` })
      await host.until(() => host.socket.readyState === WebSocket.OPEN, 'open')
      host.socket.send(hostHello(keys))
      expect((await host.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
      expect(sessions.size).toBe(0)
    })

    it('refuses a hello whose relayHostId does not match the host key', async () => {
      const keys = newHostKeys()
      const other = newHostKeys()
      provisionHost(keys)
      const host = open('/v1/host/control', { authorization: `Bearer ${GOOD_TOKEN}` })
      await host.until(() => host.socket.readyState === WebSocket.OPEN, 'open')
      host.socket.send(
        hostHello(keys, { hostPublicKeyB64: Buffer.from(other.publicKey).toString('base64') })
      )
      expect((await host.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
      expect(sessions.size).toBe(0)
    })

    it('refuses a first frame that is not typed host-hello', async () => {
      const keys = newHostKeys()
      provisionHost(keys)
      for (const frame of [
        JSON.stringify({ ...JSON.parse(hostHello(keys)), type: undefined }),
        JSON.stringify({ ...JSON.parse(hostHello(keys)), type: 'host-hellox' }),
        'not json'
      ]) {
        const host = open('/v1/host/control', { authorization: `Bearer ${GOOD_TOKEN}` })
        await host.until(() => host.socket.readyState === WebSocket.OPEN, 'open')
        host.socket.send(frame)
        expect((await host.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
      }
      expect(sessions.size).toBe(0)
    })

    it('refuses a hello whose assignmentEpoch is not the relay epoch', async () => {
      const keys = newHostKeys()
      provisionHost(keys)
      const host = open('/v1/host/control', { authorization: `Bearer ${GOOD_TOKEN}` })
      await host.until(() => host.socket.readyState === WebSocket.OPEN, 'open')
      host.socket.send(hostHello(keys, { assignmentEpoch: RELAY_HOME_ASSIGNMENT_EPOCH + 1 }))
      expect((await host.close()).code).toBe(RELAY_CLOSE_CODE.WRONG_CELL)
      expect(host.frames).toEqual([])
      expect(sessions.size).toBe(0)
    })

    it('refuses a wrong challenge proof', async () => {
      const keys = newHostKeys()
      provisionHost(keys)
      const host = open('/v1/host/control', { authorization: `Bearer ${GOOD_TOKEN}` })
      await host.until(() => host.socket.readyState === WebSocket.OPEN, 'open')
      host.socket.send(hostHello(keys))
      const challenge = HostChallengeSchema.parse(strip(await host.frame(0), 'host-challenge'))
      host.socket.send(
        JSON.stringify({
          type: 'host-challenge-ack',
          challengeId: challenge.challengeId,
          proofB64: randomBytes(32).toString('base64')
        })
      )
      expect((await host.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
      expect(sessions.size).toBe(0)
    })

    it('replaces the first socket on a second hello: exactly one session remains', async () => {
      const keys = newHostKeys()
      provisionHost(keys)
      const first = await connectHost(keys)
      await first.frame(1)
      const second = await connectHost(keys)
      const ack = HostHelloAckSchema.parse(strip(await second.frame(1), 'host-hello-ack'))
      expect((await first.close()).code).toBe(RELAY_CLOSE_CODE.PEER_DROPPED)
      expect(ack.generation).toBe(2)
      expect(sessions.size).toBe(1)
      expect(sessions.get(keys.relayHostId)?.generation).toBe(2)
      // The replaced socket's late close must not remove its successor.
      await new Promise((resolve) => setTimeout(resolve, 50))
      expect(sessions.size).toBe(1)
      expect(second.closed).toBeNull()
    })

    it('decides rebind at activation: a session replaced mid-proof is not inherited', async () => {
      const keys = newHostKeys()
      provisionHost(keys)
      const original = await connectHost(keys)
      const originalAck = HostHelloAckSchema.parse(
        strip(await original.frame(1), 'host-hello-ack')
      )
      // A resume hello presents the original secret, then waits mid-proof.
      const resuming = await helloHost(keys, {
        controlResumeSecret: originalAck.controlResumeSecret,
        previousGeneration: originalAck.generation
      })
      // A fresh hello completes first and replaces the original session.
      const fresh = await connectHost(keys)
      const freshAck = HostHelloAckSchema.parse(strip(await fresh.frame(1), 'host-hello-ack'))
      expect(freshAck.generation).toBe(2)
      // Now the resuming host answers. The session it asked to resume is gone.
      answerHost(resuming.host, resuming.challenge, keys)
      const resumedAck = HostHelloAckSchema.parse(
        strip(await resuming.host.frame(1), 'host-hello-ack')
      )
      expect(resumedAck.generation).toBe(3)
      expect(resumedAck.controlResumeSecret).not.toBe(freshAck.controlResumeSecret)
      expect(resumedAck.controlResumeSecret).not.toBe(originalAck.controlResumeSecret)
      expect(sessions.size).toBe(1)
      expect(sessions.get(keys.relayHostId)?.generation).toBe(3)
    })

    it('keeps generation and secret on a real rebind', async () => {
      const keys = newHostKeys()
      provisionHost(keys)
      const original = await connectHost(keys)
      const originalAck = HostHelloAckSchema.parse(
        strip(await original.frame(1), 'host-hello-ack')
      )
      const resuming = await helloHost(keys, {
        controlResumeSecret: originalAck.controlResumeSecret,
        previousGeneration: originalAck.generation
      })
      answerHost(resuming.host, resuming.challenge, keys)
      const resumedAck = HostHelloAckSchema.parse(
        strip(await resuming.host.frame(1), 'host-hello-ack')
      )
      expect(resumedAck.generation).toBe(originalAck.generation)
      expect(resumedAck.controlResumeSecret).toBe(originalAck.controlResumeSecret)
      expect(sessions.size).toBe(1)
    })

    it('removes the session when the host leaves', async () => {
      const keys = newHostKeys()
      provisionHost(keys)
      const host = await connectHost(keys)
      await host.frame(1)
      host.socket.close()
      await host.close()
      await new Promise((resolve) => setTimeout(resolve, 50))
      expect(sessions.size).toBe(0)
    })
  })

  describe('client admission', () => {
    async function liveHost(): Promise<HostKeys> {
      const keys = newHostKeys()
      provisionHost(keys)
      const host = await connectHost(keys)
      await host.frame(1)
      return keys
    }

    function provisionClient(
      relayHostId: string,
      kind: 'invite' | 'resume',
      expiresAtMs = Date.now() + DAY_MS
    ): string {
      const bearer = newBearer()
      store.provision({
        relayHostId,
        kind,
        relayDeviceId: 'relay-device-1',
        credentialHash: hashBearer(bearer),
        expiresAtMs,
        ownerSub: IDENTITY.userId
      })
      return bearer
    }

    it('admits an invite once; the second use is refused', async () => {
      const keys = await liveHost()
      const invite = provisionClient(keys.relayHostId, 'invite')
      const first = await dialClient(keys.relayHostId, invite)
      expect(RelayHelloSchema.parse(strip(await first.frame(0), 'relay-hello'))).toEqual({
        ok: true,
        credentialKind: 'invite',
        leaseExpiresAt: expect.any(Number)
      })
      expect(sessions.clientCount(keys.relayHostId)).toBe(1)
      const second = await dialClient(keys.relayHostId, invite)
      expect(strip(await second.frame(0), 'relay-hello')).toEqual({
        ok: false,
        code: RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL
      })
      expect((await second.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
      expect(sessions.clientCount(keys.relayHostId)).toBe(1)
    })

    it('admits a resume bearer with the current version and its expiry', async () => {
      const keys = await liveHost()
      const expiresAtMs = Date.now() + DAY_MS
      const resume = provisionClient(keys.relayHostId, 'resume', expiresAtMs)
      const client = await dialClient(keys.relayHostId, resume)
      const hello = RelayHelloSchema.parse(strip(await client.frame(0), 'relay-hello'))
      expect(hello).toEqual({
        ok: true,
        credentialKind: 'resume',
        leaseExpiresAt: expect.any(Number),
        // The host credential provisioned in liveHost() is version 1 for this host.
        acceptedCredentialVersion: 2,
        acceptedAs: 'current',
        resumeExpiresAt: expiresAtMs
      })
      expect(sessions.clientCount(keys.relayHostId)).toBe(1)
    })

    it('admits a bearer sent in a relay-auth frame when no header is present', async () => {
      const keys = await liveHost()
      const resume = provisionClient(keys.relayHostId, 'resume')
      const client = await dialClient(keys.relayHostId, resume, 'frame')
      expect(strip(await client.frame(0), 'relay-hello').ok).toBe(true)
    })

    it('refuses a forged resume bearer and gives it no session', async () => {
      const keys = await liveHost()
      provisionClient(keys.relayHostId, 'resume')
      const client = await dialClient(keys.relayHostId, newBearer())
      expect(strip(await client.frame(0), 'relay-hello')).toEqual({
        ok: false,
        code: RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL
      })
      expect((await client.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
      expect(sessions.clientCount(keys.relayHostId)).toBe(0)
    })

    it('refuses the host credential presented as a client bearer', async () => {
      const keys = newHostKeys()
      const hostBearer = provisionHost(keys)
      const host = await connectHost(keys)
      await host.frame(1)
      const client = await dialClient(keys.relayHostId, hostBearer)
      expect(strip(await client.frame(0), 'relay-hello')).toEqual({
        ok: false,
        code: RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL
      })
      expect((await client.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
      expect(sessions.clientCount(keys.relayHostId)).toBe(0)
    })

    it('refuses a malformed bearer', async () => {
      const keys = await liveHost()
      const client = await dialClient(keys.relayHostId, 'not-a-32-byte-bearer')
      expect((await client.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
      expect(sessions.clientCount(keys.relayHostId)).toBe(0)
    })

    it('refuses a bearer bound to another host', async () => {
      const keys = await liveHost()
      const other = newHostKeys()
      const resume = provisionClient(other.relayHostId, 'resume')
      const client = await dialClient(keys.relayHostId, resume)
      expect((await client.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
      expect(sessions.clientCount(keys.relayHostId)).toBe(0)
    })

    it('refuses a resume credential whose owner is not the live host owner', async () => {
      const keys = await liveHost()
      const bearer = newBearer()
      insertForeignOwnerRow(keys.relayHostId, 'resume', bearer, 'user-A')
      const client = await dialClient(keys.relayHostId, bearer)
      expect(strip(await client.frame(0), 'relay-hello')).toEqual({
        ok: false,
        code: RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL
      })
      expect((await client.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
      expect(sessions.clientCount(keys.relayHostId)).toBe(0)
    })

    it('refuses an invite owned by someone other than the host owner, unconsumed', async () => {
      const keys = await liveHost()
      const bearer = newBearer()
      insertForeignOwnerRow(keys.relayHostId, 'invite', bearer, 'user-A')
      const client = await dialClient(keys.relayHostId, bearer)
      expect((await client.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
      expect(sessions.clientCount(keys.relayHostId)).toBe(0)
      expect(inviteConsumed(bearer)).toBe(false)
    })

    it('refuses an unknown bearer with 4401 whether the host is offline or online', async () => {
      const keys = newHostKeys()
      provisionHost(keys)
      const offline = await dialClient(keys.relayHostId, newBearer())
      expect(strip(await offline.frame(0), 'relay-hello')).toEqual({
        ok: false,
        code: RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL
      })
      expect((await offline.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
      const host = await connectHost(keys)
      await host.frame(1)
      const online = await dialClient(keys.relayHostId, newBearer())
      expect(strip(await online.frame(0), 'relay-hello')).toEqual({
        ok: false,
        code: RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL
      })
      expect((await online.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
    })

    it('keeps an invite dialed at an offline host; it works once the host is up', async () => {
      const keys = newHostKeys()
      provisionHost(keys)
      const invite = provisionClient(keys.relayHostId, 'invite')
      const early = await dialClient(keys.relayHostId, invite)
      expect(strip(await early.frame(0), 'relay-hello')).toEqual({
        ok: false,
        code: RELAY_CLOSE_CODE.HOST_OFFLINE
      })
      expect((await early.close()).code).toBe(RELAY_CLOSE_CODE.HOST_OFFLINE)
      expect(inviteConsumed(invite)).toBe(false)
      const host = await connectHost(keys)
      await host.frame(1)
      const later = await dialClient(keys.relayHostId, invite)
      expect(strip(await later.frame(0), 'relay-hello')).toMatchObject({
        ok: true,
        credentialKind: 'invite'
      })
      expect(sessions.clientCount(keys.relayHostId)).toBe(1)
    })

    it('does not consume an invite dialed at another host; it works at its own host', async () => {
      const wrong = await liveHost()
      const right = await liveHost()
      const invite = provisionClient(right.relayHostId, 'invite')
      const misdialed = await dialClient(wrong.relayHostId, invite)
      expect((await misdialed.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
      expect(sessions.clientCount(wrong.relayHostId)).toBe(0)
      const client = await dialClient(right.relayHostId, invite)
      expect(strip(await client.frame(0), 'relay-hello').ok).toBe(true)
    })

    it('returns host-offline to a client that dials a host with no session', async () => {
      const keys = newHostKeys()
      provisionHost(keys)
      const resume = provisionClient(keys.relayHostId, 'resume')
      const client = await dialClient(keys.relayHostId, resume)
      expect(strip(await client.frame(0), 'relay-hello')).toEqual({
        ok: false,
        code: RELAY_CLOSE_CODE.HOST_OFFLINE
      })
      expect((await client.close()).code).toBe(RELAY_CLOSE_CODE.HOST_OFFLINE)
      expect(sessions.size).toBe(0)
    })
  })

  it('closes the socket with 1011 when the store fails, and keeps serving', async () => {
    store.close()
    const client = await dialClient(newHostKeys().relayHostId, newBearer())
    expect((await client.close()).code).toBe(1011)
    expect(logs.some((line) => line.startsWith('relay-home: internal-error'))).toBe(true)
    expect((await fetch(`http://${base()}/healthz`)).status).toBe(200)
    // Reopen so afterEach can close the store unconditionally.
    store = new HomeRelayCredentialStore(join(dir, 'relay.sqlite'))
  })

  it('logs connection events without bearers or tokens', async () => {
    const keys = newHostKeys()
    provisionHost(keys)
    const host = await connectHost(keys)
    await host.frame(1)
    const bearer = newBearer()
    store.provision({
      relayHostId: keys.relayHostId,
      kind: 'resume',
      relayDeviceId: 'relay-device-1',
      credentialHash: hashBearer(bearer),
      expiresAtMs: Date.now() + DAY_MS,
      ownerSub: IDENTITY.userId
    })
    const client = await dialClient(keys.relayHostId, bearer)
    await client.frame(0)
    const forged = open('/v1/host/control', { authorization: 'Bearer forged-token-text' })
    await forged.close()
    const text = logs.join('\n')
    expect(logs.length).toBeGreaterThan(0)
    expect(text).toContain(keys.relayHostId)
    for (const secret of [GOOD_TOKEN, 'forged-token-text', bearer, hashBearer(bearer)]) {
      expect(text).not.toContain(secret)
    }
    for (const claim of Object.values(IDENTITY)) {
      expect(text).not.toContain(claim)
    }
  })
})

describe('home relay ingress limit', () => {
  it('refuses the 31st upgrade from one IP in a minute with 429, before identity verification', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'relay-home-ingress-'))
    const store = new HomeRelayCredentialStore(join(dir, 'relay.sqlite'))
    let verifyCalls = 0
    const server = createHomeRelayServer({
      config: {
        port: 0,
        publicOrigin: ORIGIN,
        dataFile: join(dir, 'relay.sqlite'),
        orcaIssuer: 'https://orca.example.com',
        orcaJwksUrl: 'https://orca.example.com/.well-known/jwks.json',
        orcaAudience: 'orca-home-relay'
      },
      store,
      verifyIdentity: async () => {
        verifyCalls += 1
        throw new OrcaIdentityError()
      },
      log: () => {}
    })
    await server.listen()
    const dial = async (): Promise<number | null> => {
      const peer = new Peer(
        new WebSocket(`ws://127.0.0.1:${server.port()}/v1/host/control`, {
          headers: { authorization: 'Bearer not-a-real-token' }
        })
      )
      await peer.close()
      return peer.upgradeStatus
    }
    try {
      const limit = RELAY_ADMISSION_BUDGETS.maxPreAuthAttemptsPerSourcePerMinute
      for (let i = 0; i < limit; i++) {
        expect(await dial()).toBe(401)
      }
      expect(verifyCalls).toBe(limit)
      expect(await dial()).toBe(429)
      expect(verifyCalls).toBe(limit)
      // A client upgrade from the same IP is refused too, before any socket exists.
      const client = new Peer(new WebSocket(`ws://127.0.0.1:${server.port()}/v1/connect/abc`))
      await client.close()
      expect(client.upgradeStatus).toBe(429)
    } finally {
      await server.close()
      store.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
