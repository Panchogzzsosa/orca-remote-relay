import { createHash, createHmac, randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import { connect as tcpConnect, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { RELAY_ADMISSION_BUDGETS } from '@orca-cloud/relay-contract/admission-budgets'
import { ASSIGNMENT_LIMITS } from '@orca-cloud/relay-contract/assignment-invariants'
import {
  RELAY_CLOSE_CODE,
  RELAY_PHONE_CLOSE_REASON
} from '@orca-cloud/relay-contract/close-codes'
import {
  ConnectionOpenSchema,
  HostChallengeSchema,
  HostHelloAckSchema,
  RELAY_HOST_DATA_ATTACHED_HEADER,
  RELAY_HOST_DATA_GENERATION_HEADER,
  RELAY_HOST_DATA_TICKET_HEADER,
  RELAY_PHONE_E2EE_HELLO_HEADER,
  type ConnectionOpen,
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
import { ProcessQueuedByteBudget } from './frame-forwarder.js'
import { HostSessionRegistry } from './host-session.js'
import { DATA_LEG_MAX_PER_MINUTE } from './ingress-limits.js'
import { OrcaIdentityError, type OrcaIdentity } from './orca-identity.js'
import { createHomeRelayServer, type HomeRelayServer } from './server.js'

const ORIGIN = 'https://relay.example.com'
const GOOD_TOKEN = 'good-host-token'
const IDENTITY: OrcaIdentity = {
  userId: 'user-1',
  profileId: 'profile-1',
  organizationId: 'org-1'
}
// A verified account that owns no host in these tests.
const OTHER_TOKEN = 'other-account-token'
const OTHER_IDENTITY: OrcaIdentity = {
  userId: 'user-2',
  profileId: 'profile-2',
  organizationId: 'org-2'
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
  // Every message as received, JSON or not (a host data leg records these).
  readonly raw: string[] = []
  // Every message's bytes and frame kind, in order.
  readonly received: { bytes: Buffer; isBinary: boolean }[] = []
  closed: { code: number; reason: string } | null = null
  upgradeStatus: number | null = null
  upgradeHeaders: Record<string, string | string[] | undefined> | null = null
  private waiters: (() => void)[] = []

  constructor(readonly socket: WebSocket) {
    socket.on('message', (raw, isBinary) => {
      const text = raw.toString()
      this.raw.push(text)
      this.received.push({ bytes: Buffer.from(raw as Buffer), isBinary })
      try {
        this.frames.push(JSON.parse(text) as Record<string, unknown>)
      } catch {
        // Not JSON: kept in raw only.
      }
      this.wake()
    })
    socket.on('upgrade', (response) => {
      this.upgradeHeaders = response.headers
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

// A hand-written upgrade over raw TCP, for targets and frames a WebSocket client would
// never send. Resolves with the status line once the response head arrives.
async function rawUpgrade(
  port: number,
  target: string,
  headers: Record<string, string> = {}
): Promise<{ socket: Socket; status: number; ended: Promise<void> }> {
  const socket = tcpConnect(port, '127.0.0.1')
  socket.on('error', () => {})
  const ended = new Promise<void>((resolve) => socket.once('close', () => resolve()))
  await new Promise<void>((resolve) => socket.once('connect', () => resolve()))
  const extra = Object.entries(headers)
    .map(([name, value]) => `${name}: ${value}\r\n`)
    .join('')
  socket.write(
    `GET ${target} HTTP/1.1\r\nHost: relay.test\r\nUpgrade: websocket\r\n` +
      'Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n' +
      `Sec-WebSocket-Key: ${randomBytes(16).toString('base64')}\r\n${extra}\r\n`
  )
  let head = ''
  const status = await new Promise<number>((resolve, reject) => {
    const onData = (chunk: Buffer): void => {
      head += chunk.toString('latin1')
      if (head.includes('\r\n\r\n')) {
        socket.off('data', onData)
        resolve(Number(head.slice(9, 12)))
      }
    }
    socket.on('data', onData)
    socket.once('close', () => reject(new Error('closed before a response')))
  })
  return { socket, status, ended }
}

// An unmasked client-to-server text frame: ws's receiver rejects it as a protocol error.
const UNMASKED_FRAME = Buffer.from([0x81, 0x02, 0x68, 0x69])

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
  // Fake attach clock: tests fire deadlines by hand and move now() past them.
  let clockOffsetMs: number
  let attachTimers: { fire: () => void; ms: number; cancelled: boolean }[]

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), 'relay-home-server-'))
    store = new HomeRelayCredentialStore(join(dir, 'relay.sqlite'))
    sessions = new HostSessionRegistry()
    logs = []
    peers = []
    clockOffsetMs = 0
    attachTimers = []
    await startServer()
  })

  async function startServer(extra: { processBudget?: ProcessQueuedByteBudget } = {}) {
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
        if (token === GOOD_TOKEN) return IDENTITY
        if (token === OTHER_TOKEN) return OTHER_IDENTITY
        throw new OrcaIdentityError()
      },
      log: (line) => logs.push(line),
      now: () => Date.now() + clockOffsetMs,
      setAttachTimer: (fire, ms) => {
        const timer = { fire, ms, cancelled: false }
        attachTimers.push(timer)
        return () => {
          timer.cancelled = true
        }
      },
      ...extra
    })
    await server.listen()
  }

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
    via: 'header' | 'frame' = 'header',
    extraHeaders: Record<string, string> = {}
  ): Promise<Peer> {
    const client =
      via === 'header'
        ? open(`/v1/connect/${relayHostId}`, { authorization: `Bearer ${bearer}`, ...extraHeaders })
        : open(`/v1/connect/${relayHostId}`, extraHeaders)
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

  function connOpens(host: Peer): Record<string, unknown>[] {
    return host.frames.filter((frame) => frame.type === 'conn-open')
  }

  // The nth conn-open the host control socket received, parsed by the strict schema.
  async function connOpen(host: Peer, nth = 0): Promise<ConnectionOpen> {
    await host.until(() => connOpens(host).length > nth || host.closed !== null, 'conn-open')
    const frame = connOpens(host)[nth]
    if (!frame) throw new Error('host closed before conn-open')
    return ConnectionOpenSchema.parse(strip(frame, 'conn-open'))
  }

  // Dials /v1/host/data/:connId as the desktop does (relay-data-socket-opener.ts):
  // ticket and generation in upgrade headers.
  async function dialDataLeg(
    connId: string,
    headers: Record<string, string>
  ): Promise<Peer> {
    const leg = open(`/v1/host/data/${encodeURIComponent(connId)}`, headers)
    await leg.until(
      () => leg.socket.readyState === WebSocket.OPEN || leg.closed !== null,
      'data leg open or refused'
    )
    return leg
  }

  function dataLegHeaders(ticket: string, generation: number): Record<string, string> {
    return {
      [RELAY_HOST_DATA_TICKET_HEADER]: ticket,
      [RELAY_HOST_DATA_GENERATION_HEADER]: String(generation)
    }
  }

  // Reads the host's next conn-open and attaches its data leg with the right ticket.
  async function attachFor(host: Peer, relayHostId: string, nth = 0): Promise<Peer> {
    const opened = await connOpen(host, nth)
    const generation = sessions.get(relayHostId)!.generation
    const leg = await dialDataLeg(opened.connId, dataLegHeaders(opened.connTicket, generation))
    expect(leg.upgradeStatus).toBeNull()
    return leg
  }

  async function settle(ms = 50): Promise<void> {
    await new Promise((resolve) => setTimeout(resolve, ms))
  }

  function revoke(token: string | null, body: unknown): Promise<Response> {
    return fetch(`http://${base()}/v1/revoke`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(token === null ? {} : { authorization: `Bearer ${token}` })
      },
      body: JSON.stringify(body)
    })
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
    const hostPeers = new Map<string, Peer>()
    let connOpensRead: Map<string, number>

    beforeEach(() => {
      hostPeers.clear()
      connOpensRead = new Map()
    })

    async function liveHost(): Promise<HostKeys> {
      const keys = newHostKeys()
      provisionHost(keys)
      const host = await connectHost(keys)
      await host.frame(1)
      hostPeers.set(keys.relayHostId, host)
      return keys
    }

    // C3: the ok relay-hello comes only once the host data leg attaches. Attaches the
    // next unread conn-open of this host, then returns the client's first frame.
    async function attachAndHello(
      client: Peer,
      relayHostId: string
    ): Promise<Record<string, unknown>> {
      const nth = connOpensRead.get(relayHostId) ?? 0
      connOpensRead.set(relayHostId, nth + 1)
      await attachFor(hostPeers.get(relayHostId)!, relayHostId, nth)
      return client.frame(0)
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
      const firstHello = await attachAndHello(first, keys.relayHostId)
      expect(RelayHelloSchema.parse(strip(firstHello, 'relay-hello'))).toEqual({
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
      const hello = RelayHelloSchema.parse(
        strip(await attachAndHello(client, keys.relayHostId), 'relay-hello')
      )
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
      expect(strip(await attachAndHello(client, keys.relayHostId), 'relay-hello').ok).toBe(true)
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
      hostPeers.set(keys.relayHostId, host)
      const later = await dialClient(keys.relayHostId, invite)
      expect(strip(await attachAndHello(later, keys.relayHostId), 'relay-hello')).toMatchObject({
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
      expect(strip(await attachAndHello(client, right.relayHostId), 'relay-hello').ok).toBe(true)
    })

    describe('host data leg', () => {
      async function admitted(
        options: {
          via?: 'header' | 'frame'
          kind?: 'invite' | 'resume'
          headers?: Record<string, string>
        } = {}
      ) {
        const keys = await liveHost()
        const host = hostPeers.get(keys.relayHostId)!
        const bearer = provisionClient(keys.relayHostId, options.kind ?? 'resume')
        const client = await dialClient(
          keys.relayHostId,
          bearer,
          options.via ?? 'header',
          options.headers
        )
        const opened = await connOpen(host)
        const generation = sessions.get(keys.relayHostId)!.generation
        return { keys, host, client, opened, generation }
      }

      it('sends conn-open with every field on the control socket; the ticket works once', async () => {
        const { client, opened, generation } = await admitted({
          kind: 'invite',
          // The client's early e2ee hello is not forwarded in 5b.
          headers: {
            [RELAY_PHONE_E2EE_HELLO_HEADER]: Buffer.from('{"type":"e2ee_hello"}').toString(
              'base64url'
            )
          }
        })
        expect(opened).toEqual({
          connId: expect.stringMatching(/^[A-Za-z0-9_-]{22}$/),
          connTicket: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
          kind: 'invite',
          relayDeviceId: 'relay-device-1',
          attachDeadlineMs: RELAY_PROTOCOL_LIMITS.hostAttachDeadlineMs
        })
        expect(Object.hasOwn(opened, 'e2eeHello')).toBe(false)
        expect(RELAY_PROTOCOL_LIMITS.hostAttachDeadlineMs).toBe(10_000)
        expect(attachTimers.at(-1)?.ms).toBe(RELAY_PROTOCOL_LIMITS.hostAttachDeadlineMs)
        const leg = await dialDataLeg(opened.connId, dataLegHeaders(opened.connTicket, generation))
        expect(leg.upgradeStatus).toBeNull()
        expect(leg.upgradeHeaders?.[RELAY_HOST_DATA_ATTACHED_HEADER]).toBe('1')
        expect(strip(await client.frame(0), 'relay-hello').ok).toBe(true)
        const replay = await dialDataLeg(
          opened.connId,
          dataLegHeaders(opened.connTicket, generation)
        )
        expect(replay.upgradeStatus).toBe(401)
        expect(attachTimers.at(-1)?.cancelled).toBe(true)
      })

      it('issues a fresh connId and ticket per admission', async () => {
        const { keys, host, opened } = await admitted()
        const second = await dialClient(
          keys.relayHostId,
          provisionClient(keys.relayHostId, 'resume')
        )
        const reopened = await connOpen(host, 1)
        expect(second.closed).toBeNull()
        expect(reopened.connId).not.toBe(opened.connId)
        expect(reopened.connTicket).not.toBe(opened.connTicket)
      })

      it('refuses a wrong ticket, connId or generation, or missing headers, with 401', async () => {
        const { client, opened, generation } = await admitted()
        for (const [connId, headers] of [
          [opened.connId, dataLegHeaders(newBearer(), generation)],
          [randomBytes(16).toString('base64url'), dataLegHeaders(opened.connTicket, generation)],
          [opened.connId, dataLegHeaders(opened.connTicket, generation + 1)],
          [opened.connId, dataLegHeaders(opened.connTicket, generation - 1)],
          [opened.connId, { [RELAY_HOST_DATA_TICKET_HEADER]: opened.connTicket }],
          [
            opened.connId,
            { ...dataLegHeaders(opened.connTicket, 0), [RELAY_HOST_DATA_GENERATION_HEADER]: '1e0' }
          ],
          [opened.connId, {}],
          ['not/a-conn-id', dataLegHeaders(opened.connTicket, generation)]
        ] as const) {
          const leg = await dialDataLeg(connId, headers)
          expect(leg.upgradeStatus).toBe(401)
        }
        expect(client.frames).toEqual([])
        // The refusals were for the stated reasons: the right ticket still attaches.
        const leg = await dialDataLeg(opened.connId, dataLegHeaders(opened.connTicket, generation))
        expect(leg.upgradeStatus).toBeNull()
        expect(strip(await client.frame(0), 'relay-hello').ok).toBe(true)
      })

      it('refuses a data leg once the attach deadline has passed', async () => {
        const { client, opened, generation } = await admitted()
        clockOffsetMs = RELAY_PROTOCOL_LIMITS.hostAttachDeadlineMs
        const leg = await dialDataLeg(opened.connId, dataLegHeaders(opened.connTicket, generation))
        expect(leg.upgradeStatus).toBe(401)
        expect(client.frames).toEqual([])
      })

      it('sends no relay-hello before the data leg attaches, and the ok hello after (C3)', async () => {
        const { keys, host, client } = await admitted()
        await settle(100)
        expect(client.frames).toEqual([])
        expect(client.closed).toBeNull()
        await attachFor(host, keys.relayHostId)
        expect(strip(await client.frame(0), 'relay-hello')).toMatchObject({
          ok: true,
          credentialKind: 'resume'
        })
      })

      it('carries the admission-time lease into the ok hello (R5b-9)', async () => {
        const before = Date.now()
        const { keys, host, client } = await admitted()
        const admittedBy = Date.now()
        // Attach 5 s later on the relay clock: the lease must not move with it.
        clockOffsetMs = 5_000
        await attachFor(host, keys.relayHostId)
        const hello = RelayHelloSchema.parse(strip(await client.frame(0), 'relay-hello'))
        if (!hello.ok) throw new Error('expected an ok hello')
        expect(hello.leaseExpiresAt).toBeGreaterThanOrEqual(
          before + ASSIGNMENT_LIMITS.activityLeaseMs
        )
        expect(hello.leaseExpiresAt).toBeLessThanOrEqual(
          admittedBy + ASSIGNMENT_LIMITS.activityLeaseMs
        )
      })

      it('closes a client whose data leg never attaches: ok:false 4404, then close attach-timeout', async () => {
        const { client, opened, generation } = await admitted()
        const timer = attachTimers.at(-1)!
        expect(timer.ms).toBe(RELAY_PROTOCOL_LIMITS.hostAttachDeadlineMs)
        clockOffsetMs = RELAY_PROTOCOL_LIMITS.hostAttachDeadlineMs
        timer.fire()
        expect(strip(await client.frame(0), 'relay-hello')).toEqual({
          ok: false,
          code: RELAY_CLOSE_CODE.HOST_OFFLINE
        })
        expect(await client.close()).toEqual({
          code: RELAY_CLOSE_CODE.HOST_OFFLINE,
          reason: RELAY_PHONE_CLOSE_REASON.HOST_ATTACH_TIMEOUT
        })
        expect(client.frames).toHaveLength(1)
        // The ticket is dead from then on, whatever the clock says.
        clockOffsetMs = 0
        const leg = await dialDataLeg(opened.connId, dataLegHeaders(opened.connTicket, generation))
        expect(leg.upgradeStatus).toBe(401)
      })

      it('drops a first relay-auth frame; its bearer never reaches the host data leg', async () => {
        const { keys, host, client } = await admitted()
        client.socket.send(
          JSON.stringify({ type: 'relay-auth', v: 1, mode: 'connect', credential: 'BEARER-MARKER' })
        )
        await settle()
        expect(client.closed).toBeNull()
        const leg = await attachFor(host, keys.relayHostId)
        expect(strip(await client.frame(0), 'relay-hello').ok).toBe(true)
        // R5b-11: with the splice wired, a later frame does reach the leg, so an empty
        // leg would not prove the drop. The leg holds exactly the later frame.
        client.socket.send('after-auth')
        await leg.until(() => leg.raw.length > 0, 'spliced frame')
        await settle()
        expect(leg.raw).toEqual(['after-auth'])
        expect(leg.raw.join('\n')).not.toContain('relay-auth')
        expect(host.raw.join('\n')).not.toContain('BEARER-MARKER')
        expect(logs.join('\n')).not.toContain('BEARER-MARKER')
        expect(client.closed).toBeNull()
      })

      it('drops a leading relay-auth frame that arrives after attach (R5a-5, R5b-11)', async () => {
        const { keys, host, client } = await admitted()
        const leg = await attachFor(host, keys.relayHostId)
        expect(strip(await client.frame(0), 'relay-hello').ok).toBe(true)
        client.socket.send(
          JSON.stringify({ type: 'relay-auth', v: 1, mode: 'connect', credential: 'BEARER-MARKER' })
        )
        client.socket.send('after-auth')
        await leg.until(() => leg.raw.length > 0, 'spliced frame')
        await settle()
        expect(leg.raw).toEqual(['after-auth'])
        expect(logs.join('\n')).not.toContain('BEARER-MARKER')
      })

      it('closes the client on any other frame before attach, and kills its ticket', async () => {
        const relayAuth = JSON.stringify({
          type: 'relay-auth',
          v: 1,
          mode: 'connect',
          credential: 'x'
        })
        const cases: { via: 'header' | 'frame'; frames: (string | Buffer)[] }[] = [
          { via: 'header', frames: ['{"type":"e2ee_hello"}'] },
          { via: 'header', frames: [relayAuth, relayAuth] },
          { via: 'header', frames: [Buffer.from(relayAuth)] },
          // With frame auth the auth frame was the first frame; nothing more may come.
          { via: 'frame', frames: [relayAuth] }
        ]
        for (const { via, frames } of cases) {
          const { client, opened, generation } = await admitted({ via })
          for (const frame of frames) client.socket.send(frame)
          expect((await client.close()).code).toBe(1008)
          expect(client.frames).toEqual([])
          const leg = await dialDataLeg(
            opened.connId,
            dataLegHeaders(opened.connTicket, generation)
          )
          expect(leg.upgradeStatus).toBe(401)
        }
      })

      it('a host replacement or rebind closes pending clients and kills their tickets (R5b-2)', async () => {
        const replaced = await admitted()
        const successor = await connectHost(replaced.keys)
        await successor.frame(1)
        expect((await replaced.client.close()).code).toBe(RELAY_CLOSE_CODE.PEER_DROPPED)
        const generations = [
          replaced.generation,
          sessions.get(replaced.keys.relayHostId)!.generation
        ]
        for (const generation of generations) {
          const leg = await dialDataLeg(
            replaced.opened.connId,
            dataLegHeaders(replaced.opened.connTicket, generation)
          )
          expect(leg.upgradeStatus).toBe(401)
        }

        // A rebind keeps the generation, so the control socket identity must refuse it.
        const rebound = await admitted()
        const ack = HostHelloAckSchema.parse(strip(rebound.host.frames[1]!, 'host-hello-ack'))
        const resuming = await helloHost(rebound.keys, {
          controlResumeSecret: ack.controlResumeSecret,
          previousGeneration: ack.generation
        })
        answerHost(resuming.host, resuming.challenge, rebound.keys)
        await resuming.host.frame(1)
        expect(sessions.get(rebound.keys.relayHostId)!.generation).toBe(rebound.generation)
        expect((await rebound.client.close()).code).toBe(RELAY_CLOSE_CODE.PEER_DROPPED)
        const leg = await dialDataLeg(
          rebound.opened.connId,
          dataLegHeaders(rebound.opened.connTicket, rebound.generation)
        )
        expect(leg.upgradeStatus).toBe(401)
      })

      it('survives a malformed frame on an attached data leg', async () => {
        const { client, opened, generation } = await admitted()
        const leg = await rawUpgrade(
          server.port(),
          `/v1/host/data/${opened.connId}`,
          dataLegHeaders(opened.connTicket, generation)
        )
        expect(leg.status).toBe(101)
        expect(strip(await client.frame(0), 'relay-hello').ok).toBe(true)
        leg.socket.write(UNMASKED_FRAME)
        await leg.ended
        expect((await client.close()).code).toBe(RELAY_CLOSE_CODE.PEER_DROPPED)
        expect((await fetch(`http://${base()}/healthz`)).status).toBe(200)
      })

      it('refuses a data leg for a client that already left', async () => {
        const { client, opened, generation } = await admitted()
        client.socket.close()
        await client.close()
        await settle()
        const leg = await dialDataLeg(opened.connId, dataLegHeaders(opened.connTicket, generation))
        expect(leg.upgradeStatus).toBe(401)
      })

      it('closes the client when its attached data leg closes', async () => {
        const { keys, host, client } = await admitted()
        const leg = await attachFor(host, keys.relayHostId)
        await client.frame(0)
        leg.socket.close()
        expect((await client.close()).code).toBe(RELAY_CLOSE_CODE.PEER_DROPPED)
      })

      describe('splice (Task 5c)', () => {
        async function spliced(): Promise<{
          keys: HostKeys
          host: Peer
          client: Peer
          leg: Peer
        }> {
          const { keys, host, client } = await admitted()
          const leg = await attachFor(host, keys.relayHostId)
          expect(strip(await client.frame(0), 'relay-hello').ok).toBe(true)
          return { keys, host, client, leg }
        }

        it('carries bytes both ways unchanged; text stays text and binary stays binary', async () => {
          const { client, leg } = await spliced()
          const binary = Buffer.from([0, 1, 2, 0x7b, 250, 255])
          const text = '{"type":"e2ee_hello","n":"PLAINTEXT-MARKER"}'
          client.socket.send(binary, { binary: true })
          client.socket.send(text)
          await leg.until(() => leg.received.length >= 2, 'client frames at the leg')
          expect(leg.received).toEqual([
            { bytes: binary, isBinary: true },
            { bytes: Buffer.from(text), isBinary: false }
          ])
          const back = Buffer.from([255, 0, 9])
          leg.socket.send(back, { binary: true })
          leg.socket.send('host-text')
          await client.until(() => client.received.length >= 3, 'leg frames at the client')
          // received[0] is the relay-hello.
          expect(client.received.slice(1)).toEqual([
            { bytes: back, isBinary: true },
            { bytes: Buffer.from('host-text'), isBinary: false }
          ])
        })

        it('keeps every pair apart, and a host with no client receives no frame (ruling 1)', async () => {
          const first = await spliced()
          const second = await spliced()
          const idle = await liveHost()
          const idleHost = hostPeers.get(idle.relayHostId)!
          const idleFrames = idleHost.raw.length
          first.client.socket.send('to-first')
          second.client.socket.send('to-second')
          first.leg.socket.send('from-first')
          await first.leg.until(() => first.leg.raw.length > 0, 'first leg frame')
          await second.leg.until(() => second.leg.raw.length > 0, 'second leg frame')
          await first.client.until(() => first.client.raw.length > 1, 'first client frame')
          await settle()
          expect(first.leg.raw).toEqual(['to-first'])
          expect(second.leg.raw).toEqual(['to-second'])
          expect(first.client.raw.slice(1)).toEqual(['from-first'])
          expect(second.client.raw).toHaveLength(1)
          // Control sockets never carry data frames.
          for (const control of [first.host, second.host, idleHost]) {
            expect(control.raw.join('\n')).not.toMatch(/to-first|to-second|from-first/)
          }
          expect(idleHost.raw).toHaveLength(idleFrames)
        })

        it('gives a client refused by admission no spliced frame (ruling 1)', async () => {
          const { keys, leg } = await spliced()
          const refused = await dialClient(keys.relayHostId, newBearer())
          leg.socket.send('host-frame')
          expect((await refused.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
          await settle()
          expect(refused.raw).toHaveLength(1)
          expect(strip(refused.frames[0]!, 'relay-hello')).toEqual({
            ok: false,
            code: RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL
          })
        })

        it('logs no frame payload (ruling 3)', async () => {
          const { client, leg } = await spliced()
          client.socket.send('client PLAINTEXT-MARKER')
          leg.socket.send('host PLAINTEXT-MARKER')
          await leg.until(() => leg.raw.length > 0, 'leg frame')
          await client.until(() => client.raw.length > 1, 'client frame')
          client.socket.close()
          await leg.close()
          expect(logs.length).toBeGreaterThan(0)
          for (const line of logs) expect(line).not.toContain('PLAINTEXT-MARKER')
        })

        it('carries a burst far above high water without closing (pause, never drop)', async () => {
          const { client, leg } = await spliced()
          const frames = 192
          const size = 64 * 1024
          // 12 MiB while the leg reads nothing: more than spliceHardQueuedBytes, so a
          // relay that did not pause the client would buffer past the cap and close
          // with 4429. With pause and resume, the excess waits on the client side.
          expect(frames * size).toBeGreaterThan(RELAY_ADMISSION_BUDGETS.spliceHardQueuedBytes)
          leg.socket.pause()
          for (let index = 0; index < frames; index += 1) {
            client.socket.send(Buffer.alloc(size, index % 251), { binary: true })
          }
          await settle(500)
          expect(leg.closed).toBeNull()
          expect(client.closed).toBeNull()
          leg.socket.resume()
          await leg.until(() => leg.received.length >= frames || leg.closed !== null, 'burst')
          expect(leg.closed).toBeNull()
          expect(client.closed).toBeNull()
          expect(leg.received).toHaveLength(frames)
          leg.received.forEach((frame, index) => {
            expect(frame.isBinary).toBe(true)
            expect(frame.bytes.equals(Buffer.alloc(size, index % 251))).toBe(true)
          })
        })

        it('does not cut a burst of minimum-size E2EE frames, live or stalled (R5c-5)', async () => {
          // E2EE v2 adds 82 bytes to every sealed frame (paired-e2ee-v2-physical-channel.ts
          // byteLengthOf), so no real data frame is smaller than this.
          const frame = Buffer.alloc(82, 7)
          // More than spliceHardQueuedFrames, so a per-burst frame count would trip 4429.
          const count = 6_000
          for (const direction of ['client-to-host', 'host-to-client'] as const) {
            for (const stalled of [false, true]) {
              const { client, leg } = await spliced()
              const source = direction === 'client-to-host' ? client : leg
              const sink = direction === 'client-to-host' ? leg : client
              const before = sink.received.length
              if (stalled) sink.socket.pause()
              for (let index = 0; index < count; index += 1) {
                source.socket.send(frame, { binary: true })
              }
              if (stalled) {
                await settle(300)
                sink.socket.resume()
              }
              await sink.until(
                () =>
                  sink.received.length - before >= count ||
                  sink.closed !== null ||
                  source.closed !== null,
                `${direction} stalled=${stalled}`
              )
              expect({ direction, stalled, closed: source.closed ?? sink.closed }).toEqual({
                direction,
                stalled,
                closed: null
              })
              expect(sink.received.length - before).toBe(count)
            }
          }
        })

        it('closes the data leg when the client leaves (R5c-4)', async () => {
          const { client, leg } = await spliced()
          client.socket.close()
          expect((await leg.close()).code).toBe(RELAY_CLOSE_CODE.PEER_DROPPED)
        })

        it('closes the client when the data leg leaves (R5c-4)', async () => {
          const { client, leg } = await spliced()
          leg.socket.close()
          expect((await client.close()).code).toBe(RELAY_CLOSE_CODE.PEER_DROPPED)
        })

        it('drops a leading host-data-auth frame; its ticket never reaches the client (R5b-7)', async () => {
          const { client, leg } = await spliced()
          leg.socket.send(
            JSON.stringify({ type: 'host-data-auth', v: 1, connTicket: 'TICKET-MARKER', generation: 1 })
          )
          leg.socket.send('after-auth')
          await client.until(() => client.raw.length > 1, 'client frame')
          await settle()
          expect(client.raw.slice(1)).toEqual(['after-auth'])
          expect(client.raw.join('\n')).not.toContain('TICKET-MARKER')
          expect(logs.join('\n')).not.toContain('TICKET-MARKER')
        })

        it('drops only a leading text host-data-auth frame', async () => {
          const prefixed = Buffer.from('{"type":"host-data-auth","x":1}')
          // Binary first frame with the same bytes: forwarded.
          const binaryCase = await spliced()
          binaryCase.leg.socket.send(prefixed, { binary: true })
          await binaryCase.client.until(() => binaryCase.client.received.length > 1, 'binary')
          expect(binaryCase.client.received[1]).toEqual({ bytes: prefixed, isBinary: true })
          // Not the first frame: forwarded.
          const laterCase = await spliced()
          laterCase.leg.socket.send('first')
          laterCase.leg.socket.send(prefixed.toString())
          await laterCase.client.until(() => laterCase.client.raw.length > 2, 'later')
          expect(laterCase.client.raw.slice(1)).toEqual(['first', prefixed.toString()])
        })
      })

      describe('session lifecycle (Task 5d)', () => {
        const LIMIT = RELAY_PROTOCOL_LIMITS.maxConnectionsPerHost

        // A client on this host, admitted with this bearer; attached when attach is true.
        async function addClient(
          keys: HostKeys,
          host: Peer,
          bearer: string,
          attach: boolean
        ): Promise<{ client: Peer; leg: Peer | null }> {
          const nth = connOpens(host).length
          const client = await dialClient(keys.relayHostId, bearer)
          await connOpen(host, nth)
          if (!attach) {
            return { client, leg: null }
          }
          const leg = await attachFor(host, keys.relayHostId, nth)
          expect(strip(await client.frame(0), 'relay-hello').ok).toBe(true)
          return { client, leg }
        }

        // Proves the splice still carries frames both ways.
        async function expectFlowing(client: Peer, leg: Peer, marker: string): Promise<void> {
          client.socket.send(`to-host-${marker}`)
          leg.socket.send(`to-client-${marker}`)
          await leg.until(() => leg.raw.includes(`to-host-${marker}`), 'frame at the leg')
          await client.until(() => client.raw.includes(`to-client-${marker}`), 'frame at client')
          expect(client.closed).toBeNull()
          expect(leg.closed).toBeNull()
        }

        async function refusedWithLimit(keys: HostKeys, bearer: string): Promise<void> {
          const refused = await dialClient(keys.relayHostId, bearer)
          expect(strip(await refused.frame(0), 'relay-hello')).toEqual({
            ok: false,
            code: RELAY_CLOSE_CODE.LIMIT_EXCEEDED
          })
          expect((await refused.close()).code).toBe(RELAY_CLOSE_CODE.LIMIT_EXCEEDED)
        }

        it('keeps a spliced client across a control replacement (R5d-2)', async () => {
          const { keys, host, client } = await admitted()
          const leg = await attachFor(host, keys.relayHostId)
          expect(strip(await client.frame(0), 'relay-hello').ok).toBe(true)
          const successor = await connectHost(keys)
          await successor.frame(1)
          expect((await host.close()).code).toBe(RELAY_CLOSE_CODE.PEER_DROPPED)
          await settle()
          await expectFlowing(client, leg, 'after-replace')
        })

        it('keeps a spliced client across a control close and the host reconnect (R5d-2)', async () => {
          const { keys, host, client } = await admitted()
          const leg = await attachFor(host, keys.relayHostId)
          expect(strip(await client.frame(0), 'relay-hello').ok).toBe(true)
          host.socket.close()
          await host.close()
          await settle()
          expect(sessions.size).toBe(0)
          await expectFlowing(client, leg, 'host-gone')
          const successor = await connectHost(keys)
          await successor.frame(1)
          await expectFlowing(client, leg, 'host-back')
        })

        it('still closes a pending client on a control replacement, next to a spliced one (R5b-2)', async () => {
          const { keys, host, client } = await admitted()
          const leg = await attachFor(host, keys.relayHostId)
          expect(strip(await client.frame(0), 'relay-hello').ok).toBe(true)
          const pending = await addClient(
            keys,
            host,
            provisionClient(keys.relayHostId, 'resume'),
            false
          )
          const successor = await connectHost(keys)
          await successor.frame(1)
          expect((await pending.client.close()).code).toBe(RELAY_CLOSE_CODE.PEER_DROPPED)
          await expectFlowing(client, leg, 'beside-pending')
        })

        it('still closes a pending client on a control close, next to a spliced one (R5b-2)', async () => {
          const { keys, host, client } = await admitted()
          const leg = await attachFor(host, keys.relayHostId)
          expect(strip(await client.frame(0), 'relay-hello').ok).toBe(true)
          const pending = await addClient(
            keys,
            host,
            provisionClient(keys.relayHostId, 'resume'),
            false
          )
          host.socket.close()
          await host.close()
          expect((await pending.client.close()).code).toBe(RELAY_CLOSE_CODE.PEER_DROPPED)
          await expectFlowing(client, leg, 'beside-pending-close')
        })

        it('refuses the ninth client of a host with 4429, spliced or pending; a freed slot is reused (R5d-1)', async () => {
          const keys = await liveHost()
          const host = hostPeers.get(keys.relayHostId)!
          const resume = provisionClient(keys.relayHostId, 'resume')
          const admittedClients: { client: Peer; leg: Peer | null }[] = []
          for (let index = 0; index < LIMIT; index += 1) {
            admittedClients.push(await addClient(keys, host, resume, index % 2 === 0))
          }
          // An invite over the limit is refused and stays unconsumed.
          const invite = provisionClient(keys.relayHostId, 'invite')
          await refusedWithLimit(keys, invite)
          expect(inviteConsumed(invite)).toBe(false)
          expect(connOpens(host)).toHaveLength(LIMIT)
          // Tearing one splice down frees its slot.
          admittedClients[0]!.leg!.socket.close()
          await admittedClients[0]!.client.close()
          await settle()
          const next = await addClient(keys, host, invite, true)
          expect(next.client.closed).toBeNull()
          await refusedWithLimit(keys, resume)
        })

        it('keeps the per-host count across a control replacement (R5d-1)', async () => {
          const keys = await liveHost()
          const host = hostPeers.get(keys.relayHostId)!
          const resume = provisionClient(keys.relayHostId, 'resume')
          for (let index = 0; index < LIMIT; index += 1) {
            await addClient(keys, host, resume, true)
          }
          const successor = await connectHost(keys)
          await successor.frame(1)
          await settle()
          await refusedWithLimit(keys, resume)
          expect(connOpens(successor)).toHaveLength(0)
        })

        it('revokes for the owner: host and every client close with 4401, rows refuse (R5d-3)', async () => {
          const { keys, host, client } = await admitted()
          const leg = await attachFor(host, keys.relayHostId)
          expect(strip(await client.frame(0), 'relay-hello').ok).toBe(true)
          const resume = provisionClient(keys.relayHostId, 'resume')
          const pending = await addClient(keys, host, resume, false)
          const response = await revoke(GOOD_TOKEN, { relayHostId: keys.relayHostId })
          expect(response.status).toBe(200)
          expect(await response.json()).toEqual({ revoked: true })
          expect((await host.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
          expect((await client.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
          expect((await pending.client.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
          await leg.close()
          expect(store.hasLiveHostCredential(keys.relayHostId, IDENTITY.userId, Date.now())).toBe(
            false
          )
          expect(store.admitResume({ presentedHash: hashBearer(resume), nowMs: Date.now() })).toBeNull()
          expect(sessions.get(keys.relayHostId)).toBeUndefined()
          // The host cannot come back.
          const again = open('/v1/host/control', { authorization: `Bearer ${GOOD_TOKEN}` })
          await again.until(() => again.socket.readyState === WebSocket.OPEN, 'open')
          again.socket.send(hostHello(keys))
          expect((await again.close()).code).toBe(RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL)
          expect(logs.some((line) => line.includes(`revoked relayHostId=${keys.relayHostId}`))).toBe(
            true
          )
          for (const line of logs) {
            expect(line).not.toContain(IDENTITY.userId)
            expect(line).not.toContain(GOOD_TOKEN)
            expect(line).not.toContain(resume)
          }
        })

        it('refuses a revoke from a non-owner, for an unknown host, or without a token; nothing changes (R5d-3)', async () => {
          const { keys, host, client } = await admitted()
          const leg = await attachFor(host, keys.relayHostId)
          expect(strip(await client.frame(0), 'relay-hello').ok).toBe(true)
          const resume = provisionClient(keys.relayHostId, 'resume')
          // The provisioning refusal for a host owned by another account.
          const provisionRefusal = await fetch(`http://${base()}/v1/provision`, {
            method: 'POST',
            headers: { authorization: `Bearer ${OTHER_TOKEN}`, 'content-type': 'application/json' },
            body: JSON.stringify({
              relayHostId: keys.relayHostId,
              kind: 'host',
              credentialHash: hashBearer(newBearer()),
              expiresAtMs: Date.now() + DAY_MS
            })
          })
          const refusalBody = await provisionRefusal.json()
          const foreign = await revoke(OTHER_TOKEN, { relayHostId: keys.relayHostId })
          expect(foreign.status).toBe(provisionRefusal.status)
          expect(await foreign.json()).toEqual(refusalBody)
          const unknown = await revoke(GOOD_TOKEN, { relayHostId: newHostKeys().relayHostId })
          expect(unknown.status).toBe(provisionRefusal.status)
          expect(await unknown.json()).toEqual(refusalBody)
          expect((await revoke(null, { relayHostId: keys.relayHostId })).status).toBe(401)
          expect((await revoke('forged', { relayHostId: keys.relayHostId })).status).toBe(401)
          expect((await revoke(GOOD_TOKEN, { relayHostId: 'not a host id' })).status).toBe(400)
          await settle()
          expect(host.closed).toBeNull()
          expect(store.hasLiveHostCredential(keys.relayHostId, IDENTITY.userId, Date.now())).toBe(
            true
          )
          expect(
            store.admitResume({ presentedHash: hashBearer(resume), nowMs: Date.now() })
          ).not.toBeNull()
          await expectFlowing(client, leg, 'after-refused-revoke')
          for (const line of logs) {
            expect(line).not.toContain(OTHER_IDENTITY.userId)
            expect(line).not.toContain(OTHER_TOKEN)
          }
        })

        it('closes only the splice whose frame would pass the process byte cap, with 4429 (R5d-4)', async () => {
          await server.close()
          const budget = new ProcessQueuedByteBudget(64 * 1024)
          await startServer({ processBudget: budget })
          const over = await admitted()
          const overLeg = await attachFor(over.host, over.keys.relayHostId)
          expect(strip(await over.client.frame(0), 'relay-hello').ok).toBe(true)
          const other = await admitted()
          const otherLeg = await attachFor(other.host, other.keys.relayHostId)
          expect(strip(await other.client.frame(0), 'relay-hello').ok).toBe(true)
          // Under the splice cap, over the process cap once the overhead is charged.
          over.client.socket.send(Buffer.alloc(64 * 1024 - 63), { binary: true })
          expect((await over.client.close()).code).toBe(RELAY_CLOSE_CODE.LIMIT_EXCEEDED)
          expect((await overLeg.close()).code).toBe(RELAY_CLOSE_CODE.LIMIT_EXCEEDED)
          expect(overLeg.received).toEqual([])
          for (let index = 0; index < 20; index += 1) {
            other.client.socket.send(Buffer.alloc(100), { binary: true })
          }
          await otherLeg.until(() => otherLeg.received.length === 20, 'small frames')
          await expectFlowing(other.client, otherLeg, 'beside-cap')
          await settle()
          expect(budget.current()).toBe(0)
        })
      })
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
    const opened = await connOpen(host)
    const leg = await dialDataLeg(
      opened.connId,
      dataLegHeaders(opened.connTicket, sessions.get(keys.relayHostId)!.generation)
    )
    await client.frame(0)
    // A refused data leg logs too; none of it may carry the ticket or the connId.
    await dialDataLeg(opened.connId, dataLegHeaders(opened.connTicket, 1))
    expect(leg.upgradeStatus).toBeNull()
    const forged = open('/v1/host/control', { authorization: 'Bearer forged-token-text' })
    await forged.close()
    const text = logs.join('\n')
    expect(logs.length).toBeGreaterThan(0)
    expect(text).toContain(keys.relayHostId)
    for (const secret of [
      GOOD_TOKEN,
      'forged-token-text',
      bearer,
      hashBearer(bearer),
      opened.connTicket,
      opened.connId
    ]) {
      expect(text).not.toContain(secret)
    }
    for (const claim of Object.values(IDENTITY)) {
      expect(text).not.toContain(claim)
    }
  })
})

describe('home relay ingress limit', () => {
  async function withServer(
    run: (port: number) => Promise<void>,
    verifyIdentity: (token: string) => Promise<OrcaIdentity> = async () => {
      throw new OrcaIdentityError()
    }
  ): Promise<void> {
    const dir = mkdtempSync(join(tmpdir(), 'relay-home-ingress-'))
    const store = new HomeRelayCredentialStore(join(dir, 'relay.sqlite'))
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
      verifyIdentity,
      log: () => {}
    })
    await server.listen()
    try {
      await run(server.port())
    } finally {
      await server.close()
      store.close()
      rmSync(dir, { recursive: true, force: true })
    }
  }

  async function upgradeStatus(port: number, path: string): Promise<number | null> {
    const peer = new Peer(new WebSocket(`ws://127.0.0.1:${port}${path}`))
    await peer.close()
    return peer.upgradeStatus
  }

  it('gives data legs their own 300 per minute budget, apart from client upgrades (R5b-8)', async () => {
    expect(DATA_LEG_MAX_PER_MINUTE).toBe(300)
    await withServer(async (port) => {
      const unknownLeg = `/v1/host/data/${randomBytes(16).toString('base64url')}`
      // Past the 30/min pre-auth budget, data legs are still judged on their ticket.
      for (let i = 0; i < DATA_LEG_MAX_PER_MINUTE; i++) {
        expect(await upgradeStatus(port, unknownLeg)).toBe(401)
      }
      expect(await upgradeStatus(port, unknownLeg)).toBe(429)
      // Data-leg dials spent none of the client budget: 30 more, then 429.
      const limit = RELAY_ADMISSION_BUDGETS.maxPreAuthAttemptsPerSourcePerMinute
      for (let i = 0; i < limit; i++) {
        expect(await upgradeStatus(port, '/v1/connect/abc')).toBe(400)
      }
      expect(await upgradeStatus(port, '/v1/connect/abc')).toBe(429)
      // And client upgrades spent none of what is left of the data-leg window.
      expect(await upgradeStatus(port, unknownLeg)).toBe(429)
    })
  }, 30_000)

  it('keeps refusing the 31st client upgrade from one IP after data-leg dials', async () => {
    await withServer(async (port) => {
      const unknownLeg = `/v1/host/data/${randomBytes(16).toString('base64url')}`
      for (let i = 0; i < 31; i++) {
        expect(await upgradeStatus(port, unknownLeg)).toBe(401)
      }
      const limit = RELAY_ADMISSION_BUDGETS.maxPreAuthAttemptsPerSourcePerMinute
      for (let i = 0; i < limit; i++) {
        expect(await upgradeStatus(port, '/v1/connect/abc')).toBe(400)
      }
      expect(await upgradeStatus(port, '/v1/connect/abc')).toBe(429)
    })
  })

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

  describe('malformed input (R5b-10)', () => {
    it('answers an unparseable upgrade target with 400 and keeps serving', async () => {
      await withServer(async (port) => {
        const bad = await rawUpgrade(port, 'http://[')
        expect(bad.status).toBe(400)
        await bad.ended
        const client = new Peer(new WebSocket(`ws://127.0.0.1:${port}/v1/connect/AAAAAAAAAAAAAAAA`))
        await client.until(() => client.socket.readyState === WebSocket.OPEN, 'client open')
        client.socket.terminate()
      })
    })

    it('runs the limiter before parsing: the 31st malformed target gets 429', async () => {
      await withServer(async (port) => {
        const limit = RELAY_ADMISSION_BUDGETS.maxPreAuthAttemptsPerSourcePerMinute
        for (let i = 0; i < limit; i++) {
          expect((await rawUpgrade(port, 'http://[')).status).toBe(400)
        }
        expect((await rawUpgrade(port, 'http://[')).status).toBe(429)
      })
    })

    it('refuses a target that normalizes to another route, so data-leg budget never reaches it', async () => {
      await withServer(async (port) => {
        for (const target of [
          '/v1/host/data/../../connect/AAAAAAAAAAAAAAAA',
          '/v1/host/data/%2e%2e/%2e%2e/connect/AAAAAAAAAAAAAAAA',
          'http://relay.test/v1/connect/AAAAAAAAAAAAAAAA',
          '/v1/connect/AAAAAAAAAAAAAAAA?x=1'
        ]) {
          expect((await rawUpgrade(port, target)).status).toBe(400)
        }
      })
    })

    it('survives a malformed frame on a client socket', async () => {
      await withServer(async (port) => {
        const client = await rawUpgrade(port, '/v1/connect/AAAAAAAAAAAAAAAA')
        expect(client.status).toBe(101)
        client.socket.write(UNMASKED_FRAME)
        await client.ended
        expect((await fetch(`http://127.0.0.1:${port}/healthz`)).status).toBe(200)
      })
    })

    it('survives a malformed frame on a host control socket', async () => {
      await withServer(
        async (port) => {
          const host = await rawUpgrade(port, '/v1/host/control', {
            authorization: `Bearer ${GOOD_TOKEN}`
          })
          expect(host.status).toBe(101)
          host.socket.write(UNMASKED_FRAME)
          await host.ended
          expect((await fetch(`http://127.0.0.1:${port}/healthz`)).status).toBe(200)
        },
        async () => IDENTITY
      )
    })

    it('survives a TCP reset while the host bearer is being verified', async () => {
      let verifying: () => void = () => {}
      const started = new Promise<void>((resolve) => {
        verifying = resolve
      })
      await withServer(
        async (port) => {
          const socket = tcpConnect(port, '127.0.0.1')
          socket.on('error', () => {})
          await new Promise<void>((resolve) => socket.once('connect', () => resolve()))
          socket.write(
            'GET /v1/host/control HTTP/1.1\r\nHost: relay.test\r\nUpgrade: websocket\r\n' +
              'Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n' +
              `Sec-WebSocket-Key: ${randomBytes(16).toString('base64')}\r\n` +
              `authorization: Bearer ${GOOD_TOKEN}\r\n\r\n`
          )
          await started
          socket.resetAndDestroy()
          // Let the reset land while verification is still pending, then let it finish.
          await new Promise((resolve) => setTimeout(resolve, 100))
          expect((await fetch(`http://127.0.0.1:${port}/healthz`)).status).toBe(200)
        },
        () => {
          verifying()
          return new Promise((_resolve, reject) =>
            setTimeout(() => reject(new OrcaIdentityError()), 200)
          )
        }
      )
    })
  })
})
