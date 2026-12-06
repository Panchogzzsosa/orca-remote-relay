import type { IncomingMessage, Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import type { Duplex } from 'node:stream'
import { createAdaptorServer } from '@hono/node-server'
import { RELAY_ADMISSION_BUDGETS } from '@orca-cloud/relay-contract/admission-budgets'
import { RELAY_CLOSE_CODE } from '@orca-cloud/relay-contract/close-codes'
import {
  decodeRelayPhoneAuthHeader,
  HostDataAuthSchema,
  RELAY_HOST_DATA_ATTACHED_HEADER,
  RELAY_HOST_DATA_GENERATION_HEADER,
  RELAY_HOST_DATA_TICKET_HEADER
} from '@orca-cloud/relay-contract/control-messages'
import { RELAY_PROTOCOL_LIMITS } from '@orca-cloud/relay-contract/protocol-limits'
import { RelayHostIdSchema } from '@orca-cloud/relay-contract'
import { Hono } from 'hono'
import { WebSocketServer } from 'ws'
import { runClientConnect } from './client-connect.js'
import { closeControlSocket } from './control-frame.js'
import type { HomeRelayConfig } from './config.js'
import type { HomeRelayCredentialStore } from './credential-store.js'
import { createDirectorRoutes } from './director.js'
import { runHostControl } from './host-control.js'
import { HostDataLegRegistry, type SetAttachTimer } from './host-data-leg.js'
import { createIpLimiter, DATA_LEG_MAX_PER_MINUTE } from './ingress-limits.js'
import { HostSessionRegistry } from './host-session.js'
import type { OrcaIdentity } from './orca-identity.js'
import { createProvisioningRoutes } from './provisioning.js'

// Same cap as the desktop's control socket (relay-control-socket-factory.ts maxPayload).
const HOST_CONTROL_MAX_PAYLOAD = 64 * 1024
const HOST_CONTROL_PATH = '/v1/host/control'
const CLIENT_CONNECT_PREFIX = '/v1/connect/'
const HOST_DATA_PREFIX = '/v1/host/data/'
// connIds this relay issues are 22 base64url characters; anything else cannot match.
const CONN_ID_RE = /^[A-Za-z0-9_-]{1,128}$/
const HOST_BEARER_RE = /^Bearer ([^\s]+)$/

export type HomeRelayServer = {
  listen(): Promise<void>
  close(): Promise<void>
  // The bound port; useful when config.port is 0.
  port(): number
}

export function createHomeRelayServer(args: {
  config: HomeRelayConfig
  store: HomeRelayCredentialStore
  verifyIdentity: (token: string) => Promise<OrcaIdentity>
  log: (line: string) => void
  sessions?: HostSessionRegistry
  now?: () => number
  // Test seam for the host attach deadline.
  setAttachTimer?: SetAttachTimer
}): HomeRelayServer {
  const now = args.now ?? Date.now
  // Unauthenticated upgrade attempts per IP, checked before any identity work.
  const ingress = createIpLimiter({
    maxPerMinute: RELAY_ADMISSION_BUDGETS.maxPreAuthAttemptsPerSourcePerMinute
  })
  // Host data legs count against their own budget (R5b-8).
  const dataLegIngress = createIpLimiter({ maxPerMinute: DATA_LEG_MAX_PER_MINUTE })
  const sessions = args.sessions ?? new HostSessionRegistry()
  const dataLegs = new HostDataLegRegistry(args.setAttachTimer)
  const app = new Hono()
  app.get('/healthz', (context) => context.text('ok'))
  app.route('/', createDirectorRoutes({ publicOrigin: args.config.publicOrigin, now }))
  app.route(
    '/',
    createProvisioningRoutes({
      store: args.store,
      verifyIdentity: args.verifyIdentity,
      now,
      log: args.log
    })
  )

  const server = createAdaptorServer({ fetch: app.fetch }) as Server
  const hosts = new WebSocketServer({ noServer: true, maxPayload: HOST_CONTROL_MAX_PAYLOAD })
  const clients = new WebSocketServer({
    noServer: true,
    maxPayload: RELAY_PROTOCOL_LIMITS.maxFrameBytes
  })
  const hostData = new WebSocketServer({
    noServer: true,
    maxPayload: RELAY_PROTOCOL_LIMITS.maxFrameBytes
  })
  // A data leg is upgraded only after its ticket was claimed, so every 101 here is an
  // attach. The header tells the desktop not to send a host-data-auth frame
  // (relay-data-socket-opener.ts onUpgrade/onOpen).
  hostData.on('headers', (headers) => {
    headers.push(`${RELAY_HOST_DATA_ATTACHED_HEADER}: 1`)
  })
  const deps = {
    publicOrigin: args.config.publicOrigin,
    store: args.store,
    sessions,
    dataLegs,
    now,
    log: args.log
  }

  server.on('upgrade', (request: IncomingMessage, socket: Duplex, head: Buffer) => {
    // First, so a flood cannot force JWKS fetches or store reads. An unknown peer
    // address is refused. Behind a proxy every client shares its address. Only the path
    // is read before this, to pick the data-leg limiter or the pre-auth one.
    const ip = request.socket.remoteAddress
    const url = new URL(request.url ?? '/', 'http://relay.invalid')
    const limiter = url.pathname.startsWith(HOST_DATA_PREFIX) ? dataLegIngress : ingress
    if (ip === undefined || !limiter.allow(ip, now())) {
      rejectUpgrade(socket, 429, 'Too Many Requests')
      return
    }
    if (url.search) {
      rejectUpgrade(socket, 400, 'Bad Request')
      return
    }
    if (url.pathname === HOST_CONTROL_PATH) {
      upgradeHost(request, socket, head)
      return
    }
    if (url.pathname.startsWith(HOST_DATA_PREFIX)) {
      upgradeHostData(request, socket, head, url.pathname.slice(HOST_DATA_PREFIX.length))
      return
    }
    if (url.pathname.startsWith(CLIENT_CONNECT_PREFIX)) {
      const relayHostId = RelayHostIdSchema.safeParse(
        url.pathname.slice(CLIENT_CONNECT_PREFIX.length)
      )
      if (!relayHostId.success) {
        rejectUpgrade(socket, 400, 'Bad Request')
        return
      }
      const headerBearer = decodeRelayPhoneAuthHeader(firstHeader(request.headers.authorization))
      clients.handleUpgrade(request, socket, head, (webSocket) => {
        runClientConnect(webSocket, relayHostId.data, headerBearer, deps)
      })
      return
    }
    rejectUpgrade(socket, 404, 'Not Found')
  })

  // The host's bearer is verified before the upgrade, as in production; a refused
  // host gets a plain 401 and never a socket.
  function upgradeHost(request: IncomingMessage, socket: Duplex, head: Buffer): void {
    const bearer = HOST_BEARER_RE.exec(firstHeader(request.headers.authorization) ?? '')?.[1]
    if (!bearer) {
      args.log('relay-home: host-refused relayHostId=- kind=host')
      rejectUpgrade(socket, 401, 'Unauthorized')
      return
    }
    args.verifyIdentity(bearer).then(
      (identity) => {
        if (socket.destroyed) {
          return
        }
        hosts.handleUpgrade(request, socket, head, (webSocket) => {
          runHostControl(webSocket, identity, deps)
        })
      },
      () => {
        // verifyOrcaAccessToken turns every failure into OrcaIdentityError, so a refusal
        // is always a 401. The error itself is never logged.
        args.log('relay-home: host-refused relayHostId=- kind=host')
        rejectUpgrade(socket, 401, 'Unauthorized')
      }
    )
  }

  // The host data leg: authenticated by the conn-open ticket and the control generation
  // in upgrade headers, checked before the upgrade. Every refusal is the same bare 401.
  function upgradeHostData(
    request: IncomingMessage,
    socket: Duplex,
    head: Buffer,
    connId: string
  ): void {
    const refuse = (): void => {
      args.log('relay-home: host-data-refused relayHostId=- kind=host-data')
      rejectUpgrade(socket, 401, 'Unauthorized')
    }
    const ticket = firstHeader(request.headers[RELAY_HOST_DATA_TICKET_HEADER])
    const generation = firstHeader(request.headers[RELAY_HOST_DATA_GENERATION_HEADER])
    // Same header parse as production (relay-server.ts:886-894).
    const auth = HostDataAuthSchema.safeParse({
      v: 1,
      connTicket: ticket,
      generation: generation !== undefined && /^\d+$/.test(generation) ? Number(generation) : NaN
    })
    if (!CONN_ID_RE.test(connId) || !auth.success) {
      refuse()
      return
    }
    const claimed = dataLegs.claim({
      connId,
      connTicket: auth.data.connTicket,
      generation: auth.data.generation,
      nowMs: now(),
      isCurrentControl: (relayHostId, hostSocket, owningGeneration) => {
        const session = sessions.get(relayHostId)
        return (
          session !== undefined &&
          session.socket === hostSocket &&
          session.generation === owningGeneration &&
          sessions.isLive(relayHostId)
        )
      }
    })
    if (!claimed) {
      refuse()
      return
    }
    // The ticket is spent. If the upgrade never completes, the waiting client is closed
    // rather than left to hang.
    const abandon = (): void => {
      closeControlSocket(claimed.client, RELAY_CLOSE_CODE.PEER_DROPPED, 'host data failed')
    }
    socket.once('close', abandon)
    hostData.handleUpgrade(request, socket, head, (dataLeg) => {
      socket.off('close', abandon)
      if (claimed.client.readyState !== claimed.client.OPEN) {
        closeControlSocket(dataLeg, RELAY_CLOSE_CODE.PEER_DROPPED, 'client left')
        return
      }
      claimed.onAttach(dataLeg)
    })
  }

  return {
    listen() {
      return new Promise((resolve, reject) => {
        server.once('error', reject)
        server.listen(args.config.port, () => {
          server.off('error', reject)
          resolve()
        })
      })
    },
    async close() {
      sessions.closeAll()
      dataLegs.closeAll()
      for (const socket of [...hosts.clients, ...clients.clients, ...hostData.clients]) {
        socket.terminate()
      }
      hosts.close()
      clients.close()
      hostData.close()
      await new Promise<void>((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()))
        server.closeAllConnections()
      })
    },
    port() {
      return (server.address() as AddressInfo).port
    }
  }
}

function firstHeader(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value
}

function rejectUpgrade(socket: Duplex, status: number, text: string): void {
  if (socket.destroyed) {
    return
  }
  socket.end(`HTTP/1.1 ${status} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`)
}
