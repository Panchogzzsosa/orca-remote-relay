import type { IncomingMessage, Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import type { Duplex } from 'node:stream'
import { createAdaptorServer } from '@hono/node-server'
import { RELAY_ADMISSION_BUDGETS } from '@orca-cloud/relay-contract/admission-budgets'
import { decodeRelayPhoneAuthHeader } from '@orca-cloud/relay-contract/control-messages'
import { RELAY_PROTOCOL_LIMITS } from '@orca-cloud/relay-contract/protocol-limits'
import { RelayHostIdSchema } from '@orca-cloud/relay-contract'
import { Hono } from 'hono'
import { WebSocketServer } from 'ws'
import { runClientConnect } from './client-connect.js'
import type { HomeRelayConfig } from './config.js'
import type { HomeRelayCredentialStore } from './credential-store.js'
import { createDirectorRoutes } from './director.js'
import { runHostControl } from './host-control.js'
import { createIpLimiter } from './ingress-limits.js'
import { HostSessionRegistry } from './host-session.js'
import type { OrcaIdentity } from './orca-identity.js'
import { createProvisioningRoutes } from './provisioning.js'

// Same cap as the desktop's control socket (relay-control-socket-factory.ts maxPayload).
const HOST_CONTROL_MAX_PAYLOAD = 64 * 1024
const HOST_CONTROL_PATH = '/v1/host/control'
const CLIENT_CONNECT_PREFIX = '/v1/connect/'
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
}): HomeRelayServer {
  const now = args.now ?? Date.now
  // Unauthenticated upgrade attempts per IP, checked before any identity work.
  const ingress = createIpLimiter({
    maxPerMinute: RELAY_ADMISSION_BUDGETS.maxPreAuthAttemptsPerSourcePerMinute
  })
  const sessions = args.sessions ?? new HostSessionRegistry()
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
  const deps = {
    publicOrigin: args.config.publicOrigin,
    store: args.store,
    sessions,
    now,
    log: args.log
  }

  server.on('upgrade', (request: IncomingMessage, socket: Duplex, head: Buffer) => {
    // First, so a flood cannot force JWKS fetches or store reads. An unknown peer
    // address is refused. Behind a proxy every client shares its address.
    const ip = request.socket.remoteAddress
    if (ip === undefined || !ingress.allow(ip, now())) {
      rejectUpgrade(socket, 429, 'Too Many Requests')
      return
    }
    const url = new URL(request.url ?? '/', 'http://relay.invalid')
    if (url.search) {
      rejectUpgrade(socket, 400, 'Bad Request')
      return
    }
    if (url.pathname === HOST_CONTROL_PATH) {
      upgradeHost(request, socket, head)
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
      for (const socket of [...hosts.clients, ...clients.clients]) {
        socket.terminate()
      }
      hosts.close()
      clients.close()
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
