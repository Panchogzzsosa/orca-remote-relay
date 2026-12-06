import { timingSafeEqual } from 'node:crypto'
import { RELAY_CLOSE_CODE } from '@orca-cloud/relay-contract/close-codes'
import { RELAY_PROTOCOL_LIMITS } from '@orca-cloud/relay-contract/protocol-limits'
import type WebSocket from 'ws'
import { closeControlSocket } from './control-frame.js'
import type { OrcaIdentity } from './orca-identity.js'

export type HostSession = {
  relayHostId: string
  identity: OrcaIdentity
  socket: WebSocket
  generation: number
  controlResumeSecret: string
}

// A host's admitted clients. Host-level, so it outlives any one control socket.
type HostClients = {
  // Admitted and waiting for the data leg, each with the control socket that admitted it.
  // That control closing or being replaced closes them (R5b-2, R5d-6).
  pending: Map<WebSocket, WebSocket>
  // Spliced to a data leg: control replacement and control close leave them alone (R5d-2).
  spliced: Set<WebSocket>
}

export type AdmitClientResult = 'admitted' | 'host-offline' | 'limit-exceeded'

// One live session per relayHostId. A new proven hello replaces the old socket.
export class HostSessionRegistry {
  private readonly sessions = new Map<string, HostSession>()
  // Generations only go up, even after a session is removed, so a stale socket
  // can never be mistaken for its successor.
  private readonly generationFloors = new Map<string, number>()
  private readonly clients = new Map<string, HostClients>()

  get(relayHostId: string): HostSession | undefined {
    return this.sessions.get(relayHostId)
  }

  get size(): number {
    return this.sessions.size
  }

  // A rebind keeps the generation: same owner identity and the secret this relay issued.
  isRebind(args: {
    relayHostId: string
    identity: OrcaIdentity
    controlResumeSecret: string | undefined
  }): boolean {
    const existing = this.sessions.get(args.relayHostId)
    if (!existing || !args.controlResumeSecret) {
      return false
    }
    const presented = Buffer.from(args.controlResumeSecret)
    const issued = Buffer.from(existing.controlResumeSecret)
    return (
      presented.length === issued.length &&
      timingSafeEqual(presented, issued) &&
      existing.identity.userId === args.identity.userId &&
      existing.identity.profileId === args.identity.profileId &&
      existing.identity.organizationId === args.identity.organizationId
    )
  }

  nextGeneration(relayHostId: string, rebind: boolean): number {
    const existing = this.sessions.get(relayHostId)
    if (rebind && existing) {
      return existing.generation
    }
    const floor = Math.max(existing?.generation ?? 0, this.generationFloors.get(relayHostId) ?? 0)
    return floor + 1
  }

  // Installs the session and closes the one it replaces, with its pending clients.
  // Spliced clients stay (R5d-2).
  install(session: HostSession): void {
    const previous = this.sessions.get(session.relayHostId)
    this.sessions.set(session.relayHostId, session)
    this.generationFloors.set(
      session.relayHostId,
      Math.max(session.generation, this.generationFloors.get(session.relayHostId) ?? 0)
    )
    if (previous && previous.socket !== session.socket) {
      closeControlSocket(previous.socket, RELAY_CLOSE_CODE.PEER_DROPPED, 'host replaced')
      this.closePending(session.relayHostId, previous.socket, 'host replaced')
    }
  }

  // Removes the session only if this socket still owns it; a replaced socket's late
  // close must not erase its successor. Its pending clients close; spliced ones stay.
  removeIfCurrent(relayHostId: string, socket: WebSocket): HostSession | null {
    const current = this.sessions.get(relayHostId)
    if (!current || current.socket !== socket) {
      return null
    }
    this.sessions.delete(relayHostId)
    this.closePending(relayHostId, socket, 'host left')
    return current
  }

  isLive(relayHostId: string): boolean {
    const session = this.sessions.get(relayHostId)
    return session !== undefined && session.socket.readyState === session.socket.OPEN
  }

  // The data-leg attach guard (R5b-2, R5d-5): the pending connection's control socket and
  // generation must still be the live session's.
  isCurrentControl(relayHostId: string, hostSocket: WebSocket, generation: number): boolean {
    const session = this.sessions.get(relayHostId)
    return (
      session !== undefined &&
      session.socket === hostSocket &&
      session.generation === generation &&
      this.isLive(relayHostId)
    )
  }

  // Pending plus spliced clients; a slot frees when the client socket closes (R5d-1).
  hasClientSlot(relayHostId: string): boolean {
    return this.clientCount(relayHostId) < RELAY_PROTOCOL_LIMITS.maxConnectionsPerHost
  }

  // Records a client as pending on the live control, or refuses it.
  admitClient(relayHostId: string, client: WebSocket): AdmitClientResult {
    const session = this.sessions.get(relayHostId)
    if (!session || !this.isLive(relayHostId)) {
      return 'host-offline'
    }
    if (!this.hasClientSlot(relayHostId)) {
      return 'limit-exceeded'
    }
    let hostClients = this.clients.get(relayHostId)
    if (!hostClients) {
      hostClients = { pending: new Map(), spliced: new Set() }
      this.clients.set(relayHostId, hostClients)
    }
    hostClients.pending.set(client, session.socket)
    client.once('close', () => this.forgetClient(relayHostId, client))
    return 'admitted'
  }

  // The client's data leg attached: it no longer depends on the control socket.
  markSpliced(relayHostId: string, client: WebSocket): void {
    const hostClients = this.clients.get(relayHostId)
    if (hostClients?.pending.delete(client)) {
      hostClients.spliced.add(client)
    }
  }

  clientCount(relayHostId: string): number {
    const hostClients = this.clients.get(relayHostId)
    return hostClients ? hostClients.pending.size + hostClients.spliced.size : 0
  }

  // Revoke (R5d-3): the control socket and every pending and spliced client close with
  // 4401, and the session goes now, so nothing is admitted while the sockets close.
  revokeHost(relayHostId: string): void {
    const session = this.sessions.get(relayHostId)
    if (session) {
      this.sessions.delete(relayHostId)
      closeControlSocket(session.socket, RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL, 'host revoked')
    }
    const hostClients = this.clients.get(relayHostId)
    if (hostClients) {
      for (const client of [...hostClients.pending.keys(), ...hostClients.spliced]) {
        closeControlSocket(client, RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL, 'host revoked')
      }
    }
  }

  closeAll(): void {
    for (const hostClients of this.clients.values()) {
      for (const client of [...hostClients.pending.keys(), ...hostClients.spliced]) {
        closeControlSocket(client, RELAY_CLOSE_CODE.DRAINING, 'relay stopping')
      }
    }
    for (const session of this.sessions.values()) {
      closeControlSocket(session.socket, RELAY_CLOSE_CODE.DRAINING, 'relay stopping')
    }
    this.sessions.clear()
  }

  private closePending(relayHostId: string, control: WebSocket, reason: string): void {
    const pending = this.clients.get(relayHostId)?.pending
    if (!pending) {
      return
    }
    for (const [client, admittingControl] of pending) {
      if (admittingControl === control) {
        closeControlSocket(client, RELAY_CLOSE_CODE.PEER_DROPPED, reason)
      }
    }
  }

  private forgetClient(relayHostId: string, client: WebSocket): void {
    const hostClients = this.clients.get(relayHostId)
    if (!hostClients) {
      return
    }
    hostClients.pending.delete(client)
    hostClients.spliced.delete(client)
    if (hostClients.pending.size === 0 && hostClients.spliced.size === 0) {
      this.clients.delete(relayHostId)
    }
  }
}
