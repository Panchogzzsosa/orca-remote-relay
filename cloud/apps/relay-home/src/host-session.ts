import { timingSafeEqual } from 'node:crypto'
import { RELAY_CLOSE_CODE } from '@orca-cloud/relay-contract/close-codes'
import type WebSocket from 'ws'
import { closeControlSocket } from './control-frame.js'
import type { OrcaIdentity } from './orca-identity.js'

export type HostSession = {
  relayHostId: string
  identity: OrcaIdentity
  socket: WebSocket
  generation: number
  controlResumeSecret: string
  // Admitted clients paired with this host. Frame forwarding is wired in Task 5.
  clients: Set<WebSocket>
}

// One live session per relayHostId. A new proven hello replaces the old socket.
export class HostSessionRegistry {
  private readonly sessions = new Map<string, HostSession>()
  // Generations only go up, even after a session is removed, so a stale socket
  // can never be mistaken for its successor.
  private readonly generationFloors = new Map<string, number>()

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

  // Installs the session and closes the one it replaces, with its clients.
  install(session: HostSession): void {
    const previous = this.sessions.get(session.relayHostId)
    this.sessions.set(session.relayHostId, session)
    this.generationFloors.set(
      session.relayHostId,
      Math.max(session.generation, this.generationFloors.get(session.relayHostId) ?? 0)
    )
    if (previous && previous.socket !== session.socket) {
      closeControlSocket(previous.socket, RELAY_CLOSE_CODE.PEER_DROPPED, 'host replaced')
      for (const client of previous.clients) {
        closeControlSocket(client, RELAY_CLOSE_CODE.PEER_DROPPED, 'host replaced')
      }
    }
  }

  // Removes the session only if this socket still owns it; a replaced socket's late
  // close must not erase its successor.
  removeIfCurrent(relayHostId: string, socket: WebSocket): HostSession | null {
    const current = this.sessions.get(relayHostId)
    if (!current || current.socket !== socket) {
      return null
    }
    this.sessions.delete(relayHostId)
    for (const client of current.clients) {
      closeControlSocket(client, RELAY_CLOSE_CODE.PEER_DROPPED, 'host left')
    }
    return current
  }

  isLive(relayHostId: string): boolean {
    const session = this.sessions.get(relayHostId)
    return session !== undefined && session.socket.readyState === session.socket.OPEN
  }

  // Pairs a client with the live host, or returns false when the host is offline.
  attachClient(relayHostId: string, client: WebSocket): boolean {
    const session = this.sessions.get(relayHostId)
    if (!session || !this.isLive(relayHostId)) {
      return false
    }
    session.clients.add(client)
    client.once('close', () => session.clients.delete(client))
    return true
  }

  clientCount(relayHostId: string): number {
    return this.sessions.get(relayHostId)?.clients.size ?? 0
  }

  closeAll(): void {
    for (const session of this.sessions.values()) {
      for (const client of session.clients) {
        closeControlSocket(client, RELAY_CLOSE_CODE.DRAINING, 'relay stopping')
      }
      closeControlSocket(session.socket, RELAY_CLOSE_CODE.DRAINING, 'relay stopping')
    }
    this.sessions.clear()
  }
}
