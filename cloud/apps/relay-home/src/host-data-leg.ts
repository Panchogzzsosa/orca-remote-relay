import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import type WebSocket from 'ws'

// Schedules fire() after ms and returns a cancel. Injected so tests can drive the
// attach deadline without waiting for it.
export type SetAttachTimer = (fire: () => void, ms: number) => () => void

export const defaultSetAttachTimer: SetAttachTimer = (fire, ms) => {
  const timer = setTimeout(fire, ms)
  timer.unref()
  return () => clearTimeout(timer)
}

// One admitted client waiting for the host to open its data leg.
type PendingConnection = {
  relayHostId: string
  // The control session that received conn-open: its socket and its generation.
  hostSocket: WebSocket
  generation: number
  client: WebSocket
  deadlineAtMs: number
  ticketDigest: Buffer
  cancelTimer: () => void
  onAttach: (dataLeg: WebSocket) => void
}

export type ClaimedConnection = Pick<
  PendingConnection,
  'relayHostId' | 'client' | 'onAttach'
>

function digest(value: string): Buffer {
  return createHash('sha256').update(value).digest()
}

// Pending connections, keyed by the sha256 of their connId (R5b-1: connId and
// connTicket live in memory as hashes only). Each entry is single use: a successful
// claim, the attach deadline, or the client leaving removes it, and its ticket is dead.
export class HostDataLegRegistry {
  private readonly pending = new Map<string, PendingConnection>()

  constructor(private readonly setAttachTimer: SetAttachTimer = defaultSetAttachTimer) {}

  get size(): number {
    return this.pending.size
  }

  // Registers a pending connection and returns the connId and ticket to send in
  // conn-open. These values are never stored or logged.
  open(args: {
    relayHostId: string
    hostSocket: WebSocket
    generation: number
    client: WebSocket
    nowMs: number
    attachDeadlineMs: number
    onAttach: (dataLeg: WebSocket) => void
    onExpire: () => void
  }): { connId: string; connTicket: string } {
    // 128-bit connId and 256-bit ticket from the OS CSPRNG.
    const connId = randomBytes(16).toString('base64url')
    const connTicket = randomBytes(32).toString('base64url')
    const key = digest(connId).toString('base64url')
    const entry: PendingConnection = {
      relayHostId: args.relayHostId,
      hostSocket: args.hostSocket,
      generation: args.generation,
      client: args.client,
      deadlineAtMs: args.nowMs + args.attachDeadlineMs,
      ticketDigest: digest(connTicket),
      cancelTimer: () => {},
      onAttach: args.onAttach
    }
    entry.cancelTimer = this.setAttachTimer(() => {
      if (this.remove(key, entry)) {
        args.onExpire()
      }
    }, args.attachDeadlineMs)
    this.pending.set(key, entry)
    args.client.once('close', () => this.remove(key, entry))
    return { connId, connTicket }
  }

  // Consumes the pending connection if every check holds, else returns null and
  // leaves it in place. isCurrentControl decides whether the entry's control socket and
  // generation still own the host (R5b-2).
  claim(args: {
    connId: string
    connTicket: string
    generation: number
    nowMs: number
    isCurrentControl: (relayHostId: string, hostSocket: WebSocket, generation: number) => boolean
  }): ClaimedConnection | null {
    const key = digest(args.connId).toString('base64url')
    const entry = this.pending.get(key)
    if (!entry) {
      return null
    }
    // Both sides are 32-byte digests, so the lengths always match.
    if (!timingSafeEqual(digest(args.connTicket), entry.ticketDigest)) {
      return null
    }
    if (
      entry.generation !== args.generation ||
      args.nowMs >= entry.deadlineAtMs ||
      entry.client.readyState !== entry.client.OPEN ||
      !args.isCurrentControl(entry.relayHostId, entry.hostSocket, entry.generation)
    ) {
      return null
    }
    this.remove(key, entry)
    return { relayHostId: entry.relayHostId, client: entry.client, onAttach: entry.onAttach }
  }

  closeAll(): void {
    for (const entry of this.pending.values()) {
      entry.cancelTimer()
    }
    this.pending.clear()
  }

  private remove(key: string, entry: PendingConnection): boolean {
    if (this.pending.get(key) !== entry) {
      return false
    }
    this.pending.delete(key)
    entry.cancelTimer()
    return true
  }
}
