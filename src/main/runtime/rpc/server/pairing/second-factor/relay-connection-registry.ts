import type { RelayStamp } from './second-factor-gate'

export const REVERIFY_MS = 30 * 24 * 60 * 60 * 1000

/** The runtime socket's existing auth-failure code: the client redials, then the gate asks for a code. */
export const RELAY_CONNECTION_CLOSE_CODE = 4001
// Why: Node fires a longer setTimeout after 1 ms, so a 30-day wait is armed in capped legs.
export const MAX_TIMER_DELAY_MS = 2_147_483_647

export type ClosableRelaySocket = { close(code: number, reason: string): void }

type RelayConnectionRegistryDeps = {
  /** The device's last verification, or undefined when it never verified. */
  readLastVerifiedMs: (deviceId: string) => number | undefined
  reverifyMs?: number
}

/** Open relay-paired sockets, each with its relay device and owning server. Closing one cuts only
 *  the remote connection; the Mac's terminal processes keep running (D7). */
export class RelayConnectionRegistry {
  private readonly sockets = new Map<ClosableRelaySocket, { deviceId: string; owner: unknown }>()
  private readonly expiries = new Map<string, ReturnType<typeof setTimeout>>()
  private readonly reverifyMs: number

  constructor(private readonly deps: RelayConnectionRegistryDeps) {
    this.reverifyMs = deps.reverifyMs ?? REVERIFY_MS
  }

  register(deviceId: string, socket: ClosableRelaySocket, owner?: unknown): () => void {
    this.sockets.set(socket, { deviceId, owner })
    if (!this.expiries.has(deviceId)) {
      this.armExpiry(deviceId, 'arrival')
    }
    return () => this.forgetSocket(socket)
  }

  /** Direct sockets and non-runtime devices carry no relay stamp, so they are never registered. */
  registerIfRelayPaired(
    stamp: RelayStamp,
    socket: ClosableRelaySocket,
    owner?: unknown
  ): (() => void) | null {
    if (stamp.relayPaired !== true || stamp.relayDeviceId === undefined) {
      return null
    }
    return this.register(stamp.relayDeviceId, socket, owner)
  }

  /** Runs on the socket's close event. */
  forgetSocket(socket: ClosableRelaySocket): void {
    const entry = this.sockets.get(socket)
    this.sockets.delete(socket)
    if (entry && this.socketsOf(entry.deviceId).length === 0) {
      this.clearExpiry(entry.deviceId)
    }
  }

  /** A stopping server forgets only the sockets it registered. */
  forgetOwner(owner: unknown): void {
    for (const [socket, entry] of Array.from(this.sockets)) {
      if (entry.owner === owner) {
        this.forgetSocket(socket)
      }
    }
  }

  /** A successful verify moves the device's expiry to its new verification. */
  noteVerified(deviceId: string): void {
    if (this.socketsOf(deviceId).length > 0) {
      this.armExpiry(deviceId)
    }
  }

  /** The record just loaded: a device whose sockets registered before it has no timer yet. */
  armMissingExpiries(): void {
    for (const deviceId of new Set(Array.from(this.sockets.values(), (entry) => entry.deviceId))) {
      if (!this.expiries.has(deviceId)) {
        this.armExpiry(deviceId, 'arrival')
      }
    }
  }

  closeDevice(deviceId: string, reason: string): void {
    this.clearExpiry(deviceId)
    for (const socket of this.socketsOf(deviceId)) {
      this.sockets.delete(socket)
      try {
        socket.close(RELAY_CONNECTION_CLOSE_CODE, reason)
      } catch {
        // A socket already torn down needs no close frame.
      }
    }
  }

  closeAll(reason: string): void {
    for (const deviceId of new Set(Array.from(this.sockets.values(), (entry) => entry.deviceId))) {
      this.closeDevice(deviceId, reason)
    }
  }

  private socketsOf(deviceId: string): ClosableRelaySocket[] {
    return Array.from(this.sockets)
      .filter(([, entry]) => entry.deviceId === deviceId)
      .map(([socket]) => socket)
  }

  private clearExpiry(deviceId: string): void {
    clearTimeout(this.expiries.get(deviceId))
    this.expiries.delete(deviceId)
  }

  /**
   * A device that never verified gets no timer: the gate already refuses its every call. Nor does a
   * device arriving already expired: its new socket stays open so it can send secondFactor.verify,
   * and the gate answers its other calls with second-factor-required (R16-15). The timer closes
   * only the sockets open when an expiry passes (D7).
   */
  private armExpiry(deviceId: string, when: 'arrival' | 'open' = 'open'): void {
    this.clearExpiry(deviceId)
    const lastVerifiedMs = this.deps.readLastVerifiedMs(deviceId)
    if (lastVerifiedMs === undefined) {
      return
    }
    if (!Number.isFinite(lastVerifiedMs)) {
      this.closeDevice(deviceId, 'second-factor-expired')
      return
    }
    if (when === 'arrival' && lastVerifiedMs + this.reverifyMs <= Date.now()) {
      return
    }
    this.scheduleExpiry(deviceId, lastVerifiedMs)
  }

  private scheduleExpiry(deviceId: string, lastVerifiedMs: number): void {
    const expiresAtMs = lastVerifiedMs + this.reverifyMs
    const delayMs = Math.min(Math.max(expiresAtMs - Date.now(), 0), MAX_TIMER_DELAY_MS)
    const timer = setTimeout(() => {
      this.expiries.delete(deviceId)
      if (Date.now() < expiresAtMs) {
        this.scheduleExpiry(deviceId, lastVerifiedMs)
        return
      }
      const current = this.deps.readLastVerifiedMs(deviceId)
      // A record that went away also closes: the gate refuses every call without one.
      if (current === undefined || current === lastVerifiedMs) {
        this.closeDevice(deviceId, 'second-factor-expired')
      } else {
        this.armExpiry(deviceId)
      }
    }, delayMs)
    // Why: an expiry timer must never hold the process open.
    timer.unref?.()
    this.expiries.set(deviceId, timer)
  }
}
