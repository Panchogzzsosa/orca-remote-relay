import type { RelayStamp } from './second-factor-gate'
import type { EnrollmentRecord } from './second-factor-enrollment-store'

/** The runtime socket's existing auth-failure code: the client redials, then the gate asks for a code. */
export const RELAY_CONNECTION_CLOSE_CODE = 4001
export const RELAY_CONNECTION_SWEEP_MS = 30_000

export type ClosableRelaySocket = { close(code: number, reason: string): void }

/** Open relay-paired sockets by relay device id. Closing one cuts only the remote connection;
 *  the Mac's terminal processes keep running (D7). */
export class RelayConnectionRegistry {
  private readonly sockets = new Map<string, Set<ClosableRelaySocket>>()
  private sweepTimer: ReturnType<typeof setInterval> | null = null

  register(deviceId: string, socket: ClosableRelaySocket): () => void {
    const open = this.sockets.get(deviceId) ?? new Set<ClosableRelaySocket>()
    this.sockets.set(deviceId, open.add(socket))
    return () => this.forget(deviceId, socket)
  }

  /** Direct sockets and non-runtime devices carry no relay stamp, so they are never registered. */
  registerIfRelayPaired(stamp: RelayStamp, socket: ClosableRelaySocket): (() => void) | null {
    if (stamp.relayPaired !== true || stamp.relayDeviceId === undefined) {
      return null
    }
    return this.register(stamp.relayDeviceId, socket)
  }

  /** Runs on the socket's close event, whichever device it was registered under. */
  forgetSocket(socket: ClosableRelaySocket): void {
    for (const deviceId of Array.from(this.sockets.keys())) {
      this.forget(deviceId, socket)
    }
  }

  closeDevice(deviceId: string, reason: string): void {
    const open = this.sockets.get(deviceId)
    this.sockets.delete(deviceId)
    for (const socket of open ?? []) {
      try {
        socket.close(RELAY_CONNECTION_CLOSE_CODE, reason)
      } catch {
        // A socket already torn down needs no close frame.
      }
    }
  }

  closeAll(reason: string): void {
    for (const deviceId of Array.from(this.sockets.keys())) {
      this.closeDevice(deviceId, reason)
    }
  }

  /** A device that never verified is left alone: the gate already refuses its every call. */
  sweep(
    nowMs: number,
    verifiedDevices: Record<string, { lastVerifiedMs: number }>,
    reverifyMs: number
  ): void {
    for (const deviceId of Array.from(this.sockets.keys())) {
      const verified = Object.hasOwn(verifiedDevices, deviceId)
        ? verifiedDevices[deviceId]
        : undefined
      // Same comparison as the gate, so a NaN timestamp counts as expired.
      if (verified && !(nowMs - verified.lastVerifiedMs <= reverifyMs)) {
        this.closeDevice(deviceId, 'second-factor-expired')
      }
    }
  }

  /** Starts the one sweep timer (idempotent); the returned function clears it at shutdown. */
  startSweep(
    readRecord: () => Pick<EnrollmentRecord, 'verifiedDevices'> | null,
    reverifyMs: number
  ): () => void {
    if (!this.sweepTimer) {
      this.sweepTimer = setInterval(() => {
        const record = readRecord()
        if (record) {
          this.sweep(Date.now(), record.verifiedDevices, reverifyMs)
        }
      }, RELAY_CONNECTION_SWEEP_MS)
      // Why: bookkeeping must never hold the process open.
      this.sweepTimer.unref?.()
    }
    return () => this.stopSweep()
  }

  stopSweep(): void {
    if (this.sweepTimer) {
      clearInterval(this.sweepTimer)
      this.sweepTimer = null
    }
  }

  private forget(deviceId: string, socket: ClosableRelaySocket): void {
    const open = this.sockets.get(deviceId)
    if (open?.delete(socket) && open.size === 0) {
      this.sockets.delete(deviceId)
    }
  }
}

/** This host's open relay connections; the verifier closes them all when the enrollment locks. */
export const relayConnections = new RelayConnectionRegistry()
