// D7: a lock closes every relay-paired connection; an expired verification closes only that device's.
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { WebSocket } from 'ws'
import type { EnrollmentRecord } from './second-factor-enrollment-store'
import { REVERIFY_MS, trackRelaySocket } from './second-factor-gate'
import { SecondFactorEnrollmentSlot, type EnrollmentRecordStore } from './second-factor-verifier'
import {
  RELAY_CONNECTION_CLOSE_CODE,
  RelayConnectionRegistry,
  relayConnections
} from './relay-connection-registry'

const NOW_MS = 1_800_000_000_000

function fakeSocket() {
  return { close: vi.fn<(code: number, reason: string) => void>() }
}

function enrolledSlot() {
  let saved: EnrollmentRecord = {
    seedBase32: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
    backupCodeHashes: [],
    lockout: { consecutiveFailures: 0, lockedUntilMs: null },
    verifiedDevices: {}
  }
  const store: EnrollmentRecordStore = {
    load: async () => structuredClone(saved),
    save: async (next) => {
      saved = structuredClone(next)
    }
  }
  const slot = new SecondFactorEnrollmentSlot({ nowMs: () => NOW_MS, log: () => {} })
  slot.attachStore(store)
  return slot
}

const tracked: ReturnType<typeof fakeSocket>[] = []

afterEach(() => {
  tracked.splice(0).forEach((socket) => relayConnections.forgetSocket(socket))
  vi.useRealTimers()
})

describe('relay connection registry', () => {
  it('closes every relay-paired socket when the enrollment locks, and never a direct one', async () => {
    const relaySocket = fakeSocket()
    const directSocket = fakeSocket()
    const relayDevice = { deviceId: 'linux-1', scope: 'runtime' as const, relayBinding: undefined }
    const directDevice = { deviceId: 'linux-2', scope: 'runtime' as const, relayBinding: undefined }
    trackRelaySocket(relayDevice, {
      transport: {
        transport: 'relay',
        relayHostId: 'host',
        relayDeviceId: 'linux-1',
        basisConnId: 'conn',
        credentialKind: 'resume'
      },
      transcriptHashB64: 'transcript',
      ws: relaySocket as unknown as WebSocket
    })
    trackRelaySocket(directDevice, {
      transport: { transport: 'direct' },
      transcriptHashB64: 'transcript',
      ws: directSocket as unknown as WebSocket
    })
    tracked.push(relaySocket, directSocket)

    const slot = enrolledSlot()
    for (let attempt = 1; attempt < 5; attempt++) {
      await slot.verify('linux-1', 'wrong-backup-code')
    }
    expect(relaySocket.close).not.toHaveBeenCalled()

    await expect(slot.verify('linux-1', 'wrong-backup-code')).resolves.toEqual({
      ok: false,
      reason: 'locked'
    })
    expect(relaySocket.close).toHaveBeenCalledExactlyOnceWith(RELAY_CONNECTION_CLOSE_CODE, 'locked')
    expect(directSocket.close).not.toHaveBeenCalled()
  })

  it('sweeps every 30 seconds, closing only a device whose verification is older than REVERIFY_MS', () => {
    vi.useFakeTimers()
    vi.setSystemTime(NOW_MS)
    const registry = new RelayConnectionRegistry()
    const stale = fakeSocket()
    const fresh = fakeSocket()
    const neverVerified = fakeSocket()
    registry.register('stale', stale)
    registry.register('fresh', fresh)
    registry.register('never', neverVerified)
    const verifiedDevices = {
      stale: { lastVerifiedMs: NOW_MS - REVERIFY_MS - 1, lastAcceptedStep: 1 },
      fresh: { lastVerifiedMs: NOW_MS - 1000, lastAcceptedStep: 1 }
    }
    const stopSweep = registry.startSweep(() => ({ verifiedDevices }), REVERIFY_MS)

    vi.advanceTimersByTime(29_999)
    expect(stale.close).not.toHaveBeenCalled()
    vi.advanceTimersByTime(1)
    expect(stale.close).toHaveBeenCalledExactlyOnceWith(
      RELAY_CONNECTION_CLOSE_CODE,
      'second-factor-expired'
    )
    expect(fresh.close).not.toHaveBeenCalled()
    expect(neverVerified.close).not.toHaveBeenCalled()
    stopSweep()
  })

  it('leaves an unregistered socket open and treats an unknown device as a no-op', () => {
    const registry = new RelayConnectionRegistry()
    const gone = fakeSocket()
    const unregister = registry.register('linux-1', gone)
    unregister()

    registry.closeDevice('linux-1', 'second-factor-expired')
    registry.closeAll('locked')
    expect(() => registry.closeDevice('unknown', 'second-factor-expired')).not.toThrow()
    expect(gone.close).not.toHaveBeenCalled()
  })
})
