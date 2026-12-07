// D7: a lock closes every relay-paired connection; an expired verification closes only that device's.
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { EnrollmentRecord } from './second-factor-enrollment-store'
import {
  REVERIFY_MS,
  refuseRelayPairedCall,
  relayStampOf,
  trackRelaySocket
} from './second-factor-gate'
import { SecondFactorEnrollmentSlot, type EnrollmentRecordStore } from './second-factor-verifier'
import {
  MAX_TIMER_DELAY_MS,
  RELAY_CONNECTION_CLOSE_CODE,
  RelayConnectionRegistry
} from './relay-connection-registry'
import { totpCodeAt } from './totp-code'

const NOW_MS = 1_800_000_000_000
const SEED = Buffer.from('12345678901234567890', 'ascii')
const OWNER = {}

function fakeSocket(events: string[] = []) {
  return {
    close: vi.fn<(code: number, reason: string) => void>(() => {
      events.push('close')
    })
  }
}

function relaySocketMeta(ws: ReturnType<typeof fakeSocket>) {
  return {
    transport: {
      transport: 'relay' as const,
      relayHostId: 'host',
      relayDeviceId: 'linux-1',
      basisConnId: 'conn',
      credentialKind: 'resume' as const
    },
    transcriptHashB64: 'transcript',
    ws
  }
}

const relayDevice = (deviceId: string) => ({
  deviceId,
  scope: 'runtime' as const,
  relayBinding: undefined
})

/** A slot and a registry wired as in production: the registry reads the slot's verifications. */
function enrolledHost(
  verifiedDevices: EnrollmentRecord['verifiedDevices'] = {},
  lockout: EnrollmentRecord['lockout'] = { consecutiveFailures: 0, lockedUntilMs: null }
) {
  let saved: EnrollmentRecord = {
    seedBase32: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
    backupCodeHashes: [],
    lockout,
    verifiedDevices
  }
  const store: EnrollmentRecordStore = {
    load: async () => structuredClone(saved),
    save: async (next) => {
      saved = structuredClone(next)
    },
    clear: async () => {}
  }
  const registry: RelayConnectionRegistry = new RelayConnectionRegistry({
    readLastVerifiedMs: (deviceId) => slot.current()?.verifiedDevices[deviceId]?.lastVerifiedMs
  })
  const slot = new SecondFactorEnrollmentSlot({ log: () => {}, connections: registry })
  slot.attachStore(store)
  return { slot, registry }
}

afterEach(() => {
  vi.useRealTimers()
})

describe('relay connection registry', () => {
  it('closes every relay-paired socket after the reply to the locking verify, never a direct one', async () => {
    const events: string[] = []
    const { slot, registry } = enrolledHost()
    const relaySocket = fakeSocket(events)
    const directSocket = fakeSocket(events)
    trackRelaySocket(relayDevice('linux-1'), relaySocketMeta(relaySocket), OWNER, registry)
    trackRelaySocket(
      relayDevice('linux-2'),
      { transport: { transport: 'direct' }, transcriptHashB64: 'transcript', ws: directSocket },
      OWNER,
      registry
    )

    for (let attempt = 1; attempt < 5; attempt++) {
      await slot.verify('linux-1', 'wrong-backup-code')
    }
    await new Promise((resolve) => setImmediate(resolve))
    expect(relaySocket.close).not.toHaveBeenCalled()

    const reply = await slot.verify('linux-1', 'wrong-backup-code')
    events.push('reply')
    expect(reply).toEqual({ ok: false, reason: 'locked' })
    expect(events).toEqual(['reply'])
    await new Promise((resolve) => setImmediate(resolve))

    expect(events).toEqual(['reply', 'close'])
    expect(relaySocket.close).toHaveBeenCalledExactlyOnceWith(RELAY_CONNECTION_CLOSE_CODE, 'locked')
    expect(directSocket.close).not.toHaveBeenCalled()
  })

  it('closes only the expired device, at lastVerifiedMs + REVERIFY_MS and not before', () => {
    vi.useFakeTimers({ now: NOW_MS })
    expect(REVERIFY_MS).toBeGreaterThan(MAX_TIMER_DELAY_MS)
    const verified: Record<string, number> = { expiring: NOW_MS, later: NOW_MS + 60_000 }
    const registry = new RelayConnectionRegistry({
      readLastVerifiedMs: (deviceId) => verified[deviceId]
    })
    const expiring = fakeSocket()
    const expiringSecond = fakeSocket()
    const later = fakeSocket()
    const neverVerified = fakeSocket()
    registry.register('expiring', expiring)
    registry.register('expiring', expiringSecond)
    registry.register('later', later)
    registry.register('never', neverVerified)

    vi.advanceTimersToNextTimer()
    expect(Date.now()).toBe(NOW_MS + MAX_TIMER_DELAY_MS)
    vi.advanceTimersByTime(NOW_MS + REVERIFY_MS - 1 - Date.now())
    expect(expiring.close).not.toHaveBeenCalled()
    vi.advanceTimersByTime(1)
    expect(expiring.close).toHaveBeenCalledExactlyOnceWith(
      RELAY_CONNECTION_CLOSE_CODE,
      'second-factor-expired'
    )
    expect(expiringSecond.close).toHaveBeenCalledOnce()
    expect(later.close).not.toHaveBeenCalled()
    expect(neverVerified.close).not.toHaveBeenCalled()
  })

  it('re-arms on a verify before expiry, so the sockets stay open past the original instant', async () => {
    vi.useFakeTimers({ now: NOW_MS, toFake: ['setTimeout', 'clearTimeout', 'Date'] })
    const { slot, registry } = enrolledHost({
      'linux-1': { lastVerifiedMs: NOW_MS, lastAcceptedStep: 0 }
    })
    // One failed attempt loads the record from the store, as the first verify on a host does.
    await slot.verify('linux-1', 'wrong-backup-code')
    const socket = fakeSocket()
    trackRelaySocket(relayDevice('linux-1'), relaySocketMeta(socket), OWNER, registry)

    vi.advanceTimersByTime(REVERIFY_MS - 60_000)
    const reverifiedAt = Date.now()
    await expect(
      slot.verify('linux-1', totpCodeAt(SEED, Math.floor(reverifiedAt / 1000)))
    ).resolves.toEqual({ ok: true })

    vi.advanceTimersByTime(120_000)
    expect(socket.close).not.toHaveBeenCalled()
    vi.advanceTimersByTime(reverifiedAt + REVERIFY_MS - Date.now() - 1)
    expect(socket.close).not.toHaveBeenCalled()
    vi.advanceTimersByTime(1)
    expect(socket.close).toHaveBeenCalledExactlyOnceWith(
      RELAY_CONNECTION_CLOSE_CODE,
      'second-factor-expired'
    )
  })

  it('closes sockets that registered before a record that loads already locked', async () => {
    const events: string[] = []
    const { slot, registry } = enrolledHost(
      {},
      { consecutiveFailures: 5, lockedUntilMs: Date.now() + 60_000 }
    )
    const socket = fakeSocket(events)
    trackRelaySocket(relayDevice('linux-1'), relaySocketMeta(socket), OWNER, registry)
    expect(slot.current()).toBeNull()

    const reply = await slot.verify('linux-9', 'wrong-backup-code')
    events.push('reply')
    expect(reply).toEqual({ ok: false, reason: 'locked' })
    await new Promise((resolve) => setImmediate(resolve))

    expect(events).toEqual(['reply', 'close'])
    expect(socket.close).toHaveBeenCalledExactlyOnceWith(RELAY_CONNECTION_CLOSE_CODE, 'locked')
  })

  it('arms expiry for a socket that registered before the record loaded', async () => {
    vi.useFakeTimers({ now: NOW_MS + 1000, toFake: ['setTimeout', 'clearTimeout', 'Date'] })
    const { slot, registry } = enrolledHost({
      'linux-1': { lastVerifiedMs: NOW_MS, lastAcceptedStep: 0 }
    })
    const socket = fakeSocket()
    trackRelaySocket(relayDevice('linux-1'), relaySocketMeta(socket), OWNER, registry)
    expect(slot.current()).toBeNull()

    await slot.verify('linux-9', 'wrong-backup-code')
    vi.advanceTimersByTime(NOW_MS + REVERIFY_MS - 1 - Date.now())
    expect(socket.close).not.toHaveBeenCalled()
    vi.advanceTimersByTime(1)
    expect(socket.close).toHaveBeenCalledExactlyOnceWith(
      RELAY_CONNECTION_CLOSE_CODE,
      'second-factor-expired'
    )
  })

  it('arms expiry when a socket that never verified verifies over the connection', async () => {
    vi.useFakeTimers({ now: NOW_MS, toFake: ['setTimeout', 'clearTimeout', 'Date'] })
    const { slot, registry } = enrolledHost()
    const socket = fakeSocket()
    trackRelaySocket(relayDevice('linux-1'), relaySocketMeta(socket), OWNER, registry)

    const verifiedAt = Date.now()
    await expect(
      slot.verify('linux-1', totpCodeAt(SEED, Math.floor(verifiedAt / 1000)))
    ).resolves.toEqual({ ok: true })
    vi.advanceTimersByTime(verifiedAt + REVERIFY_MS - 1 - Date.now())
    expect(socket.close).not.toHaveBeenCalled()
    vi.advanceTimersByTime(1)
    expect(socket.close).toHaveBeenCalledExactlyOnceWith(
      RELAY_CONNECTION_CLOSE_CODE,
      'second-factor-expired'
    )
  })

  it('keeps an expired device’s new socket open, so it can verify; its other calls need the code', async () => {
    vi.useFakeTimers({ now: NOW_MS, toFake: ['setTimeout', 'clearTimeout', 'Date'] })
    const { slot, registry } = enrolledHost({
      'linux-1': { lastVerifiedMs: NOW_MS - REVERIFY_MS - 1, lastAcceptedStep: 0 }
    })
    // The record is loaded, as on a host that has been running.
    await slot.verify('linux-9', 'wrong-backup-code')
    const socket = fakeSocket()
    const meta = relaySocketMeta(socket)
    trackRelaySocket(relayDevice('linux-1'), meta, OWNER, registry)

    vi.advanceTimersByTime(1)
    expect(socket.close).not.toHaveBeenCalled()
    const stamp = relayStampOf(relayDevice('linux-1'), meta)
    expect(refuseRelayPairedCall(stamp, { method: 'secondFactor.verify' }, slot.current())).toBe(
      null
    )
    expect(refuseRelayPairedCall(stamp, { method: 'session.tabs.list' }, slot.current())?.[0]).toBe(
      'second-factor-required'
    )
  })

  it('keeps two registry instances apart', () => {
    vi.useFakeTimers({ now: NOW_MS })
    const first = new RelayConnectionRegistry({ readLastVerifiedMs: () => NOW_MS })
    const second = new RelayConnectionRegistry({ readLastVerifiedMs: () => NOW_MS + 60_000 })
    const inFirst = fakeSocket()
    const inSecond = fakeSocket()
    first.register('linux-1', inFirst)
    second.register('linux-1', inSecond)

    first.closeAll('locked')
    expect(inFirst.close).toHaveBeenCalledOnce()
    expect(inSecond.close).not.toHaveBeenCalled()

    vi.advanceTimersByTime(REVERIFY_MS)
    expect(inSecond.close).not.toHaveBeenCalled()
    vi.advanceTimersByTime(60_000)
    expect(inSecond.close).toHaveBeenCalledOnce()
  })

  it("leaves unregistered sockets and a stopped server's sockets open; an unknown device is a no-op", () => {
    const registry = new RelayConnectionRegistry({ readLastVerifiedMs: () => undefined })
    const gone = fakeSocket()
    const stoppedServers = fakeSocket()
    const runningServers = fakeSocket()
    registry.register('linux-1', gone)()
    registry.register('linux-2', stoppedServers, 'stopped-server')
    registry.register('linux-2', runningServers, 'running-server')
    registry.forgetOwner('stopped-server')

    registry.closeDevice('linux-1', 'second-factor-expired')
    registry.closeAll('locked')
    expect(() => registry.closeDevice('unknown', 'second-factor-expired')).not.toThrow()
    expect(gone.close).not.toHaveBeenCalled()
    expect(stoppedServers.close).not.toHaveBeenCalled()
    expect(runningServers.close).toHaveBeenCalledOnce()
  })
})
