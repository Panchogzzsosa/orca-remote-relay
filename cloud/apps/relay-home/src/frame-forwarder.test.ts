import { RELAY_ADMISSION_BUDGETS } from '@orca-cloud/relay-contract/admission-budgets'
import { RELAY_CLOSE_CODE } from '@orca-cloud/relay-contract/close-codes'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  closeForwardLink,
  createForwardLink,
  forwardFrame,
  ProcessQueuedByteBudget,
  type ForwardFrame,
  type ForwardLink,
  type ForwardPeer,
  type ForwardSource
} from './frame-forwarder.js'

const CAP = RELAY_ADMISSION_BUDGETS.spliceHardQueuedBytes
const OVERHEAD = RELAY_ADMISSION_BUDGETS.queuedFrameOverheadBytes
const MAX_FRAMES = RELAY_ADMISSION_BUDGETS.spliceHardQueuedFrames
const HIGH = RELAY_ADMISSION_BUDGETS.spliceHighWaterBytes
const LOW = RELAY_ADMISSION_BUDGETS.spliceLowWaterBytes
const WEDGE_MS = RELAY_ADMISSION_BUDGETS.spliceWedgedTimeoutMs

type Sent = { data: ForwardFrame; opts: { binary: boolean } }
type Close = { code: number; reason: string }

// A peer that never drains on its own: every send callback is held until the test
// releases it, and bufferedAmount is whatever the test sets.
function fakePeer(bufferedAmount = 0): ForwardPeer & {
  sent: Sent[]
  closes: Close[]
  held: (() => void)[]
  bufferedAmount: number
  releaseOne(): void
} {
  const peer = {
    sent: [] as Sent[],
    closes: [] as Close[],
    held: [] as (() => void)[],
    bufferedAmount,
    send(data: ForwardFrame, opts: { binary: boolean }, cb: (error?: Error) => void) {
      peer.sent.push({ data, opts })
      peer.held.push(() => cb())
    },
    close(code: number, reason: string) {
      peer.closes.push({ code, reason })
    },
    releaseOne() {
      peer.held.shift()!()
    }
  }
  return peer
}

function fakeSource(): ForwardSource & { closes: Close[]; pauses: number; resumes: number } {
  const source = {
    closes: [] as Close[],
    pauses: 0,
    resumes: 0,
    close(code: number, reason: string) {
      source.closes.push({ code, reason })
    },
    pause() {
      source.pauses += 1
    },
    resume() {
      source.resumes += 1
    }
  }
  return source
}

function send(
  link: ForwardLink,
  from: ForwardSource,
  peer: ForwardPeer,
  data: ForwardFrame,
  isBinary = true
): void {
  forwardFrame({ from, data, isBinary, peer, link })
}

function newLink(
  options: { budget?: ProcessQueuedByteBudget; onLimitExceeded?: () => void } = {}
): ForwardLink {
  return createForwardLink({ ...options, budget: options.budget ?? new ProcessQueuedByteBudget() })
}

// Every test runs on fake timers, so a wedge timer armed by a pause never outlives its
// test (review fix round 1, item 2).
beforeEach(() => {
  vi.useFakeTimers()
})

afterEach(() => {
  vi.clearAllTimers()
  vi.useRealTimers()
})

describe('forwardFrame', () => {
  it('sends a binary frame to the peer by reference with binary true', () => {
    const peer = fakePeer()
    const data = Buffer.from([0, 1, 2, 250, 255])
    send(newLink(), fakeSource(), peer, data, true)
    expect(peer.sent).toHaveLength(1)
    expect(peer.sent[0]!.data).toBe(data)
    expect(peer.sent[0]!.opts).toEqual({ binary: true })
    expect(Buffer.from(peer.sent[0]!.data as Buffer)).toEqual(Buffer.from([0, 1, 2, 250, 255]))
  })

  it('sends a text frame to the peer by reference with binary false', () => {
    const peer = fakePeer()
    const data = Buffer.from('{"type":"e2ee_hello","x":"PLAINTEXT-MARKER"}')
    send(newLink(), fakeSource(), peer, data, false)
    expect(peer.sent).toHaveLength(1)
    expect(peer.sent[0]!.data).toBe(data)
    expect(peer.sent[0]!.opts).toEqual({ binary: false })
  })

  it('sends a frame that fits exactly under the cap, counting its 64-byte overhead', () => {
    const peer = fakePeer(CAP - 10 - OVERHEAD)
    const from = fakeSource()
    send(newLink(), from, peer, Buffer.alloc(10))
    expect(peer.sent).toHaveLength(1)
    expect(peer.closes).toEqual([])
    expect(from.closes).toEqual([])
  })

  it('closes both sides with 4429 and never sends when the peer buffer would overflow', () => {
    const peer = fakePeer(CAP - 10 - OVERHEAD)
    const from = fakeSource()
    send(newLink(), from, peer, Buffer.alloc(11))
    expect(peer.sent).toEqual([])
    expect(peer.closes.map((close) => close.code)).toEqual([RELAY_CLOSE_CODE.LIMIT_EXCEEDED])
    expect(from.closes.map((close) => close.code)).toEqual([RELAY_CLOSE_CODE.LIMIT_EXCEEDED])
  })

  it('counts an ArrayBuffer frame by its byte length', () => {
    const peer = fakePeer(CAP - OVERHEAD)
    const from = fakeSource()
    send(newLink(), from, peer, new ArrayBuffer(1))
    expect(peer.sent).toEqual([])
    expect(from.closes[0]?.code).toBe(RELAY_CLOSE_CODE.LIMIT_EXCEEDED)
  })

  it('charges 64 bytes per queued frame against the byte cap (R5c-1)', () => {
    // Ten frames are in flight. The eleventh is charged 11 * 64 bytes of overhead.
    const base = CAP - 11 * OVERHEAD - 100
    const fits = fakePeer(base)
    const fitsLink = newLink()
    const fitsFrom = fakeSource()
    for (let index = 0; index < 10; index += 1) send(fitsLink, fitsFrom, fits, Buffer.alloc(0))
    send(fitsLink, fitsFrom, fits, Buffer.alloc(100))
    expect(fits.sent).toHaveLength(11)
    expect(fitsFrom.closes).toEqual([])

    const over = fakePeer(base)
    const overLink = newLink()
    const overFrom = fakeSource()
    for (let index = 0; index < 10; index += 1) send(overLink, overFrom, over, Buffer.alloc(0))
    send(overLink, overFrom, over, Buffer.alloc(101))
    expect(over.sent).toHaveLength(10)
    expect(overFrom.closes.map((close) => close.code)).toEqual([RELAY_CLOSE_CODE.LIMIT_EXCEEDED])
    expect(over.closes.map((close) => close.code)).toEqual([RELAY_CLOSE_CODE.LIMIT_EXCEEDED])
  })

  it('closes both sides with 4429 on the frame after the 4,096th queued frame (R5c-1)', () => {
    expect(MAX_FRAMES).toBe(4_096)
    const peer = fakePeer()
    const from = fakeSource()
    const link = newLink()
    for (let index = 0; index < MAX_FRAMES; index += 1) send(link, from, peer, Buffer.alloc(1))
    expect(peer.sent).toHaveLength(MAX_FRAMES)
    expect(link.inFlightFrames).toBe(MAX_FRAMES)
    expect(from.closes).toEqual([])
    send(link, from, peer, Buffer.alloc(1))
    expect(peer.sent).toHaveLength(MAX_FRAMES)
    expect(peer.closes.map((close) => close.code)).toEqual([RELAY_CLOSE_CODE.LIMIT_EXCEEDED])
    expect(from.closes.map((close) => close.code)).toEqual([RELAY_CLOSE_CODE.LIMIT_EXCEEDED])
  })

  it('counts a frame as queued until its send callback runs', () => {
    const peer = fakePeer()
    const from = fakeSource()
    const link = newLink()
    for (let index = 0; index < MAX_FRAMES; index += 1) send(link, from, peer, Buffer.alloc(1))
    peer.releaseOne()
    expect(link.inFlightFrames).toBe(MAX_FRAMES - 1)
    send(link, from, peer, Buffer.alloc(1))
    expect(peer.sent).toHaveLength(MAX_FRAMES + 1)
    expect(from.closes).toEqual([])
  })

  it('pauses above high water and resumes at or below low water, on the R5c-5 charge', () => {
    // Charge = bufferedAmount + inFlightFrames * 64, measured after each send.
    const peer = fakePeer()
    const from = fakeSource()
    const link = newLink()
    peer.bufferedAmount = HIGH - OVERHEAD
    send(link, from, peer, Buffer.alloc(1))
    // Charge is exactly high water: not above it, so no pause.
    expect(from.pauses).toBe(0)
    peer.bufferedAmount = HIGH - 2 * OVERHEAD + 1
    send(link, from, peer, Buffer.alloc(1))
    expect(from.pauses).toBe(1)
    // High water is never a drop point: a frame read while paused is still sent.
    send(link, from, peer, Buffer.alloc(1))
    expect(peer.sent).toHaveLength(3)
    expect(from.pauses).toBe(1)
    expect(from.closes).toEqual([])
    // Two frames left in flight after this release: charge LOW + 1, so no resume.
    peer.bufferedAmount = LOW - 2 * OVERHEAD + 1
    peer.releaseOne()
    expect(from.resumes).toBe(0)
    // One frame left in flight: charge exactly LOW, so resume.
    peer.bufferedAmount = LOW - OVERHEAD
    peer.releaseOne()
    expect(from.resumes).toBe(1)
    peer.releaseOne()
    expect(from.resumes).toBe(1)
    // Paused again on the next rise.
    peer.bufferedAmount = HIGH
    send(link, from, peer, Buffer.alloc(1))
    expect(from.pauses).toBe(2)
  })

  it('pauses a burst of small frames before any 4429, with no more than 4,096 in flight (R5c-5)', () => {
    // A peer that holds every send callback. The source stops at its first pause, as a
    // paused socket stops reading. Both a peer whose buffer grows by the frame bytes and
    // one that reports 0 must pause first.
    for (const growsBuffer of [true, false]) {
      const peer = fakePeer()
      const from = fakeSource()
      const link = newLink()
      let inFlightAtPause = -1
      for (let index = 0; index < MAX_FRAMES * 2 && from.pauses === 0; index += 1) {
        send(link, from, peer, Buffer.alloc(1))
        if (growsBuffer) peer.bufferedAmount += 3
        if (from.pauses > 0) inFlightAtPause = link.inFlightFrames
      }
      expect(from.pauses).toBe(1)
      expect(from.closes).toEqual([])
      expect(peer.closes).toEqual([])
      expect(inFlightAtPause).toBeGreaterThan(0)
      expect(inFlightAtPause).toBeLessThanOrEqual(MAX_FRAMES)
    }
  })

  it('closes both sides with 4429 when the peer stays above high water for 10 s (R5c-3)', () => {
    expect(WEDGE_MS).toBe(10_000)
    const peer = fakePeer()
    const from = fakeSource()
    const link = newLink()
    peer.bufferedAmount = HIGH + 1
    send(link, from, peer, Buffer.alloc(1))
    vi.advanceTimersByTime(WEDGE_MS - 1)
    expect(from.closes).toEqual([])
    vi.advanceTimersByTime(1)
    expect(peer.closes.map((close) => close.code)).toEqual([RELAY_CLOSE_CODE.LIMIT_EXCEEDED])
    expect(from.closes.map((close) => close.code)).toEqual([RELAY_CLOSE_CODE.LIMIT_EXCEEDED])
  })

  it('does not close a peer that drains to low water before the wedge timeout', () => {
    const peer = fakePeer()
    const from = fakeSource()
    const link = newLink()
    peer.bufferedAmount = HIGH + 1
    send(link, from, peer, Buffer.alloc(1))
    vi.advanceTimersByTime(WEDGE_MS - 1)
    peer.bufferedAmount = 0
    peer.releaseOne()
    vi.advanceTimersByTime(WEDGE_MS * 2)
    expect(from.closes).toEqual([])
    expect(peer.closes).toEqual([])
  })

  it('forwards nothing and fires no wedge once the link is closed', () => {
    const peer = fakePeer()
    const from = fakeSource()
    const link = newLink()
    peer.bufferedAmount = HIGH + 1
    send(link, from, peer, Buffer.alloc(1))
    closeForwardLink(link)
    vi.advanceTimersByTime(WEDGE_MS * 2)
    send(link, from, peer, Buffer.alloc(1))
    expect(peer.sent).toHaveLength(1)
    expect(from.closes).toEqual([])
    expect(peer.closes).toEqual([])
  })

  it('reports a limit close once, and has no logger of its own', () => {
    let limits = 0
    const peer = fakePeer(CAP)
    const from = fakeSource()
    const link = newLink({ onLimitExceeded: () => (limits += 1) })
    send(link, from, peer, Buffer.from('PLAINTEXT-MARKER'), false)
    send(link, from, peer, Buffer.from('PLAINTEXT-MARKER'), false)
    expect(limits).toBe(1)
    expect(from.closes).toHaveLength(1)
    for (const close of [...peer.closes, ...from.closes]) {
      expect(close.reason).not.toContain('PLAINTEXT-MARKER')
    }
  })
})

describe('process queued-byte budget (R5d-4)', () => {
  it('charges each frame plus 64 bytes, and releases it on success and on error', () => {
    const budget = new ProcessQueuedByteBudget()
    const callbacks: ((error?: Error) => void)[] = []
    const peer: ForwardPeer = {
      bufferedAmount: 0,
      send: (_data, _opts, cb) => callbacks.push(cb),
      close: () => {}
    }
    const link = newLink({ budget })
    send(link, fakeSource(), peer, Buffer.alloc(100))
    send(link, fakeSource(), peer, Buffer.alloc(30))
    expect(budget.current()).toBe(100 + 30 + 2 * OVERHEAD)
    callbacks[0]!()
    expect(budget.current()).toBe(30 + OVERHEAD)
    callbacks[1]!(new Error('socket closed'))
    expect(budget.current()).toBe(0)
  })

  it('closes only the link whose frame would pass the process cap, with 4429 on both sides', () => {
    const budget = new ProcessQueuedByteBudget(1_000)
    const heldPeer = fakePeer()
    const heldFrom = fakeSource()
    send(newLink({ budget }), heldFrom, heldPeer, Buffer.alloc(500))
    let limits = 0
    const overPeer = fakePeer()
    const overFrom = fakeSource()
    const overLink = newLink({ budget, onLimitExceeded: () => (limits += 1) })
    // 500 + 64 held; 373 + 64 more is 1,001.
    send(overLink, overFrom, overPeer, Buffer.alloc(373))
    expect(overPeer.sent).toEqual([])
    expect(overPeer.closes.map((close) => close.code)).toEqual([RELAY_CLOSE_CODE.LIMIT_EXCEEDED])
    expect(overFrom.closes.map((close) => close.code)).toEqual([RELAY_CLOSE_CODE.LIMIT_EXCEEDED])
    expect(limits).toBe(1)
    expect(heldPeer.closes).toEqual([])
    expect(heldFrom.closes).toEqual([])
    expect(budget.current()).toBe(500 + OVERHEAD)
    // One byte less fits exactly.
    const fitPeer = fakePeer()
    send(newLink({ budget }), fakeSource(), fitPeer, Buffer.alloc(372))
    expect(fitPeer.sent).toHaveLength(1)
    expect(budget.current()).toBe(1_000)
  })

  it('defaults to maxProcessQueuedBytes', () => {
    const budget = new ProcessQueuedByteBudget()
    expect(budget.reserve(RELAY_ADMISSION_BUDGETS.maxProcessQueuedBytes)).toBe(true)
    expect(budget.reserve(1)).toBe(false)
  })
})
