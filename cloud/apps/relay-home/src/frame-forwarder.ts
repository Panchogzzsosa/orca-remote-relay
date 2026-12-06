import { RELAY_ADMISSION_BUDGETS } from '@orca-cloud/relay-contract/admission-budgets'
import { RELAY_CLOSE_CODE } from '@orca-cloud/relay-contract/close-codes'

// ws delivers every message, text or binary, as a Buffer, because relay-home never sets
// binaryType (ws receiver.js: 'nodebuffer' is the default). ArrayBuffer is kept for
// callers that hold one. Buffer[] (binaryType 'fragments') is not accepted (M1).
export type ForwardFrame = Buffer | ArrayBuffer

export type ForwardSource = {
  close(code: number, reason: string): void
  // Stops and restarts reading from the source (ws WebSocket.pause and resume).
  pause(): void
  resume(): void
}

export type ForwardPeer = {
  // cb runs once the frame has left the peer's send buffer, or failed.
  send(data: ForwardFrame, opts: { binary: boolean }, cb: (error?: Error) => void): void
  close(code: number, reason: string): void
  readonly bufferedAmount: number
}

// Schedules fire() after ms and returns a cancel.
function startWedgeTimer(fire: () => void, ms: number): () => void {
  const timer = setTimeout(fire, ms)
  timer.unref()
  return () => clearTimeout(timer)
}

// Bytes queued in every splice of this process (R5d-4), as production's
// splice-forwarder.ts:9-25. The limit is a test seam; it defaults to maxProcessQueuedBytes.
export class ProcessQueuedByteBudget {
  private queued = 0

  constructor(
    private readonly limitBytes: number = RELAY_ADMISSION_BUDGETS.maxProcessQueuedBytes
  ) {}

  reserve(bytes: number): boolean {
    if (this.queued + bytes > this.limitBytes) {
      return false
    }
    this.queued += bytes
    return true
  }

  release(bytes: number): void {
    this.queued = Math.max(0, this.queued - bytes)
  }

  current(): number {
    return this.queued
  }
}

// One direction of a splice: frames from one source to one peer.
export type ForwardLink = {
  // Frames handed to peer.send whose callback has not run yet (R5c-1).
  inFlightFrames: number
  paused: boolean
  closed: boolean
  cancelWedge: (() => void) | null
  // Shared by every link in the process.
  readonly budget: ProcessQueuedByteBudget
  readonly onLimitExceeded: () => void
}

export function createForwardLink(options: {
  budget: ProcessQueuedByteBudget
  onLimitExceeded?: () => void
}): ForwardLink {
  return {
    inFlightFrames: 0,
    paused: false,
    closed: false,
    cancelWedge: null,
    budget: options.budget,
    onLimitExceeded: options.onLimitExceeded ?? (() => {})
  }
}

// Ends the link: no more frames, and no wedge timer left running.
export function closeForwardLink(link: ForwardLink): void {
  link.closed = true
  link.cancelWedge?.()
  link.cancelWedge = null
}

// Byte length only; the payload itself is never read.
function frameByteLength(data: ForwardFrame): number {
  return data.byteLength
}

function failLink(link: ForwardLink, from: ForwardSource, peer: ForwardPeer, reason: string): void {
  if (link.closed) {
    return
  }
  closeForwardLink(link)
  link.onLimitExceeded()
  peer.close(RELAY_CLOSE_CODE.LIMIT_EXCEEDED, reason)
  from.close(RELAY_CLOSE_CODE.LIMIT_EXCEEDED, reason)
}

// What the peer holds for this link: its send buffer plus queuedFrameOverheadBytes per
// frame in flight. The caps and the pause and resume marks all use this charge (R5c-5).
function queuedCharge(link: ForwardLink, peer: ForwardPeer): number {
  return peer.bufferedAmount + link.inFlightFrames * RELAY_ADMISSION_BUDGETS.queuedFrameOverheadBytes
}

// Resumes the source once the peer has drained to low water (R5c-2, R5c-5).
function maybeResume(link: ForwardLink, from: ForwardSource, peer: ForwardPeer): void {
  if (link.closed || !link.paused) {
    return
  }
  if (queuedCharge(link, peer) <= RELAY_ADMISSION_BUDGETS.spliceLowWaterBytes) {
    link.paused = false
    link.cancelWedge?.()
    link.cancelWedge = null
    from.resume()
  }
}

// Copies one data-plane frame to the peer, untouched: same reference, same text or
// binary kind, no decode and no log. There is no relay-side queue: ws's send buffer is
// the queue, and it is bounded three ways, as production's splice-forwarder.ts:200-216:
// - frames: at most spliceHardQueuedFrames in flight, counted by send callback (R5c-1);
// - bytes: bufferedAmount + frame + queuedFrameOverheadBytes per in-flight frame, at
//   most spliceHardQueuedBytes (R5a-3, R5c-1);
// - time: a peer paused above high water for spliceWedgedTimeoutMs (R5c-3);
// - process: frame + queuedFrameOverheadBytes reserved from the shared process budget,
//   released by the send callback, on success or error (R5d-4).
// Any breach closes both sides with LIMIT_EXCEEDED. When the charge (bufferedAmount plus
// the per-frame overhead) passes spliceHighWaterBytes the source is paused, never
// dropped; at spliceLowWaterBytes or below it resumes (R5c-2, R5c-5).
export function forwardFrame(args: {
  from: ForwardSource
  data: ForwardFrame
  isBinary: boolean
  peer: ForwardPeer
  link: ForwardLink
}): void {
  const { from, data, isBinary, peer, link } = args
  if (link.closed) {
    return
  }
  if (link.inFlightFrames >= RELAY_ADMISSION_BUDGETS.spliceHardQueuedFrames) {
    failLink(link, from, peer, 'relay queue limit exceeded')
    return
  }
  const charged =
    peer.bufferedAmount +
    frameByteLength(data) +
    (link.inFlightFrames + 1) * RELAY_ADMISSION_BUDGETS.queuedFrameOverheadBytes
  if (charged > RELAY_ADMISSION_BUDGETS.spliceHardQueuedBytes) {
    failLink(link, from, peer, 'relay link backpressure')
    return
  }
  const processCharge = frameByteLength(data) + RELAY_ADMISSION_BUDGETS.queuedFrameOverheadBytes
  if (!link.budget.reserve(processCharge)) {
    failLink(link, from, peer, 'relay queue limit exceeded')
    return
  }
  link.inFlightFrames += 1
  peer.send(data, { binary: isBinary }, () => {
    link.budget.release(processCharge)
    link.inFlightFrames -= 1
    maybeResume(link, from, peer)
  })
  // The pause runs right after each send, before the next frame's cap checks, so the
  // source is always paused before the frame cap can trip (R5c-5). The overhead alone
  // reaches high water at the frame cap (4,096 x 64 = 256 KiB). The second test pauses
  // at the cap even when bufferedAmount is 0, so the order does not hang on the
  // marks lining up.
  if (
    !link.paused &&
    (queuedCharge(link, peer) > RELAY_ADMISSION_BUDGETS.spliceHighWaterBytes ||
      link.inFlightFrames >= RELAY_ADMISSION_BUDGETS.spliceHardQueuedFrames)
  ) {
    link.paused = true
    from.pause()
    // Wedged = still paused, i.e. not back at low water, when the timer fires. Same
    // window as production's wedgedSince (set on queue, cleared when the queue drains).
    link.cancelWedge = startWedgeTimer(() => {
      link.cancelWedge = null
      if (link.paused) {
        failLink(link, from, peer, 'wedged relay link')
      }
    }, RELAY_ADMISSION_BUDGETS.spliceWedgedTimeoutMs)
  }
}
