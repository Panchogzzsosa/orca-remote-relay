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
export type WedgeTimer = (fire: () => void, ms: number) => () => void

const defaultWedgeTimer: WedgeTimer = (fire, ms) => {
  const timer = setTimeout(fire, ms)
  timer.unref()
  return () => clearTimeout(timer)
}

// One direction of a splice: frames from one source to one peer.
export type ForwardLink = {
  // Frames handed to peer.send whose callback has not run yet (R5c-1).
  inFlightFrames: number
  paused: boolean
  closed: boolean
  cancelWedge: (() => void) | null
  readonly setWedgeTimer: WedgeTimer
  readonly onLimitExceeded: () => void
}

export function createForwardLink(
  options: { setWedgeTimer?: WedgeTimer; onLimitExceeded?: () => void } = {}
): ForwardLink {
  return {
    inFlightFrames: 0,
    paused: false,
    closed: false,
    cancelWedge: null,
    setWedgeTimer: options.setWedgeTimer ?? defaultWedgeTimer,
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

// Resumes the source once the peer has drained to low water (R5c-2, R5a-4).
function maybeResume(link: ForwardLink, from: ForwardSource, peer: ForwardPeer): void {
  if (link.closed || !link.paused) {
    return
  }
  if (peer.bufferedAmount <= RELAY_ADMISSION_BUDGETS.spliceLowWaterBytes) {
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
// - time: a peer paused above high water for spliceWedgedTimeoutMs (R5c-3).
// Any breach closes both sides with LIMIT_EXCEEDED. Above spliceHighWaterBytes the
// source is paused, never dropped; at spliceLowWaterBytes or below it resumes (R5c-2).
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
  link.inFlightFrames += 1
  peer.send(data, { binary: isBinary }, () => {
    link.inFlightFrames -= 1
    maybeResume(link, from, peer)
  })
  if (!link.paused && peer.bufferedAmount > RELAY_ADMISSION_BUDGETS.spliceHighWaterBytes) {
    link.paused = true
    from.pause()
    // Wedged = still paused, i.e. not back at low water, when the timer fires. Same
    // window as production's wedgedSince (set on queue, cleared when the queue drains).
    link.cancelWedge = link.setWedgeTimer(() => {
      link.cancelWedge = null
      if (link.paused) {
        failLink(link, from, peer, 'wedged relay link')
      }
    }, RELAY_ADMISSION_BUDGETS.spliceWedgedTimeoutMs)
  }
}
