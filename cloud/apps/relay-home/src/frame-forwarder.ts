import { RELAY_ADMISSION_BUDGETS } from '@orca-cloud/relay-contract/admission-budgets'
import { RELAY_CLOSE_CODE } from '@orca-cloud/relay-contract/close-codes'
import type { RawData } from 'ws'

export type ForwardSource = {
  close(code: number, reason: string): void
}

export type ForwardPeer = {
  send(data: RawData, opts: { binary: boolean }): void
  close(code: number, reason: string): void
  readonly bufferedAmount: number
}

// Byte length only; the payload itself is never read.
function frameByteLength(data: RawData): number {
  if (Array.isArray(data)) {
    return data.reduce((total, part) => total + part.byteLength, 0)
  }
  return data.byteLength
}

// Copies one data-plane frame to the peer, untouched: same reference, same text or
// binary kind, no decode and no log. There is no queue. If the peer's send buffer
// would pass spliceHardQueuedBytes, both sides close with LIMIT_EXCEEDED instead.
// Flow control (pause and resume at the high and low water marks) is Task 5b.
export function forwardFrame(args: {
  from: ForwardSource
  data: RawData
  isBinary: boolean
  peer: ForwardPeer
}): void {
  const { from, data, isBinary, peer } = args
  if (peer.bufferedAmount + frameByteLength(data) > RELAY_ADMISSION_BUDGETS.spliceHardQueuedBytes) {
    peer.close(RELAY_CLOSE_CODE.LIMIT_EXCEEDED, 'relay link backpressure')
    from.close(RELAY_CLOSE_CODE.LIMIT_EXCEEDED, 'relay link backpressure')
    return
  }
  peer.send(data, { binary: isBinary })
}
