import { RELAY_ADMISSION_BUDGETS } from '@orca-cloud/relay-contract/admission-budgets'
import { RELAY_CLOSE_CODE } from '@orca-cloud/relay-contract/close-codes'
import { describe, expect, it } from 'vitest'
import { forwardFrame, type ForwardPeer, type ForwardSource } from './frame-forwarder.js'

const CAP = RELAY_ADMISSION_BUDGETS.spliceHardQueuedBytes

type Sent = { data: unknown; opts: { binary: boolean } }

function fakePeer(bufferedAmount = 0): ForwardPeer & {
  sent: Sent[]
  closes: { code: number; reason: string }[]
} {
  const sent: Sent[] = []
  const closes: { code: number; reason: string }[] = []
  return {
    sent,
    closes,
    bufferedAmount,
    send(data, opts) {
      sent.push({ data, opts })
    },
    close(code, reason) {
      closes.push({ code, reason })
    }
  }
}

function fakeSource(): ForwardSource & { closes: { code: number; reason: string }[] } {
  const closes: { code: number; reason: string }[] = []
  return {
    closes,
    close(code, reason) {
      closes.push({ code, reason })
    }
  }
}

describe('forwardFrame', () => {
  it('sends a binary frame to the peer by reference with binary true', () => {
    const peer = fakePeer()
    const data = Buffer.from([0, 1, 2, 250, 255])
    forwardFrame({ from: fakeSource(), data, isBinary: true, peer })
    expect(peer.sent).toHaveLength(1)
    expect(peer.sent[0]!.data).toBe(data)
    expect(peer.sent[0]!.opts).toEqual({ binary: true })
    expect(Buffer.from(peer.sent[0]!.data as Buffer)).toEqual(Buffer.from([0, 1, 2, 250, 255]))
  })

  it('sends a text frame to the peer by reference with binary false', () => {
    const peer = fakePeer()
    const data = Buffer.from('{"type":"e2ee_hello","x":"PLAINTEXT-MARKER"}')
    forwardFrame({ from: fakeSource(), data, isBinary: false, peer })
    expect(peer.sent).toHaveLength(1)
    expect(peer.sent[0]!.data).toBe(data)
    expect(peer.sent[0]!.opts).toEqual({ binary: false })
  })

  it('forwards fragmented frames (Buffer[]) by reference', () => {
    const peer = fakePeer()
    const data = [Buffer.from('ab'), Buffer.from('cd')]
    forwardFrame({ from: fakeSource(), data, isBinary: true, peer })
    expect(peer.sent[0]!.data).toBe(data)
  })

  it('sends a frame that fits exactly under the cap', () => {
    const peer = fakePeer(CAP - 10)
    const from = fakeSource()
    forwardFrame({ from, data: Buffer.alloc(10), isBinary: true, peer })
    expect(peer.sent).toHaveLength(1)
    expect(peer.closes).toEqual([])
    expect(from.closes).toEqual([])
  })

  it('closes both sides with 4429 and never sends when the peer buffer would overflow', () => {
    const peer = fakePeer(CAP - 10)
    const from = fakeSource()
    forwardFrame({ from, data: Buffer.alloc(11), isBinary: true, peer })
    expect(peer.sent).toEqual([])
    expect(peer.closes.map((close) => close.code)).toEqual([RELAY_CLOSE_CODE.LIMIT_EXCEEDED])
    expect(from.closes.map((close) => close.code)).toEqual([RELAY_CLOSE_CODE.LIMIT_EXCEEDED])
  })

  it('counts an ArrayBuffer frame by its byte length', () => {
    const peer = fakePeer(CAP)
    const from = fakeSource()
    forwardFrame({ from, data: new ArrayBuffer(1), isBinary: true, peer })
    expect(peer.sent).toEqual([])
    expect(from.closes[0]?.code).toBe(RELAY_CLOSE_CODE.LIMIT_EXCEEDED)
  })

  it('has no logger and leaves the payload out of close reasons', () => {
    const peer = fakePeer(CAP)
    const from = fakeSource()
    forwardFrame({ from, data: Buffer.from('PLAINTEXT-MARKER'), isBinary: false, peer })
    for (const close of [...peer.closes, ...from.closes]) {
      expect(close.reason).not.toContain('PLAINTEXT-MARKER')
    }
  })
})
