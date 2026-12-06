import { ResolveResponseSchema } from '@orca-cloud/relay-contract/director-messages'
import { ASSIGNMENT_LIMITS } from '@orca-cloud/relay-contract/assignment-invariants'
import { RELAY_PROTOCOL_LIMITS } from '@orca-cloud/relay-contract/protocol-limits'
import { describe, expect, it } from 'vitest'
import { RELAY_HOME_ASSIGNMENT_EPOCH } from './assignment-epoch.js'
import { createDirectorRoutes } from './director.js'

const ORIGIN = 'https://relay.example.com'
const NOW = 1_700_000_000_000
const validBody = {
  v: 1,
  relayHostId: 'AAAAAAAAAAAAAAAA',
  resumeToken: 'B'.repeat(43)
}

function post(body: unknown, headers: Record<string, string> = {}): Promise<Response> {
  const app = createDirectorRoutes({ publicOrigin: ORIGIN, now: () => NOW })
  return Promise.resolve(
    app.request('/v1/resolve', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: typeof body === 'string' ? body : JSON.stringify(body)
    })
  )
}

describe('director resolve', () => {
  it('answers with its own origin in the strict shape the client parses', async () => {
    const response = await post(validBody)
    expect(response.status).toBe(200)
    const parsed = ResolveResponseSchema.parse(await response.json())
    expect(parsed).toEqual({
      v: 1,
      cellUrl: ORIGIN,
      assignmentEpoch: RELAY_HOME_ASSIGNMENT_EPOCH,
      leaseExpiresAt: NOW + ASSIGNMENT_LIMITS.activityLeaseMs
    })
  })

  it('does not validate the resume token against any store (routing only)', async () => {
    const response = await post({ ...validBody, resumeToken: 'C'.repeat(43) })
    expect(response.status).toBe(200)
  })

  it('refuses a body that does not match ResolveRequestSchema', async () => {
    for (const body of [
      'not json',
      { ...validBody, relayHostId: 'short' },
      { ...validBody, extra: true },
      { v: 1, relayHostId: validBody.relayHostId }
    ]) {
      const response = await post(body)
      expect(response.status).toBe(400)
    }
  })

  it('refuses an oversized chunked body that declares no length', async () => {
    const app = createDirectorRoutes({ publicOrigin: ORIGIN, now: () => NOW })
    const oversized = new TextEncoder().encode(
      JSON.stringify({ ...validBody, pad: 'x'.repeat(RELAY_PROTOCOL_LIMITS.maxHttpBodyBytes) })
    )
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        for (let offset = 0; offset < oversized.length; offset += 512) {
          controller.enqueue(oversized.subarray(offset, offset + 512))
        }
        controller.close()
      }
    })
    const request = new Request('http://relay.test/v1/resolve', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body,
      duplex: 'half'
    } as RequestInit)
    expect(request.headers.get('content-length')).toBeNull()
    const response = await app.request(request)
    expect(response.status).toBe(413)
  })

  it('refuses an oversized body', async () => {
    const response = await post(validBody, { 'content-length': String(64 * 1024) })
    expect(response.status).toBe(413)
  })
})
