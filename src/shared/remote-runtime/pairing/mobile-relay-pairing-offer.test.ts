import { describe, expect, it } from 'vitest'
import { createPairingOfferSchema } from './mobile-relay-pairing-offer'

const NOW = 1_800_000_000_000
const schema = createPairingOfferSchema(() => NOW)

function offer(overrides: Record<string, unknown> = {}, relayOverrides = {}) {
  return {
    v: 3,
    endpoint: 'ws://127.0.0.1:6768',
    publicKeyB64: Buffer.alloc(32, 1).toString('base64'),
    deviceToken: 'token',
    scope: 'runtime',
    relay: {
      v: 1,
      directorUrl: 'https://relay.test',
      cellUrl: 'https://cell.test',
      assignmentEpoch: 1,
      relayHostId: 'H'.repeat(16),
      inviteToken: 'I'.repeat(43),
      inviteExpiresAt: NOW + 5 * 60_000,
      e2eeFraming: 2,
      ...relayOverrides
    },
    ...overrides
  }
}

describe('runtime relay offer', () => {
  it('parses a runtime-scope relay offer at version 3', () => {
    expect(schema.safeParse(offer()).success).toBe(true)
  })

  it('refuses runtime scope over relay below version 3', () => {
    const result = schema.safeParse(offer({ v: 2 }))
    expect(result.success).toBe(false)
    expect(result.error?.issues.map((issue) => issue.message)).toContain(
      'Relay v1 supports mobile only'
    )
  })

  it('still refuses a non-canonical director origin at version 3', () => {
    expect(schema.safeParse(offer({}, { directorUrl: 'https://relay.test/path' })).success).toBe(
      false
    )
  })

  it('never reads a scopeless version 3 offer as runtime', () => {
    const { scope: _scope, ...scopeless } = offer()
    expect(schema.safeParse(scopeless).success).toBe(false)
  })
})
