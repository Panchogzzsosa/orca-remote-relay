import { describe, expect, it } from 'vitest'
import {
  classifyRemotePairingHostname,
  parseRelayAccessLink,
  relayAccessLinkFromOffer
} from './remote-pairing-address'

describe('classifyRemotePairingHostname', () => {
  it('treats only IPv6 literals in fc00::/7 and fe80::/10 as LAN, never DNS names', () => {
    expect(classifyRemotePairingHostname('[fd12:3456::1]')).toBe('lan')
    expect(classifyRemotePairingHostname('fe80::1')).toBe('lan')
    expect(classifyRemotePairingHostname('fdab.example.com')).toBe('public')
    expect(classifyRemotePairingHostname('fe80.example.org')).toBe('public')
    expect(classifyRemotePairingHostname('fcab.dev')).toBe('public')
  })
})

const NOW = 1_800_000_000_000
const INVITE = 'I'.repeat(43)
const PIN = Buffer.alloc(32, 1).toString('base64')
const HOST = 'H'.repeat(16)

function relayLink(params: Record<string, string>): string {
  return `orca://pair?${new URLSearchParams(params).toString()}`
}

const TICKET = 'single-use-pairing-ticket'
const CELL = 'https://c1.relay.test'
const VALID = {
  relay: 'https://relay.test',
  cell: CELL,
  host: HOST,
  invite: INVITE,
  pin: PIN,
  ticket: TICKET
}

function refusal(input: string) {
  const result = parseRelayAccessLink(input)
  return result.ok ? null : { path: result.path, message: result.message }
}

describe('relay access link', () => {
  it('round-trips a v3 runtime offer into a relay branch', () => {
    const link = relayAccessLinkFromOffer({
      v: 3,
      endpoint: 'ws://127.0.0.1:6768',
      deviceToken: 'token',
      publicKeyB64: PIN,
      scope: 'runtime',
      relay: {
        v: 1,
        directorUrl: 'https://relay.test',
        cellUrl: CELL,
        assignmentEpoch: 1,
        relayHostId: HOST,
        inviteToken: INVITE,
        inviteExpiresAt: NOW + 60_000,
        e2eeFraming: 2
      }
    })
    expect(link.startsWith('orca://pair?relay=')).toBe(true)
    expect(parseRelayAccessLink(link)).toEqual({
      ok: true,
      value: {
        kind: 'relay',
        relay: {
          directorUrl: 'https://relay.test',
          cellUrl: CELL,
          relayHostId: HOST,
          inviteToken: INVITE
        },
        publicKeyB64: PIN,
        ticket: 'token'
      }
    })
  })

  it('refuses a link without a ticket, and never echoes the ticket in a refusal', () => {
    const { ticket: _ticket, ...ticketless } = VALID
    expect(refusal(relayLink(ticketless))?.path).toEqual(['ticket'])
    const refused = refusal(relayLink({ ...VALID, relay: 'http://relay.test' }))
    expect(refused?.message).not.toContain(TICKET)
    expect(refusal(`${relayLink(VALID)}&ticket=again`)).toMatchObject({ path: ['ticket'] })
  })

  it('refuses a relay origin that is not a canonical https origin', () => {
    for (const origin of ['https://relay.test/', 'http://relay.test', 'https://relay.test/p']) {
      expect(refusal(relayLink({ ...VALID, relay: origin }))?.path).toEqual([
        'relay',
        'directorUrl'
      ])
    }
  })

  it('refuses a link without a cell, or with a cell off the relay domain (R16-11)', () => {
    const { cell: _cell, ...cellless } = VALID
    expect(refusal(relayLink(cellless))?.path).toEqual(['relay', 'cellUrl'])
    for (const cell of [
      'https://attacker.test',
      'https://relay.test.attacker.test',
      'https://evilrelay.test',
      'http://c1.relay.test',
      'https://c1.relay.test/'
    ]) {
      expect(refusal(relayLink({ ...VALID, cell }))?.path).toEqual(['relay', 'cellUrl'])
    }
    expect(parseRelayAccessLink(relayLink({ ...VALID, cell: 'https://relay.test' })).ok).toBe(true)
    expect(parseRelayAccessLink(relayLink({ ...VALID, cell: 'https://a.b.relay.test' })).ok).toBe(
      true
    )
  })

  it('refuses a link whose scope is mobile', () => {
    expect(refusal(relayLink({ ...VALID, scope: 'mobile' }))).toEqual({
      path: ['scope'],
      message: 'Relay access links grant runtime access only'
    })
  })

  it('refuses a link without a pin', () => {
    const { pin: _pin, ...unpinned } = VALID
    expect(refusal(relayLink(unpinned))?.path).toEqual(['publicKeyB64'])
  })

  it('never echoes the invite or the pin in a refusal', () => {
    const refused = refusal(relayLink({ ...VALID, relay: 'http://relay.test' }))
    expect(refused).not.toBeNull()
    expect(JSON.stringify(refused)).not.toContain(INVITE)
    expect(JSON.stringify(refused)).not.toContain(PIN)
  })
})
