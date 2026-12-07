import * as z from 'zod'
import { parsePairingCode } from './pairing'
import {
  isCanonicalBase64Key,
  PAIRING_RELAY_OFFER_FIELDS,
  RUNTIME_RELAY_OFFER_VERSION,
  type PairingOffer
} from './mobile-relay-pairing-offer'
import {
  PAIRING_DEVICE_TOKEN_MAX_CHARACTERS,
  PAIRING_INPUT_MAX_CHARACTERS
} from './mobile-pairing-protocol-limits'
import { isTailnetIPv4Address } from '../../network/tailnet-address'
import { lazyZodSchema } from '../../schema/lazy-zod-schema'

export type RemotePairingEndpointKind = 'loopback' | 'tailscale' | 'lan' | 'public' | 'custom'

export type ParsedHostAccessLink = {
  pairing: PairingOffer
  displayEndpoint: string
  endpointKind: RemotePairingEndpointKind
}

export type HostAccessLinkErrorKind =
  | 'invalid-input'
  | 'mobile-only'
  | 'invalid-destination'
  | 'unsupported-destination'
  | 'non-connectable-destination'

export type ParseHostAccessLinkResult =
  | { ok: true; value: ParsedHostAccessLink }
  | { ok: false; kind: HostAccessLinkErrorKind; message: string }

const LOOPBACK_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  'localhost6',
  'localhost6.localdomain6',
  'ip6-localhost',
  'ip6-loopback',
  '127.0.0.1',
  '::1'
])

function isPrivateIPv4Address(hostname: string): boolean {
  const octets = hostname.split('.').map(Number)
  if (octets.length !== 4 || octets.some((octet) => !Number.isInteger(octet))) {
    return false
  }
  return (
    octets[0] === 10 ||
    (octets[0] === 172 && octets[1]! >= 16 && octets[1]! <= 31) ||
    (octets[0] === 192 && octets[1] === 168)
  )
}

function isPrivateIPv6Address(hostname: string): boolean {
  // Why: parseInt also reads a DNS name's leading hex letters, so fdab.example.com looked like fc00::/7.
  if (!hostname.includes(':')) {
    return false
  }
  const firstHextet = Number.parseInt(hostname.split(':')[0] ?? '', 16)
  return (
    Number.isInteger(firstHextet) &&
    ((firstHextet & 0xfe00) === 0xfc00 || (firstHextet & 0xffc0) === 0xfe80)
  )
}

function getEmbeddedIPv4Address(hostname: string): string | null {
  const match = hostname.match(/^::(?:ffff:)?([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i)
  if (!match) {
    return null
  }
  const high = Number.parseInt(match[1]!, 16)
  const low = Number.parseInt(match[2]!, 16)
  return `${high >> 8}.${high & 0xff}.${low >> 8}.${low & 0xff}`
}

export function classifyRemotePairingHostname(hostname: string): RemotePairingEndpointKind {
  const normalized = hostname
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.$/, '')
  const embeddedIPv4 = getEmbeddedIPv4Address(normalized)
  if (embeddedIPv4) {
    return classifyRemotePairingHostname(embeddedIPv4)
  }
  if (
    LOOPBACK_HOSTS.has(normalized) ||
    normalized.endsWith('.localhost') ||
    normalized.startsWith('127.')
  ) {
    return 'loopback'
  }
  if (isTailnetIPv4Address(normalized)) {
    return 'tailscale'
  }
  if (isPrivateIPv4Address(normalized) || isPrivateIPv6Address(normalized)) {
    return 'lan'
  }
  return normalized.includes('.') || normalized.includes(':') ? 'public' : 'custom'
}

export function parseHostAccessLink(input: string): ParseHostAccessLinkResult {
  const pairing = parsePairingCode(input)
  if (!pairing) {
    return {
      ok: false,
      kind: 'invalid-input',
      message: 'Enter an Orca access link or bare pairing code.'
    }
  }
  if (pairing.scope === 'mobile') {
    return {
      ok: false,
      kind: 'mobile-only',
      message: 'This link grants mobile-only access. Generate a link for another Orca client.'
    }
  }
  let endpoint: URL
  try {
    endpoint = new URL(pairing.endpoint)
  } catch {
    return {
      ok: false,
      kind: 'invalid-destination',
      message: 'This access link contains an invalid destination.'
    }
  }
  if (
    (endpoint.protocol !== 'ws:' && endpoint.protocol !== 'wss:') ||
    !endpoint.hostname ||
    endpoint.hash !== ''
  ) {
    return {
      ok: false,
      kind: 'unsupported-destination',
      message: 'This access link contains an unsupported destination.'
    }
  }
  const normalizedHostname = endpoint.hostname.toLowerCase().replace(/^\[|\]$/g, '')
  if (
    normalizedHostname === '0.0.0.0' ||
    normalizedHostname === '::' ||
    getEmbeddedIPv4Address(normalizedHostname) === '0.0.0.0' ||
    endpoint.port === '0'
  ) {
    return {
      ok: false,
      kind: 'non-connectable-destination',
      message: 'This access link contains a non-connectable destination.'
    }
  }
  return {
    ok: true,
    value: {
      pairing,
      displayEndpoint: endpoint.host,
      endpointKind: classifyRemotePairingHostname(endpoint.hostname)
    }
  }
}

/** A runtime host reached through Orca's relay: its relay origin and cell, relay host id, invite
 *  and pinned key. */
export type ParsedRelayAccessLink = {
  kind: 'relay'
  relay: { directorUrl: string; cellUrl: string; relayHostId: string; inviteToken: string }
  publicKeyB64: string
  /** The offer's single-use deviceToken, exchanged only after second-factor verification. */
  ticket: string
}

export type ParseRelayAccessLinkResult =
  | { ok: true; value: ParsedRelayAccessLink }
  | { ok: false; path: PropertyKey[]; message: string }

// Link parameter -> the offer field it carries, so refusals name the same paths as offer refusals.
const RELAY_LINK_PARAM_PATHS: Record<string, PropertyKey[]> = {
  relay: ['relay', 'directorUrl'],
  cell: ['relay', 'cellUrl'],
  host: ['relay', 'relayHostId'],
  invite: ['relay', 'inviteToken'],
  pin: ['publicKeyB64'],
  ticket: ['ticket'],
  scope: ['scope']
}

const RelayAccessLinkSchema = lazyZodSchema(() =>
  z.object({
    scope: z
      .string()
      .refine((value) => value === 'runtime', 'Relay access links grant runtime access only')
      .optional(),
    publicKeyB64: z
      .string()
      .refine(isCanonicalBase64Key, 'Relay access links require a canonical 32-byte public key'),
    ticket: z.string().min(1).max(PAIRING_DEVICE_TOKEN_MAX_CHARACTERS),
    relay: z
      .object({
        directorUrl: PAIRING_RELAY_OFFER_FIELDS.directorUrl,
        cellUrl: PAIRING_RELAY_OFFER_FIELDS.cellUrl,
        relayHostId: PAIRING_RELAY_OFFER_FIELDS.relayHostId,
        inviteToken: PAIRING_RELAY_OFFER_FIELDS.inviteToken
      })
      .refine(
        (relay) => isCellOfRelay(relay.cellUrl, relay.directorUrl),
        // Why: the cell is dialed with the invite; a link may not send it to another domain.
        { path: ['cellUrl'], message: "The relay cell must be on the relay's own domain" }
      )
  })
)

/** Both are canonical https origins: the cell's host is the relay's host or a subdomain of it. */
function isCellOfRelay(cellUrl: string, directorUrl: string): boolean {
  const cell = new URL(cellUrl).hostname.toLowerCase()
  const relay = new URL(directorUrl).hostname.toLowerCase()
  return cell === relay || cell.endsWith(`.${relay}`)
}

function relayLinkRefusal(path: PropertyKey[], message: string): ParseRelayAccessLinkResult {
  return { ok: false, path, message }
}

/** The link carries a bearer invite: refusals name a field, never echo a value. */
export function parseRelayAccessLink(input: string): ParseRelayAccessLinkResult {
  if (input.length > PAIRING_INPUT_MAX_CHARACTERS) {
    return relayLinkRefusal([], 'This relay access link is too long.')
  }
  let url: URL
  try {
    url = new URL(input.trim())
  } catch {
    return relayLinkRefusal([], 'Enter an Orca relay access link.')
  }
  if (
    url.protocol !== 'orca:' ||
    url.hostname !== 'pair' ||
    (url.pathname !== '' && url.pathname !== '/') ||
    url.hash !== '' ||
    !url.searchParams.has('relay')
  ) {
    return relayLinkRefusal([], 'Enter an Orca relay access link.')
  }
  const fields: Record<string, string> = {}
  for (const [name, value] of url.searchParams) {
    const path = RELAY_LINK_PARAM_PATHS[name]
    if (!path) {
      return relayLinkRefusal(
        [name],
        'Relay access links take only relay, cell, host, invite, pin, ticket and scope.'
      )
    }
    if (name in fields) {
      return relayLinkRefusal(path, 'This relay access link repeats a parameter.')
    }
    fields[name] = value
  }
  const parsed = RelayAccessLinkSchema.safeParse({
    scope: fields.scope,
    publicKeyB64: fields.pin,
    ticket: fields.ticket,
    relay: {
      directorUrl: fields.relay,
      cellUrl: fields.cell,
      relayHostId: fields.host,
      inviteToken: fields.invite
    }
  })
  if (!parsed.success) {
    const issue = parsed.error.issues[0]!
    return relayLinkRefusal(issue.path, issue.message)
  }
  return {
    ok: true,
    value: {
      kind: 'relay',
      relay: parsed.data.relay,
      publicKeyB64: parsed.data.publicKeyB64,
      ticket: parsed.data.ticket
    }
  }
}

/** The Mac's relay access link for a v3 runtime offer; phone offers never get one. */
export function relayAccessLinkFromOffer(offer: PairingOffer): string {
  if (offer.v !== RUNTIME_RELAY_OFFER_VERSION || offer.scope !== 'runtime' || !offer.relay) {
    throw new Error('A relay access link needs a version 3 runtime offer with a relay.')
  }
  const params = new URLSearchParams({
    relay: offer.relay.directorUrl,
    // The host's current cell, which every relay offer names; a move to another cell stales the link.
    cell: offer.relay.cellUrl,
    host: offer.relay.relayHostId,
    invite: offer.relay.inviteToken,
    pin: offer.publicKeyB64,
    ticket: offer.deviceToken
  })
  return `orca://pair?${params.toString()}`
}
