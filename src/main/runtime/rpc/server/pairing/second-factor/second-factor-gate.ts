import { EXCHANGE_PAIRING_TICKET_METHOD } from '../../../../../../shared/remote-runtime/pairing/ticket-exchange-capability'
import { SECOND_FACTOR_VERIFY_METHOD } from '../../../../../../shared/remote-runtime/pairing/second-factor-verify-contract'
import type { EnrollmentRecord } from './second-factor-enrollment-store'
import { isLocked } from './totp-attempt-lockout'
import { relayConnections, secondFactorEnrollment } from './second-factor-verifier'
import {
  REVERIFY_MS,
  type ClosableRelaySocket,
  type RelayConnectionRegistry
} from './relay-connection-registry'
import type { DeviceEntry } from '../device-entry'
import type { AuthenticatedMobileSocket } from '../../../mobile/mobile-socket-wiring'

export { REVERIFY_MS }

export type RelayPairedFraming = 'v2' | 'legacy'

/** relayDeviceId is the socket's own device: on a view call it differs from pairedDeviceId. */
export type RelayStamp = {
  relayPaired?: true
  framing?: RelayPairedFraming
  relayDeviceId?: string
}

// D5 option 1, default deny: a relay-paired runtime device calls only these, never pairing-admin.
export const RELAY_PAIRED_ALLOWED_METHOD_PREFIXES = ['terminal.', 'worktree.'] as const

// Why: the client's handshake, ping and identity check run before the code prompt.
export const RELAY_PAIRED_PRE_VERIFICATION_METHODS: ReadonlySet<string> = new Set([
  SECOND_FACTOR_VERIFY_METHOD,
  'status.get'
])

// Read-only lists the desktop UI draws its workspaces and terminal tabs from (R11-10).
const RELAY_PAIRED_DESKTOP_READ_METHODS = [
  'session.tabs.list',
  'session.tabs.listAll',
  'session.tabs.subscribe',
  'session.tabs.subscribeAll',
  'repo.list',
  'layout.subscribe'
] as const

// Terminal tab upkeep the desktop UI sends while working in a host's terminals; no file opens.
const RELAY_PAIRED_DESKTOP_TAB_METHODS = [
  'session.tabs.activate',
  'session.tabs.createTerminal',
  'session.tabs.close',
  'session.tabs.closeLifecycle',
  'session.tabs.move',
  'session.tabs.movePaneToNewTab',
  'session.tabs.setTabProps',
  'session.tabs.updatePaneLayout',
  'session.tabs.terminalShellChoices',
  'session.tabs.unsubscribe',
  'session.tabs.unsubscribeAll',
  'layout.reportView',
  'layout.unsubscribe'
] as const

// Port forwards to this host's own loopback (the dial refuses anything else) and the port scans
// the Ports panel lists them from, so the desktop's browser opens the host's dev servers.
const RELAY_PAIRED_DESKTOP_PORT_METHODS = [
  'network.portForward',
  'workspacePorts.scan',
  'workspacePorts.scanHost',
  'workspacePorts.probePage'
] as const

// Why: `person` reads another person's list on this host, which a relay device never does.
const PERSON_VIEW_METHODS: ReadonlySet<string> = new Set([
  'session.tabs.list',
  'session.tabs.subscribe'
])

export const RELAY_PAIRED_ALLOWED_METHODS: ReadonlySet<string> = new Set([
  SECOND_FACTOR_VERIFY_METHOD,
  'status.get',
  // Why: the link's ticket is exchanged once the code passed; exact name, never a pairing. prefix.
  EXCHANGE_PAIRING_TICKET_METHOD,
  ...RELAY_PAIRED_DESKTOP_READ_METHODS,
  ...RELAY_PAIRED_DESKTOP_TAB_METHODS,
  ...RELAY_PAIRED_DESKTOP_PORT_METHODS
])

export function isRelayPairedMethodAllowed(method: string): boolean {
  return (
    RELAY_PAIRED_ALLOWED_METHODS.has(method) ||
    RELAY_PAIRED_ALLOWED_METHOD_PREFIXES.some((prefix) => method.startsWith(prefix))
  )
}

function readsAnotherPerson(call: { method: string; params?: unknown }): boolean {
  return (
    PERSON_VIEW_METHODS.has(call.method) &&
    typeof call.params === 'object' &&
    call.params !== null &&
    Object.hasOwn(call.params, 'person')
  )
}

export type RelayGateVerdict =
  | { allowed: true }
  | { allowed: false; reason: 'second-factor-required' }

/** Verification only: refuseRelayPairedCall checks the lock and the allowlist first. A null record
 *  means nothing is enrolled or loaded yet, so every gated call is refused. */
export function gateRelayRuntimeCall(args: {
  deviceId: string
  method: string
  /** A call naming another host is verified whatever its method (R11-11). */
  forwarded?: boolean
  record: EnrollmentRecord | null
  nowMs: number
}): RelayGateVerdict {
  const { record, nowMs } = args
  if (!args.forwarded && RELAY_PAIRED_PRE_VERIFICATION_METHODS.has(args.method)) {
    return { allowed: true }
  }
  return relayDeviceVerified(args.deviceId, record, nowMs)
    ? { allowed: true }
    : { allowed: false, reason: 'second-factor-required' }
}

function relayDeviceVerified(
  deviceId: string,
  record: EnrollmentRecord | null,
  nowMs: number
): boolean {
  const verified =
    record && Object.hasOwn(record.verifiedDevices, deviceId)
      ? record.verifiedDevices[deviceId]
      : undefined
  return verified !== undefined && nowMs - verified.lastVerifiedMs <= REVERIFY_MS
}

/** The host keeps a relay device's resume credential only once that device passed the gate itself. */
export function relayCredentialKeepAllowed(
  stamp: RelayStamp,
  record: EnrollmentRecord | null = secondFactorEnrollment.current(),
  nowMs: number = Date.now()
): boolean {
  return (
    stamp.relayPaired === true &&
    stamp.framing === 'v2' &&
    stamp.relayDeviceId !== undefined &&
    !(record && isLocked(record.lockout, nowMs)) &&
    relayDeviceVerified(stamp.relayDeviceId, record, nowMs)
  )
}

/** What the socket proved: set only for a runtime device paired or connected over Relay (either
 *  signal is enough, fail closed). Phones and teammates' share devices are not runtime clients. */
export function relayStampOf(
  device: Pick<DeviceEntry, 'deviceId' | 'scope' | 'relayBinding'>,
  socket: Pick<AuthenticatedMobileSocket, 'transport' | 'transcriptHashB64'> | undefined
): RelayStamp {
  if (device.scope !== 'runtime') {
    return {}
  }
  if (socket?.transport.transport !== 'relay' && device.relayBinding === undefined) {
    return {}
  }
  return {
    relayPaired: true,
    framing: socket?.transcriptHashB64 ? 'v2' : 'legacy',
    relayDeviceId: device.deviceId
  }
}

/** Registers a relay-paired socket as it authenticates, so a lock or expiry can close it (D7). */
export function trackRelaySocket(
  device: Pick<DeviceEntry, 'deviceId' | 'scope' | 'relayBinding'> | null,
  socket: Pick<AuthenticatedMobileSocket, 'transport' | 'transcriptHashB64'> & {
    ws: ClosableRelaySocket
  },
  owner: unknown,
  registry: RelayConnectionRegistry = relayConnections
): void {
  if (device) {
    registry.registerIfRelayPaired(relayStampOf(device, socket), socket.ws, owner)
  }
}

/** Every refusal before admission, in order: a verify sent to another host (any caller), then for a
 *  relay-paired caller legacy framing, the lock, the allowlist and the verification. Both entries
 *  run this before the caller scope, so relayCredentialSelf is never reached for such a caller. */
export function refuseRelayPairedCall(
  stamp: RelayStamp,
  call: { method: string; executionHost?: unknown; params?: unknown },
  record: EnrollmentRecord | null = secondFactorEnrollment.current(),
  nowMs: number = Date.now()
): [code: string, message: string] | null {
  // Why: verify always runs against this host's own record, so it is never forwarded.
  if (call.method === SECOND_FACTOR_VERIFY_METHOD && call.executionHost !== undefined) {
    return ['forbidden', 'secondFactor.verify runs only on this computer']
  }
  if (stamp.relayPaired !== true) {
    return null
  }
  // Why: an unknown framing counts as legacy, so a missing stamp never admits a downgrade.
  if (stamp.framing !== 'v2') {
    return ['forbidden', 'Relay-paired devices must connect with v2 end-to-end encryption']
  }
  // One lockout per enrollment: a lock refuses every relay device and every method, verify included.
  if (record && isLocked(record.lockout, nowMs)) {
    return ['locked', 'Too many wrong codes; remote access is locked for a while']
  }
  if (!isRelayPairedMethodAllowed(call.method) || readsAnotherPerson(call)) {
    return ['forbidden', `Method '${call.method}' is not available to a device paired over Relay`]
  }
  const verdict =
    stamp.relayDeviceId === undefined
      ? ({ allowed: false, reason: 'second-factor-required' } as const)
      : gateRelayRuntimeCall({
          deviceId: stamp.relayDeviceId,
          method: call.method,
          forwarded: call.executionHost !== undefined,
          record,
          nowMs
        })
  return verdict.allowed
    ? null
    : ['second-factor-required', 'Enter the code from your authenticator app to continue']
}

/** The websocket entry's check, on the call as admitted, before any routing or forwarding. */
export function refuseRelaySocketCall(
  device: Pick<DeviceEntry, 'deviceId' | 'scope' | 'relayBinding'>,
  socket:
    | (Pick<AuthenticatedMobileSocket, 'transport' | 'transcriptHashB64'> & {
        device?: { teammateView?: unknown }
      })
    | undefined,
  request: { method: string; executionHost?: unknown; params?: unknown }
): [code: string, message: string] | null {
  const stamp = relayStampOf(device, socket)
  // Why: a view re-addresses calls to a peer device, bypassing this device's own verification (R11-13).
  if (stamp.relayPaired === true && socket?.device?.teammateView !== undefined) {
    return ['forbidden', "A device paired over Relay can't open a teammate's view"]
  }
  return refuseRelayPairedCall(stamp, request)
}
