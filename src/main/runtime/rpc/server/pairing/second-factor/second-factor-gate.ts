import { SECOND_FACTOR_VERIFY_METHOD } from '../../../../../../shared/remote-runtime/pairing/second-factor-verify-contract'
import type { EnrollmentRecord } from './second-factor-enrollment-store'
import { isLocked } from './totp-attempt-lockout'
import { secondFactorEnrollment } from './second-factor-enrollment-slot'
import type { DeviceEntry } from '../device-entry'
import type { AuthenticatedMobileSocket } from '../../../mobile/mobile-socket-wiring'

export const REVERIFY_MS = 30 * 24 * 60 * 60 * 1000

export type RelayPairedFraming = 'v2' | 'legacy'

export type RelayStamp = { relayPaired?: true; framing?: RelayPairedFraming }

export type RelayGateVerdict =
  | { allowed: true }
  | { allowed: false; reason: 'second-factor-required' | 'locked' }

// Why: a null record means nothing is enrolled or loaded yet, so every relay call is refused.
export function gateRelayRuntimeCall(args: {
  deviceId: string
  method: string
  record: EnrollmentRecord | null
  nowMs: number
}): RelayGateVerdict {
  const { record, nowMs } = args
  // One lockout per enrollment: a lock refuses every relay device and every method, verify included.
  if (record && isLocked(record.lockout, nowMs)) {
    return { allowed: false, reason: 'locked' }
  }
  if (args.method === SECOND_FACTOR_VERIFY_METHOD) {
    return { allowed: true }
  }
  const verified =
    record && Object.hasOwn(record.verifiedDevices, args.deviceId)
      ? record.verifiedDevices[args.deviceId]
      : undefined
  if (!verified || !(nowMs - verified.lastVerifiedMs <= REVERIFY_MS)) {
    return { allowed: false, reason: 'second-factor-required' }
  }
  return { allowed: true }
}

/** What the socket proved: set only for a runtime device paired or connected over Relay (either
 *  signal is enough, fail closed). Phones and teammates' share devices are not runtime clients. */
export function relayStampOf(
  device: Pick<DeviceEntry, 'scope' | 'relayBinding'>,
  socket: Pick<AuthenticatedMobileSocket, 'transport' | 'transcriptHashB64'> | undefined
): RelayStamp {
  if (device.scope !== 'runtime') {
    return {}
  }
  if (socket?.transport.transport !== 'relay' && device.relayBinding === undefined) {
    return {}
  }
  return { relayPaired: true, framing: socket?.transcriptHashB64 ? 'v2' : 'legacy' }
}

/** Every refusal a relay-paired call can get before admission, in order: legacy framing, a verify
 *  sent to another host, then the gate. Null for a caller that is not relay-paired. */
export function refuseRelayPairedCall(
  stamp: RelayStamp,
  call: { deviceId: string | undefined; method: string; executionHost: unknown },
  record: EnrollmentRecord | null = secondFactorEnrollment.current(),
  nowMs: number = Date.now()
): [code: string, message: string] | null {
  if (stamp.relayPaired !== true) {
    return null
  }
  // Why: an unknown framing counts as legacy, so a missing stamp never admits a downgrade.
  if (stamp.framing !== 'v2') {
    return ['forbidden', 'Relay-paired devices must connect with v2 end-to-end encryption']
  }
  if (call.method === SECOND_FACTOR_VERIFY_METHOD && call.executionHost !== undefined) {
    return ['forbidden', 'secondFactor.verify runs only on this computer']
  }
  const verdict =
    call.deviceId === undefined
      ? ({ allowed: false, reason: 'second-factor-required' } as const)
      : gateRelayRuntimeCall({ deviceId: call.deviceId, method: call.method, record, nowMs })
  if (verdict.allowed) {
    return null
  }
  return verdict.reason === 'locked'
    ? ['locked', 'Too many wrong codes; remote access is locked for a while']
    : ['second-factor-required', 'Enter the code from your authenticator app to continue']
}

/** The websocket entry's check, on the call as admitted, before any routing or forwarding. */
export function refuseRelaySocketCall(
  device: Pick<DeviceEntry, 'deviceId' | 'scope' | 'relayBinding'>,
  socket: Pick<AuthenticatedMobileSocket, 'transport' | 'transcriptHashB64'> | undefined,
  request: { method: string; executionHost?: unknown }
): [code: string, message: string] | null {
  return refuseRelayPairedCall(relayStampOf(device, socket), {
    deviceId: device.deviceId,
    method: request.method,
    executionHost: request.executionHost
  })
}
