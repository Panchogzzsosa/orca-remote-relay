import type { VerifyAndAddRuntimeEnvironmentResult } from './remote-pairing-verification'

// Pairing a server from a relay access link (dev builds under the Relay test switch): main keeps
// the link, its ticket and the Relay connection; the renderer sees only these results (R16-2).
export const RELAY_PAIRING_CHANNELS = {
  available: 'runtimeEnvironments:relayPairingAvailable',
  start: 'runtimeEnvironments:startRelayPairing',
  submitCode: 'runtimeEnvironments:submitRelayPairingCode',
  cancel: 'runtimeEnvironments:cancelRelayPairing',
  verifySaved: 'runtimeEnvironments:verifySavedRelaySecondFactor'
} as const

/** The server waits for the owner's authenticator code before it pairs. */
export type RelayPairingCodeRequired = {
  ok: false
  kind: 'second-factor'
  attemptId: string
  state: 'required' | 'locked'
  /** The last code was wrong; the prompt stays open. */
  invalidCode?: true
}

export type RelayPairingResult = VerifyAndAddRuntimeEnvironmentResult | RelayPairingCodeRequired

/** A saved relay server's code (R16-13): it passed and the server redials, or the prompt stays. */
export type SavedRelaySecondFactorResult =
  | { ok: true }
  | { ok: false; state: 'required' | 'locked'; invalidCode?: true }
  | { ok: false; state: 'failed'; message: string }

/** A relay pairing failure's errorCode: the access link is spent, so the owner must make a new one. */
export const RELAY_LINK_SPENT_ERROR_CODE = 'relay-link-spent'
