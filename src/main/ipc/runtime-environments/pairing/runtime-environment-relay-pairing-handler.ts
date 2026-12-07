import { ipcMain } from 'electron'
import type { IpcHandleRegistrar } from '../../lazy-ipc-handle-group'
import {
  RELAY_PAIRING_CHANNELS,
  type RelayPairingResult,
  type SavedRelaySecondFactorResult
} from '../../../../shared/remote-runtime/pairing/relay-pairing-contract'
import { runtimeRelayPairingTestSwitchOn } from '../../../../shared/remote-runtime/pairing/runtime-relay-endpoint'
import { openRelayPairingLink } from '../connections/runtime-environment-relay-pairing-link'
import { clearRuntimeEnvironmentManualDisconnect } from '../connectivity/runtime-environment-manual-disconnect'
import {
  saveVerifiedRelayPairing,
  startRelayPairingFromAccessLink
} from './runtime-environment-pairing-verification'
import { RelayPairingAttempts } from './runtime-environment-relay-pairing'
import { verifySavedRelaySecondFactor } from './runtime-environment-saved-relay-second-factor'
import { publishVerifiedPairing } from './runtime-environment-verified-pairing-publish'

/** Start, code and cancel for a relay access link's pairing; results only reach the renderer. */
export function registerRuntimeEnvironmentRelayPairingHandlers(
  {
    getUserDataPath,
    invalidateTransport
  }: {
    getUserDataPath: () => string
    invalidateTransport: (environmentId: string) => Promise<void> | void
  },
  ipc: IpcHandleRegistrar = ipcMain
): void {
  const attempts = new RelayPairingAttempts({
    open: (connection, inviteToken) => openRelayPairingLink(connection, inviteToken),
    save: async (args) => {
      const result = await saveVerifiedRelayPairing(getUserDataPath(), args)
      if (result.ok) {
        clearRuntimeEnvironmentManualDisconnect(result.environment.id)
        await publishVerifiedPairing(
          getUserDataPath(),
          result,
          result.updatedExisting ? { invalidateTransport } : null
        )
      }
      return result
    }
  })
  ipc.handle(RELAY_PAIRING_CHANNELS.available, () => runtimeRelayPairingTestSwitchOn())
  ipc.handle(
    RELAY_PAIRING_CHANNELS.start,
    (_event, args: { name: string; pairingCode: string }): Promise<RelayPairingResult> =>
      startRelayPairingFromAccessLink(attempts, args)
  )
  // Each channel checks the Relay test switch as start does. Off, an attempt is dropped and fails:
  // its ticket never outlives the switch.
  ipc.handle(
    RELAY_PAIRING_CHANNELS.submitCode,
    async (_event, args: { attemptId: string; code: string }): Promise<RelayPairingResult> => {
      if (!runtimeRelayPairingTestSwitchOn()) {
        attempts.cancel(args.attemptId)
        return relayPairingOff()
      }
      return await attempts.submitCode(args)
    }
  )
  ipc.handle(RELAY_PAIRING_CHANNELS.cancel, (_event, args: { attemptId: string }) => {
    // Off or on, a cancel drops the attempt: dropping a ticket is always safe.
    attempts.cancel(args.attemptId)
  })
  ipc.handle(
    RELAY_PAIRING_CHANNELS.verifySaved,
    async (
      _event,
      args: { selector: string; code: string }
    ): Promise<SavedRelaySecondFactorResult> =>
      runtimeRelayPairingTestSwitchOn()
        ? await verifySavedRelaySecondFactor(getUserDataPath(), args)
        : { ok: false, state: 'failed', message: RELAY_PAIRING_OFF_MESSAGE }
  )
}

const RELAY_PAIRING_OFF_MESSAGE = 'Connections over Relay are turned off.'

function relayPairingOff(): RelayPairingResult {
  return { ok: false, kind: 'access-link-invalid', message: RELAY_PAIRING_OFF_MESSAGE }
}
