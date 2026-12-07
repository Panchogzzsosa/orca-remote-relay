import { ipcMain } from 'electron'
import type { IpcHandleRegistrar } from '../../lazy-ipc-handle-group'
import {
  RELAY_PAIRING_CHANNELS,
  type RelayPairingResult
} from '../../../../shared/remote-runtime/pairing/relay-pairing-contract'
import { runtimeRelayPairingTestSwitchOn } from '../../../../shared/remote-runtime/pairing/runtime-relay-endpoint'
import { openRelayPairingLink } from '../connections/runtime-environment-relay-link'
import { clearRuntimeEnvironmentManualDisconnect } from '../connectivity/runtime-environment-manual-disconnect'
import {
  saveVerifiedPairing,
  startRelayPairingFromAccessLink
} from './runtime-environment-pairing-verification'
import { RelayPairingAttempts } from './runtime-environment-relay-pairing'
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
    open: (connection) => openRelayPairingLink(connection),
    save: async (args) => {
      const result = await saveVerifiedPairing(getUserDataPath(), args)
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
  ipc.handle(
    RELAY_PAIRING_CHANNELS.submitCode,
    (_event, args: { attemptId: string; code: string }): Promise<RelayPairingResult> =>
      attempts.submitCode(args)
  )
  ipc.handle(RELAY_PAIRING_CHANNELS.cancel, (_event, args: { attemptId: string }) =>
    attempts.cancel(args.attemptId)
  )
}
