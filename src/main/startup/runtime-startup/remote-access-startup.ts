import { registerRemoteAccessHandlers } from '../../ipc/runtime-environments/connectivity/remote-access-handlers'
import {
  RemoteAccessControl,
  type RemoteAccessControlDeps
} from '../../runtime/rpc/server/pairing/remote-access-control'
import type { SecondFactorEnrollment } from '../../runtime/rpc/server/pairing/second-factor/second-factor-enrollment'
import type { OrcaRuntimeRpcServer } from '../../runtime/rpc/server/runtime-rpc'
import type { SecondFactorResetResult } from '../../../shared/remote-runtime/pairing/second-factor-enrollment-contract'
import { runtimeRelayPairingTestSwitchOn } from '../../../shared/remote-runtime/pairing/runtime-relay-endpoint'

export type RemoteAccessStartupDeps = {
  runtimeRpc: OrcaRuntimeRpcServer
  settings: RemoteAccessControlDeps['settings']
  relayStatus: RemoteAccessControlDeps['relayStatus']
}

/** R15b1: gates the server's relay access link mint and registers remoteAccess:*; returns the enrollment reset to use. */
export function startRemoteAccess(
  enrollment: Pick<SecondFactorEnrollment, 'status' | 'reset'>,
  loaded: Promise<unknown>,
  deps: RemoteAccessStartupDeps
): { reset: () => Promise<SecondFactorResetResult> } {
  const { runtimeRpc } = deps
  const control = new RemoteAccessControl({
    enrollmentStatus: () => enrollment.status(),
    testSwitchOn: runtimeRelayPairingTestSwitchOn,
    relayStatus: deps.relayStatus,
    settings: deps.settings,
    grants: {
      list: () => runtimeRpc.getDeviceRegistry()?.listDevices({ fresh: true }) ?? [],
      revoke: (deviceId) => runtimeRpc.revokeRuntimeAccess(deviceId)
    }
  })
  // Set before the server starts, so no relay access link is minted while the flag is off.
  runtimeRpc.setRemoteAccessGate(() => control.mayMintAccessLink())
  registerRemoteAccessHandlers(control, loaded)
  // R15b1-9: a reset also turns remote access off and revokes its relay grants.
  return { reset: () => control.resetEnrollment(() => enrollment.reset()) }
}
