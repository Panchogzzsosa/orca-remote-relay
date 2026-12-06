import { join } from 'node:path'
import { guardedSafeStorage } from '../../host/safe-storage-availability'
import { registerSecondFactorEnrollmentHandlers } from '../../ipc/runtime-environments/connectivity/second-factor-enrollment-handlers'
import { registerRemoteAccessHandlers } from '../../ipc/runtime-environments/connectivity/remote-access-handlers'
import {
  RemoteAccessControl,
  type RemoteAccessControlDeps
} from '../../runtime/rpc/server/pairing/remote-access-control'
import type { OrcaRuntimeRpcServer } from '../../runtime/rpc/server/runtime-rpc'
import { runtimeRelayPairingTestSwitchOn } from '../../../shared/remote-runtime/pairing/runtime-relay-endpoint'
import { assertRelayCredentialStorable } from '../../runtime/rpc/server/pairing/second-factor/linux-keyring'
import { SecondFactorEnrollment } from '../../runtime/rpc/server/pairing/second-factor/second-factor-enrollment'
import { SecondFactorEnrollmentStore } from '../../runtime/rpc/server/pairing/second-factor/second-factor-enrollment-store'
import {
  relayConnections,
  secondFactorEnrollment
} from '../../runtime/rpc/server/pairing/second-factor/second-factor-verifier'

const ENROLLMENT_FILE_NAME = 'second-factor-enrollment.bin'

function isSecureStorageAvailable(): boolean {
  if (!guardedSafeStorage.isEncryptionAvailable()) {
    return false
  }
  try {
    // Why: Linux basic_text reports available but does not protect the seed.
    assertRelayCredentialStorable({
      platform: process.platform,
      readBackend: () => guardedSafeStorage.getSelectedStorageBackend()
    })
    return true
  } catch {
    return false
  }
}

/** R9-1, R10-1, R15-11: attach the guarded store, register IPC, await the load; failure stays null. */
export async function startSecondFactorEnrollment(
  userDataPath: string,
  remoteAccess: {
    runtimeRpc: OrcaRuntimeRpcServer
    settings: RemoteAccessControlDeps['settings']
    relayStatus: RemoteAccessControlDeps['relayStatus']
  }
): Promise<void> {
  const store = new SecondFactorEnrollmentStore({
    filePath: join(userDataPath, ENROLLMENT_FILE_NAME),
    encrypt: (plain) => guardedSafeStorage.encryptString(plain),
    decrypt: (cipher) => guardedSafeStorage.decryptString(cipher)
  })
  secondFactorEnrollment.attachStore(store)
  const loaded = secondFactorEnrollment.loadFromDisk()
  const enrollment = new SecondFactorEnrollment({
    slot: secondFactorEnrollment,
    connections: relayConnections,
    isSecureStorageAvailable
  })
  const { runtimeRpc } = remoteAccess
  const control = new RemoteAccessControl({
    enrollmentStatus: () => enrollment.status(),
    testSwitchOn: runtimeRelayPairingTestSwitchOn,
    relayStatus: remoteAccess.relayStatus,
    settings: remoteAccess.settings,
    grants: {
      list: () => runtimeRpc.getDeviceRegistry()?.listDevices({ fresh: true }) ?? [],
      revoke: (deviceId) => runtimeRpc.revokeRuntimeAccess(deviceId)
    }
  })
  // Set before the server starts, so no relay access link is minted while the flag is off.
  runtimeRpc.setRemoteAccessGate(() => control.mayMintAccessLink())
  registerSecondFactorEnrollmentHandlers(
    {
      status: () => enrollment.status(),
      enroll: () => enrollment.enroll(),
      confirm: (code) => enrollment.confirm(code),
      // R15b1-9: a reset also turns remote access off and revokes its relay grants.
      reset: () => control.resetEnrollment(() => enrollment.reset())
    },
    loaded
  )
  registerRemoteAccessHandlers(control, loaded)
  await loaded
}
