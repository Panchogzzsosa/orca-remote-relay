import { join } from 'node:path'
import { guardedSafeStorage } from '../../host/safe-storage-availability'
import { registerSecondFactorEnrollmentHandlers } from '../../ipc/runtime-environments/connectivity/second-factor-enrollment-handlers'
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

/** R9-1, R10-1, R15-11: attaches the encrypted store, loads the slot from disk (awaited), and
 *  registers the owner's enrollment IPC. A failed load leaves the slot null: default deny. */
export async function startSecondFactorEnrollment(userDataPath: string): Promise<void> {
  const store = new SecondFactorEnrollmentStore({
    filePath: join(userDataPath, ENROLLMENT_FILE_NAME),
    encrypt: (plain) => guardedSafeStorage.encryptString(plain),
    decrypt: (cipher) => guardedSafeStorage.decryptString(cipher)
  })
  secondFactorEnrollment.attachStore(store)
  const loaded = secondFactorEnrollment.loadFromDisk()
  registerSecondFactorEnrollmentHandlers(
    new SecondFactorEnrollment({
      slot: secondFactorEnrollment,
      connections: relayConnections,
      isSecureStorageAvailable
    }),
    loaded
  )
  await loaded
}
