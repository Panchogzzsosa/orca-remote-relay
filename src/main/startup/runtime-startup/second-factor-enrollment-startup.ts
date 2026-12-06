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

/** R9-1, R10-1, R15-11: attach the guarded store, register IPC, await the load; failure stays null. */
export async function startSecondFactorEnrollment(
  userDataPath: string,
  // Wires the dependents (remote access) and returns the reset the IPC should run.
  startDependents: (
    enrollment: SecondFactorEnrollment,
    loaded: Promise<unknown>
  ) => { reset: () => ReturnType<SecondFactorEnrollment['reset']> }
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
  const { reset } = startDependents(enrollment, loaded)
  registerSecondFactorEnrollmentHandlers(
    {
      status: () => enrollment.status(),
      enroll: () => enrollment.enroll(),
      confirm: (code) => enrollment.confirm(code),
      reset
    },
    loaded
  )
  await loaded
}
