import type { VerifyAndAddRuntimeEnvironmentResult } from '../../../../shared/remote-runtime/pairing/remote-pairing-verification'
import { withRuntimeEnvironmentStatusOwner } from '../connections/runtime-environment-request-connections'
import { clearRuntimeEnvironmentManualDisconnect } from '../connectivity/runtime-environment-manual-disconnect'
import {
  forgetSavedRelayLink,
  savedRelayLinksFolder
} from '../connections/runtime-environment-relay-link-store'
import { resolveEnvironment } from '../../../../shared/remote-runtime/host-store/runtime-environment-store'
import { getPreferredPairedRuntimeConnection } from '../../../../shared/remote-runtime/host-catalog/runtime-environments'
import { pairedRuntimeConnectionIdentity } from '../../../../shared/remote-runtime/pairing/paired-runtime-connection'

type VerifiedPairing = Extract<VerifyAndAddRuntimeEnvironmentResult, { ok: true }>

/** Retire replaced owners before publishing verified status; reject overlapping saves by pairing revision. */
export async function publishVerifiedPairing(
  userDataPath: string,
  result: VerifiedPairing,
  replaced: { invalidateTransport: (environmentId: string) => Promise<void> | void } | null
): Promise<void> {
  const environmentId = result.environment.id
  // Clear manual disconnect first so invalidation can create a fresh status owner.
  clearRuntimeEnvironmentManualDisconnect(environmentId)
  await replaced?.invalidateTransport(environmentId)
  const relayLinksIn = savedRelayLinksFolder()
  if (replaced && relayLinksIn !== null) {
    // The old pairing's sealed relay record goes with it; only the new pairing's may stay.
    await forgetSavedRelayLink(
      relayLinksIn,
      environmentId,
      await savedIdentity(userDataPath, environmentId)
    )
  }
  await withRuntimeEnvironmentStatusOwner(userDataPath, environmentId, (environment, owner) => {
    if (environment.pairingRevision !== result.environment.pairingRevision) {
      return
    }
    owner.acceptVerified({
      id: 'status.get',
      ok: true,
      result: result.runtimeStatus,
      _meta: { runtimeId: result.runtimeStatus.runtimeId }
    })
  }).catch(() => {
    /* A removed or unreadable registry delays status until the next probe. */
  })
}

// The saved pairing's identity, or none when it cannot be read: then no relay record is kept.
async function savedIdentity(
  userDataPath: string,
  environmentId: string
): Promise<string | undefined> {
  try {
    const environment = await resolveEnvironment(userDataPath, environmentId)
    return pairedRuntimeConnectionIdentity(getPreferredPairedRuntimeConnection(environment))
  } catch {
    return undefined
  }
}
