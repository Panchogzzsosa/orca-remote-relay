import { RemoteRuntimeSharedControlConnection } from '../../../../shared/remote-runtime/control/remote-runtime-shared-control-connection'
import { RelayRuntimeDialMemory } from '../../../../shared/remote-runtime/control/remote-runtime-relay-dial-memory'
import {
  pairedRuntimeConnectionIdentity,
  type PairedRuntimeConnection
} from '../../../../shared/remote-runtime/pairing/paired-runtime-connection'
import { parseRuntimeRelayEndpoint } from '../../../../shared/remote-runtime/pairing/runtime-relay-endpoint'
import { NODE_RELAY_CLIENT_PLATFORM } from '../../../../shared/remote-runtime/relay/client/node/node-relay-client-platform'
import type { RelayPairingLink } from '../pairing/runtime-environment-relay-pairing'
import { relayControlChannelOpener, relayLinkEntries } from './runtime-environment-relay-link'
import { remoteRuntimeOneLinkAllowed } from './runtime-environment-one-link'

// How long a verified pairing waits for its host's pushed resume credential before handing over.
const RESUME_HANDOVER_WAIT_MS = 5_000

function relayControlConnection(
  connection: PairedRuntimeConnection,
  allowedFor: string,
  platform: typeof NODE_RELAY_CLIENT_PLATFORM,
  // A saved server's id, so the dial reads its sealed credential (R16-14); none while pairing.
  environmentId?: string
): RemoteRuntimeSharedControlConnection | null {
  const openChannel = relayControlChannelOpener(
    connection,
    () => remoteRuntimeOneLinkAllowed(allowedFor, connection),
    new RelayRuntimeDialMemory(),
    platform,
    undefined,
    environmentId
  )
  return openChannel
    ? new RemoteRuntimeSharedControlConnection(connection, {
        binaryChannels: true,
        appHeartbeat: {},
        openChannel
      })
    : null
}

/**
 * A relay access link's pairing attempt: a control connection on the link's invite, under the
 * ticket. After the exchange it hands the Relay credential the host pushed to the new token.
 */
export function openRelayPairingLink(
  connection: PairedRuntimeConnection,
  inviteToken: string,
  platform = NODE_RELAY_CLIENT_PLATFORM
): RelayPairingLink {
  const key = pairedRuntimeConnectionIdentity(connection)
  const reach = parseRuntimeRelayEndpoint(connection.endpoint)
  if (reach) {
    // The link names no device id (a runtime dial never reads it) and no expiry (the cell's).
    relayLinkEntries.set(key, {
      offer: {
        relay: {
          cellUrl: reach.cellUrl,
          relayHostId: reach.relayHostId,
          inviteToken,
          inviteExpiresAt: null
        },
        hostPublicKeyB64: connection.hostPublicKeyB64,
        deviceId: ''
      }
    })
  }
  const control =
    relayControlConnection(connection, 'relay-pairing', platform) ??
    new RemoteRuntimeSharedControlConnection(connection, { binaryChannels: true })
  // The identity the resume credential was handed to: it outlives the attempt's close, even when
  // a refused exchange kept the ticket's own identity (R16-17).
  let handedTo: string | null = null
  const close = (): void => {
    control.close()
    if (handedTo !== key) {
      relayLinkEntries.delete(key)
    }
  }
  return {
    link: control,
    handOver: async (exchanged) => {
      await waitForPushedResume(key)
      const resume = relayLinkEntries.get(key)?.resume
      close()
      if (!resume) {
        return false
      }
      handedTo = pairedRuntimeConnectionIdentity(exchanged)
      // Only the resume credential moves: the spent invite is never saved (fix round 4, item 5).
      relayLinkEntries.set(handedTo, { resume })
      return true
    },
    discardHandOver: () => {
      if (handedTo !== null) {
        relayLinkEntries.delete(handedTo)
        handedTo = null
      }
    },
    close
  }
}

async function waitForPushedResume(key: string): Promise<void> {
  if (relayLinkEntries.get(key)?.resume) {
    return
  }
  await new Promise<void>((resolve) => {
    const done = (): void => {
      clearTimeout(timer)
      cancel()
      resolve()
    }
    const timer = setTimeout(done, RESUME_HANDOVER_WAIT_MS)
    const cancel = relayLinkEntries.onResumeKept(key, done)
  })
}

/** A fresh Relay dial for a saved server's code, on its saved token and resume credential; it
 *  bypasses the server's second-factor hold, which only its own link keeps (R16-13). */
export function openSavedRelayVerifyLink(
  environmentId: string,
  connection: PairedRuntimeConnection,
  platform = NODE_RELAY_CLIENT_PLATFORM
): RemoteRuntimeSharedControlConnection | null {
  return relayControlConnection(connection, environmentId, platform, environmentId)
}
