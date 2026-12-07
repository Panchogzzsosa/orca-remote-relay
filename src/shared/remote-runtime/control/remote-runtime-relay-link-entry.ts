import type { PairedRuntimeConnection } from '../pairing/paired-runtime-connection'
import { isSealedRelayToken, openRelayToken } from '../pairing/relay-token-seal'
import {
  parseRuntimeRelayEndpoint,
  type RuntimeRelayReach
} from '../pairing/runtime-relay-endpoint'
import type { SharedHostLinkEntry } from '../relay/client/shared-host-relay-link'

/** A test-paired runtime's link entry: its persisted record (resume credential and any pending
 *  resume) when it has one, else the Relay reach its endpoint names, with its first invite (R16-14). */
export function runtimeRelayLinkEntry(
  connection: PairedRuntimeConnection,
  persisted?: SharedHostLinkEntry
): SharedHostLinkEntry | null {
  if (persisted) {
    return persisted
  }
  const reach = parseRuntimeRelayEndpoint(connection.endpoint)
  const inviteToken = reach && relayReachInvite(reach)
  if (!reach || !inviteToken || reach.inviteExpiresAt === undefined || !connection.pairedDeviceId) {
    return null
  }
  return {
    offer: {
      relay: {
        cellUrl: reach.cellUrl,
        relayHostId: reach.relayHostId,
        inviteToken,
        inviteExpiresAt: reach.inviteExpiresAt
      },
      hostPublicKeyB64: connection.hostPublicKeyB64,
      deviceId: connection.pairedDeviceId
    }
  }
}

// The only reader of a saved endpoint's invite: a sealed one opens here, through openRelayToken
// (R16-16); one the keyring cannot open is no invite.
function relayReachInvite(reach: RuntimeRelayReach): string | undefined {
  if (reach.inviteToken) {
    return reach.inviteToken
  }
  if (!reach.sealedInviteToken || !isSealedRelayToken(reach.sealedInviteToken)) {
    return undefined
  }
  try {
    return openRelayToken(reach.sealedInviteToken)
  } catch {
    return undefined
  }
}
