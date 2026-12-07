import {
  encodePairingOffer,
  parsePairingCode
} from '../../../../shared/remote-runtime/pairing/pairing'
import { sealRelayToken } from '../../../../shared/remote-runtime/pairing/relay-token-seal'
import {
  isRuntimeRelayEndpoint,
  withSealedRelayInvite
} from '../../../../shared/remote-runtime/pairing/runtime-relay-endpoint'

/**
 * A pairing code about to be saved, its token sealed when it reaches its server over Relay: every
 * saved relay token and invite is sealed (R16-12, R16-16). Throws without a keyring, so nothing is saved then. Any
 * other code passes through unchanged.
 */
export function sealedRelayPairingCode(pairingCode: string): string {
  const offer = parsePairingCode(pairingCode)
  if (!offer || !isRuntimeRelayEndpoint(offer.endpoint)) {
    return pairingCode
  }
  return encodePairingOffer({
    ...offer,
    // Its invite is a bearer too: sealed the same way, so no plaintext invite reaches disk (R16-16).
    endpoint: withSealedRelayInvite(offer.endpoint, sealRelayToken),
    deviceToken: sealRelayToken(offer.deviceToken)
  })
}
