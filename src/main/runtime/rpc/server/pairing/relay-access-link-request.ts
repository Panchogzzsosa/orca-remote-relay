import { RUNTIME_PAIRING_OFFER_TTL_MS } from './pairing-offer-expiry'
import type { RuntimeRpcMobilePairing } from '../runtime-rpc-mobile-pairing'
import { pairingUnavailable, type PairingOfferUnavailable } from '../runtime-rpc-pairing-types'
import { requestRuntimePairingOffer, type PairingOfferServer } from './pairing-offer-requests'
import type { DefaultRouteInterfaceLookup } from './network/pairing-network-interfaces'

/**
 * Remote access's "Copy access link": a relay access link and nothing else. Relay needs no inbound
 * port, so the listener is never widened (Task 17 step 3); without a relay link there is no offer.
 */
export async function requestRelayAccessLink(
  server: PairingOfferServer & Pick<RuntimeRpcMobilePairing, 'withTestRelayInvite'>,
  lookup?: DefaultRouteInterfaceLookup
): Promise<
  | PairingOfferUnavailable
  | {
      available: true
      relayAccessLink: string
      pairingUrl: string
      deviceId: string
      expiresAt: number | null
    }
> {
  const direct = await requestRuntimePairingOffer(
    server,
    // Its direct endpoint is loopback, the only address an unwidened listener answers.
    { address: '127.0.0.1', offerTtlMs: RUNTIME_PAIRING_OFFER_TTL_MS, exposure: 'as-bound' },
    lookup
  )
  const offer = direct.available ? await server.withTestRelayInvite(direct) : direct
  if (!offer.available) {
    return offer
  }
  if (!('relayAccessLink' in offer) || !offer.relayAccessLink) {
    return pairingUnavailable('relay_mint_failed', 'Orca Relay is not available on this host.')
  }
  return {
    available: true,
    relayAccessLink: offer.relayAccessLink,
    pairingUrl: offer.pairingUrl,
    deviceId: offer.deviceId,
    expiresAt: offer.offerExpiresAt
  }
}
