import {
  encodePairingOffer,
  parsePairingCode
} from '../../../../../shared/remote-runtime/pairing/pairing'
import {
  RUNTIME_RELAY_OFFER_VERSION,
  type PairingOffer
} from '../../../../../shared/remote-runtime/pairing/mobile-relay-pairing-offer'
import { relayAccessLinkFromOffer } from '../../../../../shared/remote-runtime/pairing/remote-pairing-address'
import { runtimeRelayPairingTestSwitchOn } from '../../../../../shared/remote-runtime/pairing/runtime-relay-endpoint'
import type { RelayDeviceBinding } from '../../../mobile-cloud-relay/pairing/relay-revoke-outbox'
import {
  pairingUnavailable,
  type MobileRelayPairingProvider,
  type PairingOfferUnavailable
} from '../runtime-rpc-pairing-types'

/**
 * Test-only, dev builds (runtime-relay-endpoint.ts): adds a Relay invite to a paired-desktop offer,
 * as a phone offer carries one, binds the device to it, and adds the matching relay access link.
 * With the switch off or remote access off (R15b1-3), the offer is returned as is.
 */
export async function withTestRelayInvite<T extends { pairingUrl: string; deviceId: string }>(
  offer: T,
  host: {
    provider: () => Promise<MobileRelayPairingProvider | null>
    bind: (deviceId: string, binding: RelayDeviceBinding) => Promise<boolean>
    retain: (deviceId: string, binding: RelayDeviceBinding) => void
    remoteAccessEnabled: () => boolean
  }
): Promise<(T & { relayAccessLink?: string }) | PairingOfferUnavailable> {
  if (!runtimeRelayPairingTestSwitchOn() || !host.remoteAccessEnabled()) {
    return offer
  }
  const provider = await host.provider()
  const direct = parsePairingCode(offer.pairingUrl)
  if (!provider || direct?.scope !== 'runtime') {
    return pairingUnavailable('relay_mint_failed', 'Orca Relay is not available on this host.')
  }
  let minted: Awaited<ReturnType<MobileRelayPairingProvider['createPairingRelay']>>
  try {
    minted = await provider.createPairingRelay(offer.deviceId)
  } catch {
    return pairingUnavailable('relay_mint_failed', 'Could not create a Relay invite.')
  }
  const { relay, binding } = minted
  // Turned off during the mint: its revoke pass may already have run, so never store this binding.
  if (!host.remoteAccessEnabled()) {
    host.retain(offer.deviceId, binding)
    return pairingUnavailable('relay_mint_failed', 'Remote access was turned off.')
  }
  if (!(await host.bind(offer.deviceId, binding))) {
    host.retain(offer.deviceId, binding)
    return pairingUnavailable('relay_mint_failed', 'Could not store the Relay binding.')
  }
  // Version 3 is the only offer that carries Relay at runtime scope; a scopeless one reads as mobile.
  const runtimeOffer: PairingOffer = {
    ...direct,
    v: RUNTIME_RELAY_OFFER_VERSION,
    scope: 'runtime',
    relay
  }
  return {
    ...offer,
    pairingUrl: encodePairingOffer(runtimeOffer),
    relayAccessLink: relayAccessLinkFromOffer(runtimeOffer)
  }
}
