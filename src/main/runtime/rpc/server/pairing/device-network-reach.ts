import type { DeviceEntry } from './device-entry'

/**
 * Whether a paired device keeps this host's listener on every interface at start: one that has
 * connected over the network. A desktop paired by relay access link reaches the host only over
 * Relay, so it does not (Task 17 step 3), unless it has also been seen on a direct network
 * connection: `lastSourceClass` records its latest one, and Relay sightings never set it (R17-1).
 */
export function widensListenerAtStart(
  device: Pick<
    DeviceEntry,
    'lastSeenAt' | 'pairingReach' | 'scope' | 'relayBinding' | 'lastSourceClass'
  >
): boolean {
  const relayOnly =
    device.scope === 'runtime' &&
    device.relayBinding !== undefined &&
    (device.lastSourceClass === undefined || device.lastSourceClass === 'loopback')
  return device.lastSeenAt > 0 && device.pairingReach !== 'this-computer' && !relayOnly
}
