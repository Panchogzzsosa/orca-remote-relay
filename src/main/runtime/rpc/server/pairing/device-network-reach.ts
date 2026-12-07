import type { DeviceEntry } from './device-entry'

/**
 * Whether a paired device keeps this host's listener on every interface at start: one that has
 * connected over the network. A desktop paired by relay access link reaches the host only over
 * Relay, so it never does (Task 17 step 3).
 */
export function widensListenerAtStart(
  device: Pick<DeviceEntry, 'lastSeenAt' | 'pairingReach' | 'scope' | 'relayBinding'>
): boolean {
  return (
    device.lastSeenAt > 0 &&
    device.pairingReach !== 'this-computer' &&
    !(device.scope === 'runtime' && device.relayBinding !== undefined)
  )
}
