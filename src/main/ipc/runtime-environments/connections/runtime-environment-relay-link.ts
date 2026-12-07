import { randomBytes, randomUUID } from 'node:crypto'
import {
  clearRemoteRuntimeOneLink,
  setRemoteRuntimeOneLink
} from '../../../../shared/remote-runtime/control/remote-runtime-one-link'
import type { RemoteRuntimeSharedControlConnectionOptions } from '../../../../shared/remote-runtime/control/remote-runtime-shared-control-types'
import { getSecretStore, hasSecretStore } from '../../../../shared/secure-storage/secret-store'
import {
  getAppEnvironment,
  hasAppEnvironment
} from '../../../../shared/app-lifecycle/app-environment'
import {
  afterRelayLinksLoad,
  persistedRelayLinkStore
} from './runtime-environment-relay-link-record'
import { assertRelayCredentialStorable } from '../../../runtime/rpc/server/pairing/second-factor/linux-keyring'
import { remoteRuntimeOneLinkAllowed } from './runtime-environment-one-link'
import { onTeamCapabilitiesInvalidated } from '../../../orca-profiles/cloud-auth/active-team-capabilities'
import type { AuthenticatedRuntimeChannelOpener } from '../../../../shared/remote-runtime/control/remote-runtime-authenticated-channel'
import { sharedHostKey } from '../../../../shared/remote-runtime/pairing/shared-host-keys'
import {
  relayRuntimeChannelOpener,
  runtimeRelayLinkEntry,
  type RuntimeRelayCredentialStore
} from '../../../../shared/remote-runtime/control/remote-runtime-relay-authenticated-channel'
import { RelayRuntimeDialMemory } from '../../../../shared/remote-runtime/control/remote-runtime-relay-dial-memory'
import type { PairedRuntimeConnection } from '../../../../shared/remote-runtime/pairing/paired-runtime-connection'
import { isRuntimeRelayEndpoint } from '../../../../shared/remote-runtime/pairing/runtime-relay-endpoint'
import type { RemoteRuntimeSharedControlConnection } from '../../../../shared/remote-runtime/control/remote-runtime-shared-control-connection'
import {
  holdOnSecondFactor,
  releaseSecondFactorHold
} from './runtime-environment-second-factor-hold'
import { RemoteRuntimeClientError } from '../../../../shared/remote-runtime/remote-runtime-client-error'
import type { SharedHostLinkEntry } from '../../../../shared/remote-runtime/relay/client/shared-host-relay-link'
import { NODE_RELAY_CLIENT_PLATFORM } from '../../../../shared/remote-runtime/relay/client/node/node-relay-client-platform'
import { pairedRuntimeConnectionIdentity } from '../../../../shared/remote-runtime/pairing/paired-runtime-connection'

// A pairing attempt's entry until its server is saved; a saved server's lives sealed on disk.
const entries = new Map<string, SharedHostLinkEntry>()
// Mirrors the saved servers' sealed records on disk (runtime-environment-relay-link-record.ts).
const persistedEntries = new Map<string, SharedHostLinkEntry>()
// Each Relay host's dial memory, so an explicit Connect or a wake can lift its offline hold.
const dialMemories = new Map<string, RelayRuntimeDialMemory>()
// The same, for each Relay host's relayed-WSL-host socket (relayed-wsl-host-connection.ts).
const relayedDialMemories = new Map<string, RelayRuntimeDialMemory>()
// A pairing attempt waiting for its host's pushed resume credential (openRelayPairingLink).
const resumeKept = new Map<string, () => void>()
// Relay channels open now, each with its one-link decision and a cut that ends it as a drop.
const liveRelayChannels = new Set<{ allowed: () => boolean; cut: () => void }>()

/**
 * How a control connection reaches a host paired over Relay: its Relay link, the only way there.
 * Whether one link is allowed is read on every dial, so Orca Cloud turning it on or off (or the
 * account's session loading after startup) applies to the next dial. Null for any other host.
 */
export function relayControlChannelOpener(
  connection: PairedRuntimeConnection,
  allowed: () => boolean,
  // Across this connection's dials: its 4404 hold and streak, the cell the director last named.
  memory = new RelayRuntimeDialMemory(),
  // Tests reach a stand-in cell; the app dials the real one.
  platform = NODE_RELAY_CLIENT_PLATFORM,
  // A shared agent's host keeps its Relay credentials with its share; a test pairing, here.
  sharedHostRelay?: RuntimeRelayCredentialStore,
  // A saved server's: its entry is sealed on disk with its record (R16-14). None while pairing.
  environmentId?: string
): ((clientCapabilities: readonly string[]) => AuthenticatedRuntimeChannelOpener) | null {
  if (!isRuntimeRelayEndpoint(connection.endpoint)) {
    return null
  }
  // A saved server's credential is on disk: its dials wait for the file's first read.
  const savedIn =
    !sharedHostRelay &&
    connection.credential.kind === 'token' &&
    environmentId !== undefined &&
    hasAppEnvironment()
      ? getAppEnvironment().getPath('userData')
      : null
  const store = sharedHostRelay ?? relayCredentialStore(connection, environmentId, savedIn)
  return (clientCapabilities) => {
    const opener = relayRuntimeChannelOpener(connection, {
      platform,
      store,
      clientCapabilities,
      randomBytes: (length) => new Uint8Array(randomBytes(length)),
      newId: randomUUID,
      // A share installs its own credential; a relay-paired desktop's host pushes it (D4).
      credentialKeeper: sharedHostRelay ? 'client' : 'host',
      memory
    })
    const relay = savedIn === null ? opener : afterRelayLinksLoad(savedIn, opener)
    return (events) => {
      if (!allowed()) {
        return { ok: false, error: relayOneLinkOffError() }
      }
      const live = { allowed, cut: () => {} }
      const opened = relay({
        ...events,
        onClosed: (...closed) => {
          liveRelayChannels.delete(live)
          events.onClosed(...closed)
        }
      })
      if (!opened.ok) {
        return opened
      }
      const { channel } = opened
      const close = (): void => {
        liveRelayChannels.delete(live)
        channel.close()
      }
      live.cut = () => {
        close()
        events.onClosed(relayOneLinkOffError(), 'socket_close')
      }
      liveRelayChannels.add(live)
      return { ok: true, channel: { ...channel, close } }
    }
  }
}

/** A control connection's one-link options for its host (runtime-environment-one-link.ts). */
export function controlLinkOptions(
  environmentId: string,
  connection: PairedRuntimeConnection,
  // Tests reach a stand-in cell; the app dials the real one.
  platform = NODE_RELAY_CLIENT_PLATFORM
): Pick<RemoteRuntimeSharedControlConnectionOptions, 'binaryChannels' | 'openChannel'> {
  const memory = new RelayRuntimeDialMemory()
  const openChannel = relayControlChannelOpener(
    connection,
    () => remoteRuntimeOneLinkAllowed(environmentId, connection),
    memory,
    platform,
    sharedHostKey(environmentId)?.relay,
    environmentId
  )
  if (openChannel) {
    dialMemories.set(environmentId, memory)
    // Its link is all a Relay host has, so it always carries channels; the opener decides per dial.
    // A second-factor close holds it until the owner's code passes (R16-13).
    return { binaryChannels: true, openChannel: holdOnSecondFactor(environmentId, openChannel) }
  }
  return { binaryChannels: remoteRuntimeOneLinkAllowed(environmentId, connection) }
}

/**
 * A host reached over Relay has no other way there: everything rides its link from the start, and
 * when one link is off, callers hear that from the link instead of dialing an address it lacks.
 */
export function claimRelayOneLink(
  environmentId: string,
  connection: PairedRuntimeConnection,
  control: RemoteRuntimeSharedControlConnection
): void {
  if (isRuntimeRelayEndpoint(connection.endpoint)) {
    setRemoteRuntimeOneLink(environmentId, connection, () => control)
  }
}

/**
 * Orca Cloud turning one link off cuts live Relay links now, not only at their next dial. Each
 * control connection stays its host's link, so a stream reopening on it hears one link is off.
 */
export function cutRelayLinksTurnedOff(): void {
  for (const live of liveRelayChannels) {
    if (!live.allowed()) {
      live.cut()
    }
  }
}
onTeamCapabilitiesInvalidated(cutRelayLinksTurnedOff)

/** Where a Relay host's credentials live: a share's with its share, a saved server's sealed on
 *  disk (R16-14), a pairing attempt's in memory until its server is saved. */
function relayCredentialStore(
  connection: PairedRuntimeConnection,
  environmentId: string | undefined,
  savedIn: string | null
): RuntimeRelayCredentialStore {
  // A host signed in to by key is a share's: once the share is gone, nothing is left to dial.
  if (connection.credential.kind === 'device-key') {
    return { entry: () => undefined, save: () => {} }
  }
  const key = pairedRuntimeConnectionIdentity(connection)
  if (environmentId !== undefined && savedIn !== null) {
    return persistedRelayLinkStore({
      userDataPath: () => savedIn,
      environmentId,
      identity: key,
      cache: persistedEntries,
      staged: () => entries.get(key),
      rebuild: (persisted) => runtimeRelayLinkEntry(connection, persisted) ?? undefined,
      assertStorable: assertRelayStorable,
      // Saved now: the pairing's in-memory copy goes.
      onSaved: () => void entries.delete(key)
    })
  }
  return {
    entry: () => entries.get(key) ?? runtimeRelayLinkEntry(connection) ?? undefined,
    save: (entry) => {
      if (entry.resume || entry.pendingResume) {
        assertRelayStorable()
      }
      entries.set(key, entry)
      if (entry.resume) {
        resumeKept.get(key)?.()
      }
    }
  }
}

function assertRelayStorable(): void {
  assertRelayCredentialStorable({
    platform: process.platform,
    readBackend: () =>
      hasSecretStore() ? (getSecretStore().selectedStorageBackend?.() ?? null) : null
  })
}

function relayOneLinkOffError(): RemoteRuntimeClientError {
  return new RemoteRuntimeClientError(
    'relay_one_link_off',
    'Connections to this server over Relay are turned off.'
  )
}

/** Explicit Connect (one host) or the OS or network coming back (all): dial now, not after a hold. */
export function clearRelayDialHolds(environmentId?: string): void {
  // A machine's relayed-WSL-host socket dials on a memory of its own; a Connect lifts its hold too.
  for (const [id, memory] of [...dialMemories, ...relayedDialMemories]) {
    if (environmentId === undefined || id === environmentId) {
      memory.clearHold()
    }
  }
}

/** A host's control connection closed: it stops being the host's one link, and its dial memory goes. */
export function releaseRemoteRuntimeOneLink(environmentId: string): void {
  clearRemoteRuntimeOneLink(environmentId)
  releaseSecondFactorHold(environmentId)
  dialMemories.delete(environmentId)
  // Its relayed WSL hosts' socket goes with the machine's own control connection.
  relayedDialMemories.delete(environmentId)
  releaseListeners.forEach((listener) => listener(environmentId))
}

const releaseListeners = new Set<(environmentId: string) => void>()

/** Hears each host whose control connection closed (relayed-wsl-host-connection.ts). */
export function onRemoteRuntimeOneLinkReleased(listener: (environmentId: string) => void): void {
  releaseListeners.add(listener)
}

/** How a paired machine's relayed-host socket dials: its Relay link for a Relay pairing (with a dial
 *  memory of its own), else directly; always with binary channels, which relayed streams ride. */
export function relayedHostLinkOptions(
  environmentId: string,
  connection: PairedRuntimeConnection,
  platform = NODE_RELAY_CLIENT_PLATFORM
): Pick<RemoteRuntimeSharedControlConnectionOptions, 'binaryChannels' | 'openChannel'> {
  const memory = new RelayRuntimeDialMemory()
  const openChannel = relayControlChannelOpener(
    connection,
    () => remoteRuntimeOneLinkAllowed(environmentId, connection),
    memory,
    platform,
    sharedHostKey(environmentId)?.relay,
    environmentId
  )
  if (openChannel) {
    relayedDialMemories.set(environmentId, memory)
  }
  return { binaryChannels: true, ...(openChannel ? { openChannel } : {}) }
}

/** The test pairings' Relay entries, for a relay link's pairing attempt and a saved server's code
 *  (runtime-environment-relay-pairing-link.ts). */
export const relayLinkEntries = {
  get: (key: string): SharedHostLinkEntry | undefined => entries.get(key),
  set: (key: string, entry: SharedHostLinkEntry): void => void entries.set(key, entry),
  delete: (key: string): void => void entries.delete(key),
  /** Runs `kept` when the host's pushed resume credential is saved under `key`; returns a cancel. */
  onResumeKept: (key: string, kept: () => void): (() => void) => {
    resumeKept.set(key, kept)
    return () => resumeKept.delete(key)
  }
}
