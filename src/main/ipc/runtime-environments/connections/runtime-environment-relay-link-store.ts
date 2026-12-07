import {
  getAppEnvironment,
  hasAppEnvironment
} from '../../../../shared/app-lifecycle/app-environment'
import type { RuntimeRelayCredentialStore } from '../../../../shared/remote-runtime/control/remote-runtime-relay-authenticated-channel'
import type { SharedHostLinkEntry } from '../../../../shared/remote-runtime/relay/client/shared-host-relay-link'
import {
  forgetRelayLinkRecord,
  readRelayLinkRecord,
  writeRelayLinkRecord
} from './runtime-environment-relay-link-record'

/** Where saved servers' relay records live: the one folder the dial, removal and re-pairing all
 *  use, so they never diverge. Null before the app environment is set. */
export function savedRelayLinksFolder(): string | null {
  return hasAppEnvironment() ? getAppEnvironment().getPath('userData') : null
}

// Mirrors the saved servers' sealed records on disk, by environment id and pairing.
const savedEntries = new Map<string, SharedHostLinkEntry>()

/**
 * A saved server's relay record goes, from disk and from memory: when it is removed (no
 * `keepIdentity`), or when a new pairing replaced it (all but `keepIdentity`'s).
 */
export function forgetSavedRelayLink(
  userDataPath: string,
  environmentId: string,
  keepIdentity?: string
): Promise<void> {
  for (const key of savedEntries.keys()) {
    if (key.startsWith(`${environmentId}\n`) && key !== `${environmentId}\n${keepIdentity}`) {
      savedEntries.delete(key)
    }
  }
  return forgetRelayLinkRecord(userDataPath, environmentId, keepIdentity)
}

/**
 * A saved server's Relay credential store: the sealed record on disk is the truth, and `cache` only
 * mirrors what was last read from or written to it. A pairing's handed-over entry (`staged`) is
 * written to disk the first time its server reads it, so it survives a restart.
 */
export function persistedRelayLinkStore(args: {
  userDataPath: () => string
  environmentId: string
  identity: string
  cache?: Map<string, SharedHostLinkEntry>
  staged: () => SharedHostLinkEntry | undefined
  rebuild: (persisted: SharedHostLinkEntry | undefined) => SharedHostLinkEntry | undefined
  assertStorable: () => void
  onSaved?: (entry: SharedHostLinkEntry) => void
}): RuntimeRelayCredentialStore {
  const cache = args.cache ?? savedEntries
  const cacheKey = `${args.environmentId}\n${args.identity}`
  const save = (entry: SharedHostLinkEntry): void => {
    if (entry.resume || entry.pendingResume) {
      args.assertStorable()
    }
    writeRelayLinkRecord(args.userDataPath(), args.environmentId, args.identity, entry)
    cache.set(cacheKey, entry)
    args.onSaved?.(entry)
  }
  return {
    entry: () => {
      const cached = cache.get(cacheKey)
      if (cached) {
        return cached
      }
      const persisted = readRelayLinkRecord(args.userDataPath(), args.environmentId, args.identity)
      if (persisted) {
        cache.set(cacheKey, persisted)
        return args.rebuild(persisted)
      }
      const staged = args.staged()
      if (staged) {
        save(staged)
      }
      return args.rebuild(staged)
    },
    save
  }
}
