import { randomBytes } from 'node:crypto'
import { open, readFile, rename, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { z } from 'zod'
import { lazyZodSchema } from '../../../../shared/schema/lazy-zod-schema'
import type { SharedHostLinkEntry } from '../../../../shared/remote-runtime/relay/client/shared-host-relay-link'
import type { RuntimeRelayCredentialStore } from '../../../../shared/remote-runtime/control/remote-runtime-relay-authenticated-channel'
import {
  canSealRelayToken,
  isSealedRelayToken,
  openRelayToken,
  sealRelayToken
} from '../../../../shared/remote-runtime/pairing/relay-token-seal'
import { stringifyJsonWithinByteLimit } from '../../../../shared/json-stream/node-bounded-json-stringify'
import type {
  AuthenticatedRuntimeChannel,
  AuthenticatedRuntimeChannelOpener
} from '../../../../shared/remote-runtime/control/remote-runtime-authenticated-channel'

// Each relay-paired server's link entry (its resume credential and any pending resume), by
// environment id. Beside the store file, as the sidecar is: the store runs in a worker with no
// keyring, and shipped builds strip fields they do not know (R16-14).
const RELAY_LINKS_FILE = 'orca-environment-relay-links.json'
const MAX_RELAY_LINKS_FILE_BYTES = 256 * 1024

const relayReach = () => z.object({ cellUrl: z.string().min(1), relayHostId: z.string().min(1) })

const LinkEntrySchema = lazyZodSchema(() =>
  z.object({
    offer: z
      .object({
        relay: relayReach().extend({
          inviteToken: z.string().min(1),
          inviteExpiresAt: z.number().finite().nullable()
        }),
        hostPublicKeyB64: z.string().min(1),
        deviceId: z.string()
      })
      .optional(),
    refusedInvite: z.string().min(1).optional(),
    pendingResume: z
      .object({ token: z.string().min(1), hash: z.string().min(1), reqId: z.string().min(1) })
      .optional(),
    resume: z
      .object({
        token: z.string().min(1),
        hash: z.string().min(1),
        version: z.number().int(),
        relay: relayReach()
      })
      .optional()
  })
)

// Sealed whole: the pairing it belongs to rides inside, so a re-paired server never reads the old one.
const SealedRecordSchema = lazyZodSchema(() =>
  z.object({ identity: z.string().min(1), entry: LinkEntrySchema })
)

const RelayLinksFileSchema = lazyZodSchema(() =>
  z.object({
    version: z.literal(1),
    links: z.record(z.string().min(1), z.string().min(1))
  })
)

export function getRelayLinksPath(userDataPath: string): string {
  return join(userDataPath, RELAY_LINKS_FILE)
}

// The file as last read or written, per user data folder: read once, then written behind each save
// in order. A dial reads it only after it loaded (afterRelayLinksLoad).
type RelayLinksState = {
  links: Record<string, string>
  loaded: boolean
  load: Promise<void>
  writes: Promise<void>
}
const states = new Map<string, RelayLinksState>()

function relayLinksState(userDataPath: string): RelayLinksState {
  let state = states.get(userDataPath)
  if (!state) {
    const created: RelayLinksState = {
      links: {},
      loaded: false,
      load: Promise.resolve(),
      writes: Promise.resolve()
    }
    created.load = readRelayLinksFile(userDataPath).then((links) => {
      // A save before the load finished is newer than the file.
      created.links = { ...links, ...created.links }
      created.loaded = true
    })
    states.set(userDataPath, created)
    state = created
  }
  return state
}

async function readRelayLinksFile(userDataPath: string): Promise<Record<string, string>> {
  try {
    const text = await readFile(getRelayLinksPath(userDataPath))
    if (text.byteLength > MAX_RELAY_LINKS_FILE_BYTES) {
      return {}
    }
    const parsed = RelayLinksFileSchema.safeParse(JSON.parse(text.toString('utf8')))
    return parsed.success ? parsed.data.links : {}
  } catch {
    return {}
  }
}

// Owner-only and atomic, all off the thread. Its records are sealed, so Windows, which ignores the
// mode, still holds no readable credential.
async function writeOwnerOnlyFile(path: string, contents: string): Promise<void> {
  const staged = `${path}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
  try {
    const handle = await open(staged, 'wx', 0o600)
    try {
      await handle.writeFile(contents, 'utf8')
      await handle.chmod(0o600)
    } finally {
      await handle.close()
    }
    await rename(staged, path)
  } catch (error) {
    await rm(staged, { force: true })
    throw error
  }
}

/** Resolves once this folder's saved relay links are read; never rejects. */
export function loadRelayLinkRecords(userDataPath: string): Promise<void> {
  return relayLinksState(userDataPath).load
}

/** Resolves once every save so far is on disk. */
export function flushRelayLinkRecords(userDataPath: string): Promise<void> {
  const state = relayLinksState(userDataPath)
  return state.load.then(() => state.writes)
}

/** Forgets what was read and written, as a restart does; the file stays. Tests only. */
export function _forgetRelayLinkRecordsForTests(): void {
  states.clear()
}

/** The saved entry for this server's pairing, or none: absent, unreadable, or another pairing's. */
export function readRelayLinkRecord(
  userDataPath: string,
  environmentId: string,
  identity: string
): SharedHostLinkEntry | undefined {
  const { links } = relayLinksState(userDataPath)
  const sealed = Object.hasOwn(links, environmentId) ? links[environmentId] : undefined
  // Only a sealed record is read: plain text on disk is never trusted as a credential.
  if (!sealed || !isSealedRelayToken(sealed)) {
    return undefined
  }
  try {
    const record = SealedRecordSchema.safeParse(JSON.parse(openRelayToken(sealed)))
    return record.success && record.data.identity === identity ? record.data.entry : undefined
  } catch {
    return undefined
  }
}

/**
 * Saves (or, with no entry, removes) this server's link entry, sealed, then writes the file behind
 * it. Throws without a keyring when the entry carries a resume credential; an entry without one
 * stays in memory only then.
 */
export function writeRelayLinkRecord(
  userDataPath: string,
  environmentId: string,
  identity: string,
  entry: SharedHostLinkEntry | undefined
): void {
  const state = relayLinksState(userDataPath)
  const links = { ...state.links }
  if (entry && (entry.resume || entry.pendingResume || canSealRelayToken())) {
    Object.defineProperty(links, environmentId, {
      value: sealRelayToken(JSON.stringify({ identity, entry })),
      enumerable: true,
      writable: true,
      configurable: true
    })
  } else {
    delete links[environmentId]
  }
  state.links = links
  state.writes = state.writes
    .then(() => state.load)
    .then(() =>
      writeOwnerOnlyFile(
        getRelayLinksPath(userDataPath),
        stringifyJsonWithinByteLimit({ version: 1, links: state.links }, MAX_RELAY_LINKS_FILE_BYTES)
          .serialized
      )
    )
    .then(
      () => undefined,
      () => undefined
    )
}

/**
 * Opens through `open` once the saved relay links are read: a dial before then would find no
 * credential and stop retrying. Until then the channel is connecting.
 */
export function afterRelayLinksLoad(
  userDataPath: string,
  open: AuthenticatedRuntimeChannelOpener
): AuthenticatedRuntimeChannelOpener {
  return (events) => {
    const state = relayLinksState(userDataPath)
    if (state.loaded) {
      return open(events)
    }
    let inner: AuthenticatedRuntimeChannel | null = null
    let closed = false
    void state.load.then(() => {
      if (closed) {
        return
      }
      const opened = open(events)
      if (opened.ok) {
        inner = opened.channel
        return
      }
      closed = true
      events.onClosed(opened.error, 'socket_close')
    })
    return {
      ok: true,
      channel: {
        state: () => (closed ? 'closed' : (inner?.state() ?? 'connecting')),
        sendText: (plaintext) => inner?.sendText(plaintext) ?? false,
        sendBinary: (plaintext) => inner?.sendBinary(plaintext) ?? false,
        close: () => {
          closed = true
          inner?.close()
        }
      }
    }
  }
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
  cache: Map<string, SharedHostLinkEntry>
  staged: () => SharedHostLinkEntry | undefined
  rebuild: (persisted: SharedHostLinkEntry | undefined) => SharedHostLinkEntry | undefined
  assertStorable: () => void
  onSaved?: (entry: SharedHostLinkEntry) => void
}): RuntimeRelayCredentialStore {
  const cacheKey = `${args.environmentId}\n${args.identity}`
  const save = (entry: SharedHostLinkEntry): void => {
    if (entry.resume || entry.pendingResume) {
      args.assertStorable()
    }
    writeRelayLinkRecord(args.userDataPath(), args.environmentId, args.identity, entry)
    args.cache.set(cacheKey, entry)
    args.onSaved?.(entry)
  }
  return {
    entry: () => {
      const cached = args.cache.get(cacheKey)
      if (cached) {
        return cached
      }
      const persisted = readRelayLinkRecord(args.userDataPath(), args.environmentId, args.identity)
      if (persisted) {
        args.cache.set(cacheKey, persisted)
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
