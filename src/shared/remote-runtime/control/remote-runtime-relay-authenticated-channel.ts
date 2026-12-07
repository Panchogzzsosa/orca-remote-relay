import type { PairedRuntimeConnection } from '../pairing/paired-runtime-connection'
import { parseRuntimeRelayEndpoint } from '../pairing/runtime-relay-endpoint'
import { RemoteRuntimeClientError } from '../remote-runtime-client-error'
import { secondFactorClosedError, secondFactorCloseReason } from '../pairing/second-factor-close'
import type { RelayClientPlatform } from '../relay/client/relay-client-platform'
import { PairedE2EEAuthenticationError } from '../relay/client/paired-e2ee-v2-physical-channel'
import { RelayE2eeLink, RelayOuterError } from '../relay/client/relay-e2ee-link'
import type { SharedHostLinkEntry } from '../relay/client/shared-host-relay-link'
import {
  relayLinkCredential,
  withoutRefusedDial,
  type RelayRuntimeDial,
  type RuntimeRelayCredentialStore
} from './remote-runtime-relay-link-credential'
import { pairedRuntimeConnectionToken } from '../pairing/paired-runtime-connection'
import { RelayDialAbortedError } from '../relay/client/relay-director-fallback'
import type { resolveRelayEndpoint } from '../relay/client/relay-director-resolve'
import {
  dialRelayRuntimeLink,
  RelayRuntimeDialMemory,
  relayCredentialRefused
} from './remote-runtime-relay-dial-memory'
import type {
  AuthenticatedRuntimeChannelEvents,
  AuthenticatedRuntimeChannelOpener
} from './remote-runtime-authenticated-channel'

export type { RuntimeRelayCredentialStore }

/**
 * A Relay link to a paired runtime as an authenticated channel: the cell's relay-auth and hello,
 * then E2EE and token auth with the host. It pairs on the host's invite, keeps a resume credential
 * (pushed by the host for a relay-paired desktop, D4; installed by a share itself), then resumes; the
 * control connection above sees only the channel.
 */
export function relayRuntimeChannelOpener(
  connection: PairedRuntimeConnection,
  config: {
    platform: RelayClientPlatform
    store: RuntimeRelayCredentialStore
    clientCapabilities: readonly string[]
    randomBytes: (length: number) => Uint8Array
    newId: () => string
    credentialKeeper: 'host' | 'client'
    /** Kept by the host's control connection across dials; a fresh one per dial otherwise. */
    memory?: RelayRuntimeDialMemory
    /** The director lookup; tests reach a stand-in. */
    resolveRelay?: typeof resolveRelayEndpoint
  }
): AuthenticatedRuntimeChannelOpener {
  return (events) => {
    const entry = config.store.entry()
    const dial = entry ? credentialToDial(entry, Date.now()) : null
    if (!entry || !dial) {
      return { ok: false, error: credentialUnavailableError() }
    }
    return {
      ok: true,
      channel: openRelayRuntimeChannel(connection, config, entry, dial, events)
    }
  }
}

function credentialToDial(entry: SharedHostLinkEntry, now: number): RelayRuntimeDial | null {
  if (entry.resume) {
    return { kind: 'resume', token: entry.resume.token, version: entry.resume.version }
  }
  // A pending resume is dialed at the offer's cell; an entry with neither has nowhere to dial.
  if (entry.pendingResume && entry.offer) {
    return { kind: 'pending-resume', token: entry.pendingResume.token }
  }
  const invite = entry.offer?.relay
  // A null expiry: the client sets no limit, and the cell refuses a spent or expired invite.
  return invite &&
    (invite.inviteExpiresAt === null || invite.inviteExpiresAt > now) &&
    invite.inviteToken !== entry.refusedInvite
    ? { kind: 'invite', inviteToken: invite.inviteToken }
    : null
}

function openRelayRuntimeChannel(
  connection: PairedRuntimeConnection,
  config: Parameters<typeof relayRuntimeChannelOpener>[1],
  entry: SharedHostLinkEntry,
  dial: RelayRuntimeDial,
  events: AuthenticatedRuntimeChannelEvents
) {
  let state: 'connecting' | 'open' | 'closed' = 'connecting'
  let ready = false
  let link: RelayE2eeLink | null = null
  let cancelHold = (): void => {}
  // Settles the dial in flight: the cell admitted it (hello), or refused or dropped it first.
  let settleDial: ((result: { ok: true } | { ok: false; error: Error }) => void) | null = null
  const memory = config.memory ?? new RelayRuntimeDialMemory()
  const takeDial = () => {
    const settle = settleDial
    settleDial = null
    return settle
  }
  const shut = (): void => {
    state = 'closed'
    credential.close()
    cancelHold()
    link?.close()
    takeDial()?.({ ok: false, error: new RelayDialAbortedError() })
  }
  const end = (error: RemoteRuntimeClientError, close?: { code: number; reason: string }): void => {
    if (state !== 'closed') {
      shut()
      events.onClosed(error, close ? 'socket_close' : 'protocol_error', close)
    }
  }
  // Read again for each dial: the director may have named another cell since.
  const cell = () => {
    const current = config.store.entry() ?? entry
    // The dial's own entry names a cell (credentialToDial), should the current one have none.
    return (
      current.resume?.relay ?? current.offer?.relay ?? entry.resume?.relay ?? entry.offer!.relay
    )
  }
  const credential = relayLinkCredential({
    keeper: config.credentialKeeper,
    dial,
    store: config.store,
    live: () => state !== 'closed',
    cell,
    deviceToken: pairedRuntimeConnectionToken(connection),
    send: (plaintext) => link?.sendText(plaintext) ?? false,
    end,
    randomBytes: config.randomBytes,
    newId: config.newId
  })
  const fail = (error: Error): void => {
    if (state === 'closed' || error instanceof RelayDialAbortedError) {
      return
    }
    if (relayCredentialRefused(error)) {
      const current = config.store.entry()
      const next = current ? withoutRefusedDial(current, dial) : undefined
      if (next) {
        config.store.save(next)
      }
      if (!next || !credentialToDial(next, Date.now())) {
        // Nothing left to present: say so now, so the connection stops instead of redialing.
        end(credentialUnavailableError())
        return
      }
    }
    if (error instanceof PairedE2EEAuthenticationError) {
      // The host itself refused this device (revoked or unknown): its pairing owner recovers.
      end(new RemoteRuntimeClientError('unauthorized', error.message))
      return
    }
    const code = error instanceof RelayOuterError ? error.code : 1006
    const secondFactor =
      error instanceof RelayOuterError ? secondFactorCloseReason(code, error.closeReason) : null
    if (secondFactor) {
      end(secondFactorClosedError(secondFactor), { code, reason: secondFactor })
      return
    }
    end(
      new RemoteRuntimeClientError('remote_runtime_unavailable', error.message, {
        closeCode: code
      }),
      { code, reason: error.message }
    )
  }
  const openLink = (relay: { cellUrl: string; relayHostId: string }) =>
    new RelayE2eeLink({
      platform: config.platform,
      endpoint: { cellUrl: relay.cellUrl, relayHostId: relay.relayHostId },
      ...(dial.kind === 'invite'
        ? { credential: dial.inviteToken, expectedCredentialKind: 'invite' as const }
        : { credential: dial.token, expectedCredentialKind: 'resume' as const }),
      authCredential: connection.credential,
      clientCapabilities: config.clientCapabilities,
      // Token auth over Relay carries capabilities, as a direct socket's does.
      v2TokenCapabilities: true,
      desktopPublicKeyB64: connection.hostPublicKeyB64,
      onOpen: () => {
        state = 'open'
        events.onTransportOpen()
      },
      onHello: (hello) => {
        credential.hello(hello)
        if (
          dial.kind === 'resume' &&
          (hello.credentialKind !== 'resume' || hello.acceptedCredentialVersion !== dial.version)
        ) {
          // Never dialed again: Relay holds another credential for this computer.
          const current = config.store.entry()
          if (current) {
            config.store.save(withoutRefusedDial(current, dial))
          }
          end(
            new RemoteRuntimeClientError(
              'relay_credential_mismatch',
              'Relay resumed another credential.'
            )
          )
          return
        }
        takeDial()?.({ ok: true })
        events.onAuthenticating()
      },
      onAuthenticated: () => {
        memory.noteConnected()
        events.onAnswer()
        credential.authenticated(() => {
          if (state !== 'closed' && !ready) {
            ready = true
            events.onAuthenticated()
          }
        })
      },
      onText: (plaintext) => {
        events.onAnswer()
        events.onActivity?.()
        if (!credential.text(plaintext) && ready) {
          events.onText(plaintext)
        }
      },
      onBinary: (plaintext) => {
        events.onAnswer()
        events.onActivity?.()
        if (ready) {
          events.onBinary(plaintext)
        }
      },
      onError: (error) => {
        // Each dial's own outcome: a director lookup failing after a 4404 keeps the 4404's hold.
        memory.noteDialFailed(error)
        const settle = takeDial()
        if (settle) {
          settle({ ok: false, error })
          return
        }
        fail(error)
      }
    })
  const dialOnce = () =>
    new Promise<{ ok: true } | { ok: false; error: Error }>((resolve) => {
      if (state === 'closed') {
        resolve({ ok: false, error: new RelayDialAbortedError() })
        return
      }
      settleDial = resolve
      // A host held offline: wait out its hold (one timer), then dial; closing cancels the wait.
      cancelHold = memory.afterHold(() => {
        if (state !== 'closed') {
          link = openLink(cell())
        }
      })
    })
  const dialed = dialRelayRuntimeLink({
    endpoint: connection.endpoint,
    resumeToken: dial.kind === 'invite' ? null : dial.token,
    memory,
    cell,
    dialOnce,
    store: config.store,
    resolveRelay: config.resolveRelay,
    beforeRedial: () => void (state = 'connecting')
  })
  void dialed.then((result) => {
    if (!result.ok) {
      fail(result.error)
    }
  })
  return {
    state: () => state,
    sendText: (plaintext: string) => ready && (link?.sendText(plaintext) ?? false),
    sendBinary: (plaintext: Uint8Array<ArrayBufferLike>) =>
      ready && (link?.sendBinary(plaintext) ?? false),
    close: shut
  }
}

function credentialUnavailableError(): RemoteRuntimeClientError {
  return new RemoteRuntimeClientError(
    'relay_credential_unavailable',
    'This server can be reached only over Relay, and its pairing has expired. Pair it again.'
  )
}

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
  if (!reach?.inviteToken || reach.inviteExpiresAt === undefined || !connection.pairedDeviceId) {
    return null
  }
  return {
    offer: {
      relay: {
        cellUrl: reach.cellUrl,
        relayHostId: reach.relayHostId,
        inviteToken: reach.inviteToken,
        inviteExpiresAt: reach.inviteExpiresAt
      },
      hostPublicKeyB64: connection.hostPublicKeyB64,
      deviceId: connection.pairedDeviceId
    }
  }
}
