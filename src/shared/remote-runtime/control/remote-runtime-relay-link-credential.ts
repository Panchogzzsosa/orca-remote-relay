import { errorMessage } from '../../errors/error-message'
import { RemoteRuntimeClientError } from '../remote-runtime-client-error'
import {
  acceptPushedRelayResumeCredential,
  withPromotedResume
} from '../relay/client/relay-pushed-resume-credential'
import type { RelayPhoneHello } from '../relay/mobile-relay-phone-protocol'
import type { SharedHostRelayCredential } from '../relay/client/shared-host-relay-connection'
import {
  keepRelayResumeCredential,
  withoutRefusedCredential,
  type SharedHostLinkEntry
} from '../relay/client/shared-host-relay-link'
import { createRelayCredentialCalls } from './remote-runtime-relay-credential-calls'

/**
 * What a dial presents: the host's invite, the installed resume credential, or a resume credential
 * whose install may have committed before the link dropped (its version unknown until it answers).
 */
export type RelayRuntimeDial = SharedHostRelayCredential | { kind: 'pending-resume'; token: string }

export type RuntimeRelayCredentialStore = {
  entry: () => SharedHostLinkEntry | undefined
  save: (entry: SharedHostLinkEntry) => void
}

/** A refused pending resume never committed: drop it, so the next dial installs on the invite. */
export function withoutRefusedDial(entry: SharedHostLinkEntry, dial: RelayRuntimeDial) {
  return dial.kind === 'pending-resume'
    ? { ...entry, pendingResume: undefined }
    : withoutRefusedCredential(entry, dial)
}

type RelayLinkCredentialDeps = {
  /** `host`: a relay-paired desktop's host pushes its credential (D4). `client`: a share installs
   *  its own through the host, as the phone does. */
  keeper: 'host' | 'client'
  dial: RelayRuntimeDial
  store: RuntimeRelayCredentialStore
  live: () => boolean
  cell: () => { cellUrl: string; relayHostId: string }
  deviceToken: string
  send: (plaintext: string) => boolean
  end: (error: RemoteRuntimeClientError) => void
  randomBytes: (length: number) => Uint8Array
  newId: () => string
}

export type RelayLinkCredential = {
  hello(hello: Extract<RelayPhoneHello, { ok: true }>): void
  /** Runs `ready` once the link may carry the connection's calls; ends the link instead on failure. */
  authenticated(ready: () => void): void
  /** True when `plaintext` was this credential's own frame, not the connection's. */
  text(plaintext: string): boolean
  close(): void
}

/** The resume credential a Relay link keeps for later dials, while that link lives. */
export function relayLinkCredential(deps: RelayLinkCredentialDeps): RelayLinkCredential {
  // Admitted, yet the credential could not be kept: drop a pending one rather than redial it forever.
  const installFailed = (reason: string): false => {
    const current = deps.dial.kind === 'pending-resume' ? deps.store.entry() : undefined
    if (current && deps.live()) {
      deps.store.save(withoutRefusedDial(current, deps.dial))
    }
    deps.end(
      new RemoteRuntimeClientError(
        'relay_credential_install_failed',
        `Could not keep this server's Relay pairing: ${reason}`
      )
    )
    return false
  }
  return deps.keeper === 'host'
    ? hostPushedCredential(deps, installFailed)
    : clientInstalledCredential(deps, installFailed)
}

function hostPushedCredential(
  deps: RelayLinkCredentialDeps,
  installFailed: (reason: string) => false
): RelayLinkCredential {
  let authenticated = false
  let acceptedVersion: number | undefined
  const save = (next: SharedHostLinkEntry): boolean => {
    try {
      if (!deps.live()) {
        return false
      }
      deps.store.save(next)
      return true
    } catch (error) {
      return installFailed(errorMessage(error))
    }
  }
  // Relay admitting a pending credential means its install committed: resume with it from now on.
  const promoteAdmittedPending = (): boolean => {
    if (deps.dial.kind !== 'pending-resume') {
      return true
    }
    const current = deps.store.entry()
    const pending = current?.pendingResume
    if (!current || pending?.token !== deps.dial.token || acceptedVersion === undefined) {
      return installFailed('Relay did not confirm the credential it admitted')
    }
    return save(withPromotedResume(current, pending, acceptedVersion, deps.cell()))
  }
  return {
    hello: (hello) => {
      acceptedVersion =
        hello.credentialKind === 'resume' ? hello.acceptedCredentialVersion : undefined
    },
    authenticated: (ready) => {
      authenticated = true
      if (promoteAdmittedPending()) {
        ready()
      }
    },
    text: (plaintext) => {
      const pushed = acceptPushedRelayResumeCredential(
        plaintext,
        { authenticated },
        deps.store.entry()
      )
      if (pushed.kind === 'refused') {
        console.warn('[remote-runtime] Relay credential push refused', pushed.reason)
      } else if (pushed.kind === 'failed') {
        installFailed('the computer could not install it with Relay')
      } else if (pushed.kind !== 'not-a-push' && save(pushed.entry) && pushed.kind === 'pending') {
        deps.send(pushed.kept)
      }
      return pushed.kind !== 'not-a-push'
    },
    close: () => {}
  }
}

function clientInstalledCredential(
  deps: RelayLinkCredentialDeps,
  installFailed: (reason: string) => false
): RelayLinkCredential {
  const calls = createRelayCredentialCalls(deps.deviceToken, deps.send)
  const liveStore = {
    entry: deps.store.entry,
    save: (next: SharedHostLinkEntry) => {
      if (deps.live()) {
        deps.store.save(next)
      }
    },
    randomBytes: deps.randomBytes,
    newId: deps.newId
  }
  return {
    hello: () => {},
    authenticated: (ready) => {
      // Invite, or an install that may have committed: install (idempotent per reqId) before
      // anything else. Resume: renew alongside.
      const mode = deps.dial.kind === 'resume' ? 'renew' : 'install'
      const kept = keepRelayResumeCredential(calls.port, mode, liveStore, 'runtime')
      if (mode === 'install') {
        void kept.then(ready, (error: unknown) => installFailed(errorMessage(error)))
        return
      }
      ready()
      // Like the share link: a failed renewal is logged; the next dial confirms again.
      void kept.catch((error: unknown) => {
        if (deps.live()) {
          console.warn('[remote-runtime] Relay resume renewal failed', errorMessage(error))
        }
      })
    },
    text: (plaintext) => calls.answer(plaintext),
    close: () => calls.failAll(new Error('relay link closed'))
  }
}
