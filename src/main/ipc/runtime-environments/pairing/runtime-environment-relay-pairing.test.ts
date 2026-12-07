import '../../../../shared/remote-runtime/host-store/environment-store-worker-test-fixture'
import { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { relayLinkEntries } from '../connections/runtime-environment-relay-link'
import { openRelayPairingLink } from '../connections/runtime-environment-relay-pairing-link'
import { saveVerifiedRelayPairing } from './runtime-environment-pairing-verification'
import {
  _resetSecretStoreForTests,
  setSecretStore
} from '../../../../shared/secure-storage/secret-store'
import { resolveEnvironment } from '../../../../shared/remote-runtime/host-store/runtime-environment-store'
import { getPreferredPairedRuntimeConnection } from '../../../../shared/remote-runtime/host-catalog/runtime-environments'
import { pairedRuntimeConnectionIdentity } from '../../../../shared/remote-runtime/pairing/paired-runtime-connection'
import { RELAY_LINK_SPENT_ERROR_CODE } from '../../../../shared/remote-runtime/pairing/relay-pairing-contract'
import {
  remoteRuntimeOneLinkFor,
  type RemoteRuntimeOneLink
} from '../../../../shared/remote-runtime/control/remote-runtime-one-link'
import type { PairingOffer } from '../../../../shared/remote-runtime/pairing/mobile-relay-pairing-offer'
import { parsePairingCode } from '../../../../shared/remote-runtime/pairing/pairing'
import { pairedRuntimeConnectionFromOffer } from '../../../../shared/remote-runtime/pairing/paired-runtime-connection'
import { runtimeRelayEndpoint } from '../../../../shared/remote-runtime/pairing/runtime-relay-endpoint'
import {
  EXCHANGE_PAIRING_TICKET_METHOD,
  PAIRING_TICKET_EXCHANGE_RUNTIME_CAPABILITY
} from '../../../../shared/remote-runtime/pairing/ticket-exchange-capability'
import { SECOND_FACTOR_VERIFY_METHOD } from '../../../../shared/remote-runtime/pairing/second-factor-verify-contract'
import type { RuntimeRpcResponse } from '../../../../shared/remote-runtime/rpc/runtime-rpc-envelope'
import { RelayPairingAttempts } from './runtime-environment-relay-pairing'

const TICKET = 'link-ticket-single-use'
const OFFER: PairingOffer = {
  v: 2,
  endpoint: runtimeRelayEndpoint({
    v: 1,
    directorUrl: 'https://relay.test',
    cellUrl: 'https://c1.relay.test',
    assignmentEpoch: 0,
    relayHostId: 'H'.repeat(16),
    e2eeFraming: 2,
    inviteToken: 'I'.repeat(43),
    inviteExpiresAt: 4_102_444_800_000
  }),
  deviceToken: TICKET,
  publicKeyB64: Buffer.alloc(32, 7).toString('base64'),
  scope: 'runtime'
}
const STATUS = {
  runtimeId: 'runtime-1',
  rendererGraphEpoch: 0,
  graphStatus: 'ready',
  authoritativeWindowId: null,
  liveTabCount: 0,
  liveLeafCount: 0,
  runtimeProtocolVersion: 3,
  capabilities: [PAIRING_TICKET_EXCHANGE_RUNTIME_CAPABILITY]
}

// What the stand-in host answers status.get with; a host without the exchange has no capability.
type HostStatus = Omit<typeof STATUS, 'capabilities'> & { capabilities: readonly string[] }

function stringField(params: unknown, name: string): string {
  const value =
    typeof params === 'object' && params !== null
      ? Object.getOwnPropertyDescriptor(params, name)?.value
      : undefined
  return typeof value === 'string' ? value : ''
}

/** The host over the attempt's Relay link: what each call answers, and every call it saw. */
function hostOverRelay(codes: Record<string, 'ok' | 'invalid-code'>, status: HostStatus = STATUS) {
  const calls: { method: string; params: unknown }[] = []
  const answer = (method: string, params: unknown): unknown => {
    if (method === 'status.get') {
      return status
    }
    if (method === SECOND_FACTOR_VERIFY_METHOD) {
      return codes[stringField(params, 'code')] === 'ok'
        ? { ok: true }
        : { ok: false, reason: 'invalid-code' }
    }
    return {}
  }
  const link: RemoteRuntimeOneLink = {
    request: async <TResult>(method: string, params: unknown) => {
      calls.push({ method, params })
      const response = {
        id: 'r',
        ok: true,
        result: answer(method, params),
        _meta: { runtimeId: 'runtime-1' }
      }
      // oxlint-disable-next-line typescript/consistent-type-assertions -- SAFETY: the stand-in host answers each method with that method's result shape.
      return response as RuntimeRpcResponse<TResult>
    },
    subscribe: () => {
      throw new Error('no streams while pairing')
    },
    socketGeneration: { peek: () => 1 }
  }
  return { calls, link }
}

// A keyring, reversible but unreadable, so a sealed save goes through.
function installKeyring(): void {
  const flip = (bytes: Buffer): Buffer => Buffer.from(bytes.map((byte) => byte ^ 0xa5))
  setSecretStore({
    isEncryptionAvailable: () => true,
    encryptString: (text) => flip(Buffer.from(text, 'utf8')),
    decryptString: (cipher) => flip(cipher).toString('utf8'),
    describeProtectionGap: () => null
  })
}

describe('relay pairing exchanges the ticket only after the code (R16-5)', () => {
  it('sends no exchange before a verify passes, then drops the ticket after the exchange', async () => {
    const host = hostOverRelay({ '123456': 'ok' })
    const saved: string[] = []
    let closed = 0
    const attempts = new RelayPairingAttempts({
      open: () => ({
        link: host.link,
        handOver: async () => true,
        discardHandOver: () => {},
        close: () => void closed++
      }),
      save: async ({ pairingCode }) => {
        saved.push(pairingCode)
        return { ok: false, kind: 'environment-save-failed', message: 'not saved in this test' }
      },
      newId: () => 'attempt-1'
    })
    const methods = (): string[] => host.calls.map((call) => call.method)

    expect(
      await attempts.start({ name: 'Mac', offer: OFFER, inviteToken: 'I'.repeat(43) })
    ).toEqual({
      ok: false,
      kind: 'second-factor',
      attemptId: 'attempt-1',
      state: 'required'
    })
    expect(methods()).toEqual(['status.get'])

    expect(await attempts.submitCode({ attemptId: 'attempt-1', code: '000000' })).toMatchObject({
      kind: 'second-factor',
      invalidCode: true
    })
    expect(methods()).toEqual(['status.get', SECOND_FACTOR_VERIFY_METHOD])
    expect(attempts.pendingCount()).toBe(1)

    await attempts.submitCode({ attemptId: 'attempt-1', code: '123456' })
    expect(methods()).toEqual([
      'status.get',
      SECOND_FACTOR_VERIFY_METHOD,
      SECOND_FACTOR_VERIFY_METHOD,
      EXCHANGE_PAIRING_TICKET_METHOD
    ])
    const proposed = stringField(host.calls[3]!.params, 'deviceToken')
    expect(saved).toHaveLength(1)
    expect(parsePairingCode(saved[0]!)?.deviceToken).toBe(proposed)
    expect(proposed).not.toBe(TICKET)

    // The ticket and its link are gone: nothing holds it, nothing can reach it again.
    expect(attempts.pendingCount()).toBe(0)
    expect(closed).toBe(1)
    expect(remoteRuntimeOneLinkFor(pairedRuntimeConnectionFromOffer(OFFER))).toBeNull()
    expect(await attempts.submitCode({ attemptId: 'attempt-1', code: '123456' })).toMatchObject({
      ok: false,
      kind: 'access-link-invalid'
    })
    expect(methods()).toHaveLength(4)
  })

  it('drops the ticket on cancel without an exchange', async () => {
    const host = hostOverRelay({})
    const attempts = new RelayPairingAttempts({
      open: () => ({
        link: host.link,
        handOver: async () => true,
        discardHandOver: () => {},
        close: () => {}
      }),
      save: async () => ({ ok: false, kind: 'environment-save-failed', message: 'unused' }),
      newId: () => 'attempt-2'
    })
    await attempts.start({ name: 'Mac', offer: OFFER, inviteToken: 'I'.repeat(43) })
    attempts.cancel('attempt-2')
    expect(attempts.pendingCount()).toBe(0)
    expect(remoteRuntimeOneLinkFor(pairedRuntimeConnectionFromOffer(OFFER))).toBeNull()
    expect(host.calls.map((call) => call.method)).not.toContain(EXCHANGE_PAIRING_TICKET_METHOD)
  })
})

describe('a relay pairing whose host pushes no resume credential saves nothing (fix round 4)', () => {
  let userDataPath = ''
  afterEach(() => {
    vi.useRealTimers()
    _resetSecretStoreForTests()
    rmSync(userDataPath, { recursive: true, force: true })
  })

  it('times out the handover, then leaves no server, no file and no staged entry', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    installKeyring()
    userDataPath = mkdtempSync(join(tmpdir(), 'orca-relay-handover-'))
    const host = hostOverRelay({ '123456': 'ok' })
    const attempts = new RelayPairingAttempts({
      // The real pairing link stages and hands over; only its calls reach the stand-in host.
      open: (connection, inviteToken) => ({
        ...openRelayPairingLink(connection, inviteToken),
        link: host.link
      }),
      save: (args) => saveVerifiedRelayPairing(userDataPath, args),
      newId: () => 'attempt-3'
    })
    await attempts.start({ name: 'Mac', offer: OFFER, inviteToken: 'I'.repeat(43) })

    const submitted = attempts.submitCode({ attemptId: 'attempt-3', code: '123456' })
    await vi.advanceTimersByTimeAsync(5_000)
    expect(await submitted).toMatchObject({
      ok: false,
      kind: 'connection-interrupted',
      errorCode: RELAY_LINK_SPENT_ERROR_CODE
    })

    expect(readdirSync(userDataPath)).toEqual([])
    const proposed = stringField(host.calls.at(-1)!.params, 'deviceToken')
    expect(proposed).not.toBe('')
    for (const token of [TICKET, proposed]) {
      const identity = pairedRuntimeConnectionIdentity(
        pairedRuntimeConnectionFromOffer({ ...OFFER, deviceToken: token })
      )
      expect(relayLinkEntries.get(identity)).toBeUndefined()
    }
  })
})

describe('a refused exchange keeps the ticket, and the resume handed to it (R16-17)', () => {
  let userDataPath = ''
  afterEach(() => {
    _resetSecretStoreForTests()
    rmSync(userDataPath, { recursive: true, force: true })
  })

  it('saves the server with the resume credential its host pushed', async () => {
    userDataPath = mkdtempSync(join(tmpdir(), 'orca-relay-fallback-'))
    installKeyring()
    // A host without the exchange: the code stays the ticket's (R16-5f).
    const host = hostOverRelay({ '123456': 'ok' }, { ...STATUS, capabilities: [] })
    const ticketIdentity = pairedRuntimeConnectionIdentity(pairedRuntimeConnectionFromOffer(OFFER))
    const resume = {
      token: 'resume-token',
      hash: 'resume-hash',
      version: 1,
      relay: { cellUrl: 'https://c1.relay.test', relayHostId: 'H'.repeat(16) }
    }
    const attempts = new RelayPairingAttempts({
      open: (connection, inviteToken) => {
        const opened = openRelayPairingLink(connection, inviteToken)
        // The host's pushed credential, kept as the store's save keeps it.
        relayLinkEntries.set(ticketIdentity, { ...relayLinkEntries.get(ticketIdentity), resume })
        return { ...opened, link: host.link }
      },
      save: (args) => saveVerifiedRelayPairing(userDataPath, args),
      newId: () => 'attempt-4'
    })
    await attempts.start({ name: 'Mac', offer: OFFER, inviteToken: 'I'.repeat(43) })

    expect(await attempts.submitCode({ attemptId: 'attempt-4', code: '123456' })).toMatchObject({
      ok: true
    })
    const saved = getPreferredPairedRuntimeConnection(await resolveEnvironment(userDataPath, 'Mac'))
    expect(pairedRuntimeConnectionIdentity(saved)).toBe(ticketIdentity)
    expect(relayLinkEntries.get(ticketIdentity)).toEqual({ resume })
    relayLinkEntries.delete(ticketIdentity)
  })
})

describe('a relay pairing whose save fails keeps no handed-over credential (R16-18)', () => {
  it('forgets the resume it handed to the exchanged token', async () => {
    const host = hostOverRelay({ '123456': 'ok' })
    const ticketIdentity = pairedRuntimeConnectionIdentity(pairedRuntimeConnectionFromOffer(OFFER))
    const resume = {
      token: 'resume-token',
      hash: 'resume-hash',
      version: 1,
      relay: { cellUrl: 'https://c1.relay.test', relayHostId: 'H'.repeat(16) }
    }
    const attempts = new RelayPairingAttempts({
      open: (connection, inviteToken) => {
        const opened = openRelayPairingLink(connection, inviteToken)
        relayLinkEntries.set(ticketIdentity, { ...relayLinkEntries.get(ticketIdentity), resume })
        return { ...opened, link: host.link }
      },
      save: async () => ({ ok: false, kind: 'environment-save-failed', message: 'not saved' }),
      newId: () => 'attempt-5'
    })
    await attempts.start({ name: 'Mac', offer: OFFER, inviteToken: 'I'.repeat(43) })

    expect(await attempts.submitCode({ attemptId: 'attempt-5', code: '123456' })).toMatchObject({
      ok: false
    })
    const proposed = stringField(host.calls.at(-1)!.params, 'deviceToken')
    const exchangedIdentity = pairedRuntimeConnectionIdentity(
      pairedRuntimeConnectionFromOffer({ ...OFFER, deviceToken: proposed })
    )
    expect(proposed).not.toBe('')
    expect(relayLinkEntries.get(exchangedIdentity)).toBeUndefined()
  })
})
