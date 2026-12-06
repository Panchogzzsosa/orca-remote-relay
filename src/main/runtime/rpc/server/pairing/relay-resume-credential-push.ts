import { randomBytes, randomUUID } from 'node:crypto'
import type { WebSocket } from 'ws'
import { errorMessage } from '../../../../../shared/errors/error-message'
import { mintRelayCredential } from '../../../../../shared/remote-runtime/relay/relay-credential-hash'
import {
  RELAY_RESUME_CREDENTIAL_KEPT,
  RELAY_RESUME_CREDENTIAL_PUSH,
  RelayResumeCredentialKeptSchema,
  parseTypedFrame,
  type RelayResumeCredentialPush
} from '../../../../../shared/remote-runtime/relay/relay-resume-credential-push'
import type { AuthenticatedMobileSocket } from '../../mobile/mobile-socket-wiring'
import type { MobileRelayPairingProvider } from '../runtime-rpc-pairing-types'

const KEPT_TIMEOUT_MS = 30_000

type PushSocket = Pick<AuthenticatedMobileSocket, 'ws' | 'connectionId' | 'device' | 'transport'>

type Waiting = { reqId: string; kept: () => void; gone: (error: Error) => void }

/**
 * The host keeps a relay-paired desktop's resume credential itself (D4): on an invite connection it
 * mints one, pushes it over the authenticated e2ee channel, installs it with Relay once the desktop
 * says it kept it, then pushes the commit. On a resume connection it renews the credential's expiry.
 * The desktop calls no pairing method; the provider is this host's own code, not an RPC.
 */
export class RelayResumeCredentialPushes {
  private readonly waiting = new Map<WebSocket, Waiting>()
  private readonly started = new WeakSet<WebSocket>()

  /** True when `plaintext` is this socket's answer to its own pending push. */
  acknowledge(ws: WebSocket, plaintext: string): boolean {
    const waiting = this.waiting.get(ws)
    const frame = waiting ? parseTypedFrame(plaintext, RELAY_RESUME_CREDENTIAL_KEPT) : null
    if (!waiting || frame === null) {
      return false
    }
    const kept = RelayResumeCredentialKeptSchema.safeParse(frame)
    if (kept.success && kept.data.reqId === waiting.reqId) {
      waiting.kept()
    }
    return true
  }

  forget(ws: WebSocket): void {
    this.waiting.get(ws)?.gone(new Error('relay socket closed'))
  }

  /** Once per socket: a second trigger (a later verify) finds the work already started. */
  async keep(
    socket: PushSocket,
    provider: MobileRelayPairingProvider,
    send: (frame: RelayResumeCredentialPush) => void
  ): Promise<void> {
    const { transport } = socket
    if (transport.transport !== 'relay' || this.started.has(socket.ws)) {
      return
    }
    this.started.add(socket.ws)
    const context = {
      deviceId: socket.device.deviceId,
      connectionId: socket.connectionId,
      transport
    }
    if (transport.credentialKind === 'resume') {
      try {
        await provider.getEndpoints(context, { resumeConfirmReqId: `confirm-${randomUUID()}` })
      } catch (error) {
        console.warn('[runtime] Relay resume renewal failed', errorMessage(error))
      }
      return
    }
    const { token, hash } = mintRelayCredential((length) => new Uint8Array(randomBytes(length)))
    const reqId = `runtime-${randomUUID()}`
    const base = { type: RELAY_RESUME_CREDENTIAL_PUSH, v: 1, reqId } as const
    try {
      const kept = this.awaitKept(socket.ws, reqId)
      send({ ...base, stage: 'pending', token })
      await kept
      const installed = await provider.provisionRelay(context, { reqId, newResumeTokenHash: hash })
      const endpoints = await provider.getEndpoints(context, { installReqId: reqId })
      if (
        !endpoints.relay ||
        endpoints.installStatus?.state !== 'committed' ||
        JSON.stringify(endpoints.installStatus.result) !== JSON.stringify(installed)
      ) {
        throw new Error('relay resume credential was not authoritatively committed')
      }
      send({
        ...base,
        stage: 'committed',
        version: installed.currentVersion,
        relay: { cellUrl: endpoints.relay.cellUrl, relayHostId: endpoints.relay.relayHostId }
      })
    } catch (error) {
      console.warn('[runtime] Relay resume credential install failed', errorMessage(error))
      send({ ...base, stage: 'failed' })
    }
  }

  private awaitKept(ws: WebSocket, reqId: string): Promise<void> {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(
        () => settle(() => reject(new Error('the desktop did not keep the credential'))),
        KEPT_TIMEOUT_MS
      )
      timer.unref?.()
      const settle = (done: () => void): void => {
        clearTimeout(timer)
        this.waiting.delete(ws)
        done()
      }
      this.waiting.set(ws, {
        reqId,
        kept: () => settle(resolve),
        gone: (error) => settle(() => reject(error))
      })
    })
  }
}
