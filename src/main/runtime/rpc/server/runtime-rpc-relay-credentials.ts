// A relay-paired desktop's socket on this host: registered for lock and expiry (D7), and its resume
// credential kept by this host once the desktop passed its second factor (D4).
import type { WebSocket } from 'ws'
import type { PairingRpcContext } from '../core'
import type { AuthenticatedMobileSocket } from '../mobile/mobile-socket-wiring'
import type { DeviceRegistry } from './pairing/device-registry'
import { RelayResumeCredentialPushes } from './pairing/relay-resume-credential-push'
import {
  relayCredentialKeepAllowed,
  relayStampOf,
  trackRelaySocket,
  type RelayStamp
} from './pairing/second-factor/second-factor-gate'
import { relayConnections } from './pairing/second-factor/second-factor-verifier'
import { RuntimeRpcBotShareDevices } from './runtime-rpc-bot-share-devices'
import { socketPairingRpcContext } from './runtime-rpc-socket-pairing-context'

export class RuntimeRpcRelayCredentials extends RuntimeRpcBotShareDevices {
  private readonly relayCredentialPushes = new RelayResumeCredentialPushes()

  protected relaySocketReady(socket: AuthenticatedMobileSocket, registry: DeviceRegistry): void {
    const principal = registry.resolveAuthenticatedPrincipal(socket.device)
    trackRelaySocket(principal, socket, this)
    if (principal) {
      this.keepRelayResumeCredential(socket, relayStampOf(principal, socket))
    }
  }

  protected relaySocketClosed(ws: WebSocket): void {
    relayConnections.forgetSocket(ws)
    this.relayCredentialPushes.forget(ws)
  }

  /** True when `plaintext` was the desktop keeping this host's push, not a call to dispatch. */
  protected relayCredentialKept(socket: AuthenticatedMobileSocket, plaintext: string): boolean {
    return this.relayCredentialPushes.acknowledge(socket.ws, plaintext)
  }

  protected socketPairingContext(
    socket: AuthenticatedMobileSocket | undefined,
    stamp: RelayStamp
  ): PairingRpcContext | undefined {
    return socketPairingRpcContext(this.mobileRelayPairingProvider, socket, () =>
      this.keepRelayResumeCredential(socket, stamp)
    )
  }

  private keepRelayResumeCredential(
    socket: AuthenticatedMobileSocket | undefined,
    stamp: RelayStamp
  ): void {
    const provider = this.mobileRelayPairingProvider
    const wiring = this.mobileSocketWiring
    if (socket && provider && wiring && relayCredentialKeepAllowed(stamp)) {
      void this.relayCredentialPushes.keep(socket, provider, (frame) =>
        wiring.push(socket.ws, frame)
      )
    }
  }
}
