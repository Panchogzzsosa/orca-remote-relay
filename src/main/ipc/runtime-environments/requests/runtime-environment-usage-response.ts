import { isRuntimeRelayEndpoint } from '../../../../shared/remote-runtime/pairing/runtime-relay-endpoint'
import { noteSecondFactorResponse } from '../connections/runtime-environment-second-factor-hold'
import { recordRuntimeEnvironmentUsage } from '../../../../shared/remote-runtime/host-store/runtime-environment-usage-record'
import type * as Rpc from '../../../../shared/remote-runtime/rpc/runtime-rpc-envelope'

export function markEnvironmentUsedFromResponse(
  userDataPath: string,
  environmentId: string,
  response: Rpc.RuntimeRpcResponse<unknown>,
  /** A relay server's refusal for a missing or locked code holds it for the prompt (R16-13). */
  endpoint?: string
): void {
  if (endpoint !== undefined && isRuntimeRelayEndpoint(endpoint)) {
    noteSecondFactorResponse(environmentId, response)
  }
  if (response.ok === true) {
    recordRuntimeEnvironmentUsage(userDataPath, environmentId, {
      runtimeId: response._meta.runtimeId
    })
  }
}

/** Any route's refusal for a missing code holds the server for the prompt. Why: the gate binds the
 *  device, not the socket, so a relay-bound device's direct link is refused too. */
export function noteGateRefusal(
  environmentId: string,
  response: Rpc.RuntimeRpcResponse<unknown>
): void {
  if (!response.ok && response.error.code === 'second-factor-required') {
    noteSecondFactorResponse(environmentId, response)
  }
}

export function shouldUseCachedRequestConnection(method: string): boolean {
  return method === 'terminal.send' || method === 'terminal.updateViewport'
}
