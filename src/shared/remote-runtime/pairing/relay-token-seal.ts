import { getSecretStore, hasSecretStore } from '../../secure-storage/secret-store'
import { RemoteRuntimeClientError } from '../remote-runtime-client-error'

// A relay pairing's saved token, sealed by the OS keyring (R16-12, Amendment A3). Pairing tokens
// are hex; this prefix never starts one.
const SEALED_RELAY_TOKEN_PREFIX = 'relay-sealed:'

export function canSealRelayToken(): boolean {
  return hasSecretStore() && getSecretStore().isEncryptionAvailable()
}

/** Throws without a keyring: a relay token is never saved in plain text. */
export function sealRelayToken(token: string): string {
  if (!canSealRelayToken()) {
    throw new RemoteRuntimeClientError(
      'relay_token_unsealable',
      'Orca can’t lock this server’s pairing on this computer because it has no system keyring, so it won’t save it.'
    )
  }
  return `${SEALED_RELAY_TOKEN_PREFIX}${getSecretStore().encryptString(token).toString('base64')}`
}

export function isSealedRelayToken(token: string): boolean {
  return token.startsWith(SEALED_RELAY_TOKEN_PREFIX)
}

/** The one place a saved relay token is opened; any other token passes through unchanged. */
export function openRelayToken(token: string): string {
  if (!isSealedRelayToken(token)) {
    return token
  }
  if (!hasSecretStore()) {
    throw new RemoteRuntimeClientError(
      'relay_token_unavailable',
      'This server’s pairing is locked by the system keyring, which this process cannot reach.'
    )
  }
  return getSecretStore().decryptString(
    Buffer.from(token.slice(SEALED_RELAY_TOKEN_PREFIX.length), 'base64')
  )
}
