import { describe, expect, it } from 'vitest'
import {
  assertRelayCredentialStorable,
  isRealKeyringBackend,
  RelayCredentialStorageRefusedError
} from './linux-keyring'

describe('isRealKeyringBackend', () => {
  it.each(['gnome_libsecret', 'kwallet', 'kwallet5', 'kwallet6'])('accepts %s', (backend) => {
    expect(isRealKeyringBackend(backend)).toBe(true)
  })

  it.each(['basic_text', 'unknown', ''])('rejects %s', (backend) => {
    expect(isRealKeyringBackend(backend)).toBe(false)
  })
})

function refusalFor(backend: string): RelayCredentialStorageRefusedError | null {
  try {
    assertRelayCredentialStorable({ platform: 'linux', readBackend: () => backend })
  } catch (error) {
    return error instanceof RelayCredentialStorageRefusedError ? error : null
  }
  return null
}

describe('assertRelayCredentialStorable', () => {
  it('refuses on Linux with basic_text, naming the reason', () => {
    const refusal = refusalFor('basic_text')
    expect(refusal).toBeInstanceOf(RelayCredentialStorageRefusedError)
    expect(refusal?.reason).toBe('linux_keyring_not_real')
    expect(refusal?.message).toContain('basic_text')
  })

  it('refuses on Linux when the backend cannot be read', () => {
    expect(() =>
      assertRelayCredentialStorable({ platform: 'linux', readBackend: () => null })
    ).toThrow(RelayCredentialStorageRefusedError)
  })

  it('allows a real keyring on Linux', () => {
    expect(() =>
      assertRelayCredentialStorable({ platform: 'linux', readBackend: () => 'kwallet6' })
    ).not.toThrow()
  })

  it('does not read the backend off Linux', () => {
    const readBackend = (): string => {
      throw new Error('must not be read')
    }
    expect(() => assertRelayCredentialStorable({ platform: 'darwin', readBackend })).not.toThrow()
    expect(() => assertRelayCredentialStorable({ platform: 'win32', readBackend })).not.toThrow()
  })
})
