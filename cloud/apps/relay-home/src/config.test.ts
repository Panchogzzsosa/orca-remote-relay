import { describe, expect, it } from 'vitest'
import { loadHomeRelayConfig } from './config.js'

const baseEnv = {
  ORCA_HOME_RELAY_PUBLIC_ORIGIN: 'https://relay.example.com',
  ORCA_HOME_RELAY_DATA_FILE: '/data/relay.json',
  ORCA_HOME_RELAY_ORCA_ISSUER: 'https://orca.example.com',
  ORCA_HOME_RELAY_ORCA_JWKS_URL: 'https://orca.example.com/.well-known/jwks.json',
  ORCA_HOME_RELAY_ORCA_AUDIENCE: 'orca-home-relay'
}

describe('loadHomeRelayConfig', () => {
  it('accepts a valid https origin and defaults the port to 8080', () => {
    expect(loadHomeRelayConfig(baseEnv)).toEqual({
      port: 8080,
      publicOrigin: 'https://relay.example.com',
      dataFile: '/data/relay.json',
      orcaIssuer: 'https://orca.example.com',
      orcaJwksUrl: 'https://orca.example.com/.well-known/jwks.json',
      orcaAudience: 'orca-home-relay'
    })
  })

  it('reads an explicit port', () => {
    expect(loadHomeRelayConfig({ ...baseEnv, ORCA_HOME_RELAY_PORT: '9000' }).port).toBe(9000)
  })

  it('rejects a non-https public origin', () => {
    expect(() =>
      loadHomeRelayConfig({ ...baseEnv, ORCA_HOME_RELAY_PUBLIC_ORIGIN: 'http://relay.example.com' })
    ).toThrow()
  })

  it('rejects a public origin with a trailing slash or path', () => {
    for (const value of ['https://relay.example.com/', 'https://relay.example.com/app']) {
      expect(() =>
        loadHomeRelayConfig({ ...baseEnv, ORCA_HOME_RELAY_PUBLIC_ORIGIN: value })
      ).toThrow()
    }
  })

  it('rejects a missing required variable', () => {
    const { ORCA_HOME_RELAY_DATA_FILE: _omit, ...env } = baseEnv
    expect(() => loadHomeRelayConfig(env)).toThrow()
  })

  it('rejects a non-https Orca JWKS URL', () => {
    for (const value of [
      'http://orca.example.com/.well-known/jwks.json',
      'https://user:pass@orca.example.com/.well-known/jwks.json',
      'https://user@orca.example.com/.well-known/jwks.json',
      'not a url'
    ]) {
      expect(() =>
        loadHomeRelayConfig({ ...baseEnv, ORCA_HOME_RELAY_ORCA_JWKS_URL: value })
      ).toThrow()
    }
  })

  it('rejects an Orca issuer that is not a canonical https origin', () => {
    for (const value of [
      'http://orca.example.com',
      'https://orca.example.com/',
      'https://orca.example.com/issuer',
      'orca'
    ]) {
      expect(() =>
        loadHomeRelayConfig({ ...baseEnv, ORCA_HOME_RELAY_ORCA_ISSUER: value })
      ).toThrow()
    }
  })
})
