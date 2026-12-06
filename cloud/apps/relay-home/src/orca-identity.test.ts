import { inspect } from 'node:util'
import * as jose from 'jose'
import { beforeAll, describe, expect, it } from 'vitest'
import { createOrcaJwks, OrcaIdentityError, verifyOrcaAccessToken } from './orca-identity.js'

const issuer = 'https://login.example.com'
const audience = 'orca-home-relay'

type KeyPair = Awaited<ReturnType<typeof jose.generateKeyPair>>

let signingKey: KeyPair
let otherKey: KeyPair
let getKey: jose.JWTVerifyGetKey

async function sign(
  key: KeyPair['privateKey'],
  overrides: {
    audience?: string
    expiresAt?: number | string
    sub?: string | null
    prof?: string | null
    org?: string | null
    alg?: string
  } = {}
): Promise<string> {
  const claims: Record<string, string> = {}
  if (overrides.prof !== null) claims.prof = overrides.prof ?? 'profile-456'
  if (overrides.org !== null) claims.org = overrides.org ?? 'org-789'
  const jwt = new jose.SignJWT(claims)
    .setProtectedHeader({ alg: overrides.alg ?? 'ES256', kid: 'test-key' })
    .setIssuer(issuer)
    .setAudience(overrides.audience ?? audience)
    .setIssuedAt()
    .setExpirationTime(overrides.expiresAt ?? '5m')
  if (overrides.sub !== null) {
    jwt.setSubject(overrides.sub ?? 'user-123')
  }
  return jwt.sign(key)
}

beforeAll(async () => {
  signingKey = await jose.generateKeyPair('ES256')
  otherKey = await jose.generateKeyPair('ES256')
  const jwk = await jose.exportJWK(signingKey.publicKey)
  getKey = jose.createLocalJWKSet({ keys: [{ ...jwk, kid: 'test-key', alg: 'ES256', use: 'sig' }] })
})

async function expectRefused(token: string, opts: { getKey?: jose.JWTVerifyGetKey } = {}) {
  const promise = verifyOrcaAccessToken({ token, getKey: opts.getKey ?? getKey, issuer, audience })
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e
  )
  expect(error).toBeInstanceOf(OrcaIdentityError)
  expect((error as OrcaIdentityError).message).toBe('orca identity token refused')
  expect((error as OrcaIdentityError).message).not.toContain(token)
  const inspected = inspect(error, { depth: Infinity, showHidden: true })
  expect(inspected).not.toContain(token)
  expect(inspected).not.toContain('user-123')
  expect(inspected).not.toContain('profile-456')
  expect(inspected).not.toContain('org-789')
}

describe('verifyOrcaAccessToken', () => {
  it('accepts a valid token and returns sub, prof and org', async () => {
    const token = await sign(signingKey.privateKey)
    await expect(verifyOrcaAccessToken({ token, getKey, issuer, audience })).resolves.toEqual({
      userId: 'user-123',
      profileId: 'profile-456',
      organizationId: 'org-789'
    })
  })

  it('refuses a token without prof even when the signature is valid', async () => {
    await expectRefused(await sign(signingKey.privateKey, { prof: null }))
  })

  it('refuses a token without org even when the signature is valid', async () => {
    await expectRefused(await sign(signingKey.privateKey, { org: null }))
  })

  it('refuses a token whose prof is an empty string', async () => {
    await expectRefused(await sign(signingKey.privateKey, { prof: '' }))
  })

  it('accepts an empty org: personal accounts have no organization', async () => {
    const token = await sign(signingKey.privateKey, { org: '' })
    await expect(verifyOrcaAccessToken({ token, getKey, issuer, audience })).resolves.toEqual({
      userId: 'user-123',
      profileId: 'profile-456',
      organizationId: ''
    })
  })

  it('refuses a non-string org', async () => {
    const token = await new jose.SignJWT({ prof: 'profile-456', org: 7 })
      .setProtectedHeader({ alg: 'ES256', kid: 'test-key' })
      .setIssuer(issuer)
      .setAudience(audience)
      .setSubject('user-123')
      .setExpirationTime('5m')
      .sign(signingKey.privateKey)
    await expectRefused(token)
  })

  it('refuses a token with the wrong audience', async () => {
    await expectRefused(await sign(signingKey.privateKey, { audience: 'someone-else' }))
  })

  it('refuses an expired token', async () => {
    await expectRefused(
      await sign(signingKey.privateKey, { expiresAt: Math.floor(Date.now() / 1000) - 3600 })
    )
  })

  it('refuses a token signed by another key', async () => {
    await expectRefused(await sign(otherKey.privateKey))
  })

  it('refuses a token with the wrong issuer', async () => {
    const token = await new jose.SignJWT({})
      .setProtectedHeader({ alg: 'ES256', kid: 'test-key' })
      .setIssuer('https://evil.example.com')
      .setAudience(audience)
      .setSubject('user-123')
      .setExpirationTime('5m')
      .sign(signingKey.privateKey)
    await expectRefused(token)
  })

  it('refuses a token without sub even when the signature is valid', async () => {
    await expectRefused(await sign(signingKey.privateKey, { sub: null }))
  })

  it('refuses a token whose sub is an empty string', async () => {
    await expectRefused(await sign(signingKey.privateKey, { sub: '' }))
  })

  it('refuses a token without exp even when the signature is valid', async () => {
    const token = await new jose.SignJWT({})
      .setProtectedHeader({ alg: 'ES256', kid: 'test-key' })
      .setIssuer(issuer)
      .setAudience(audience)
      .setSubject('user-123')
      .sign(signingKey.privateKey)
    await expectRefused(token)
  })

  it('refuses an unsigned alg none token', async () => {
    const token = new jose.UnsecuredJWT({ sub: 'user-123' })
      .setIssuer(issuer)
      .setAudience(audience)
      .setExpirationTime('5m')
      .encode()
    await expectRefused(token)
  })

  it('refuses an RS256-signed token even when its key is in the key set', async () => {
    const rsa = await jose.generateKeyPair('RS256')
    const rsaJwk = await jose.exportJWK(rsa.publicKey)
    const rsaGetKey = jose.createLocalJWKSet({
      keys: [{ ...rsaJwk, kid: 'test-key', alg: 'RS256', use: 'sig' }]
    })
    await expectRefused(await sign(rsa.privateKey, { alg: 'RS256' }), { getKey: rsaGetKey })
  })

  it('refuses garbage input', async () => {
    await expectRefused('not-a-jwt')
  })
})

describe('createOrcaJwks', () => {
  it('builds a key getter for an https URL', () => {
    const getKey = createOrcaJwks('https://login.example.com/.well-known/jwks.json')
    expect(typeof getKey).toBe('function')
  })

  it('throws for an http URL', () => {
    expect(() => createOrcaJwks('http://login.example.com/.well-known/jwks.json')).toThrow(
      'orca jwks url must be an https url'
    )
  })

  it('throws for an unparseable URL', () => {
    expect(() => createOrcaJwks('not a url')).toThrow('orca jwks url must be an https url')
  })
})
