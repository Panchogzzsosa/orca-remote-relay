import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from 'jose'

// Why: the Orca issuer publishes a single P-256 key. Accepting any other algorithm
// widens the attack surface (alg confusion), so ES256 is the only one allowed.
const ALLOWED_ALGORITHMS = ['ES256']

const REFUSED_MESSAGE = 'orca identity token refused'

export class OrcaIdentityError extends Error {
  constructor() {
    // Why: the message is fixed and no cause is kept. jose's claim errors carry the
    // decoded payload, so attaching them would let a logged error leak token claims.
    super(REFUSED_MESSAGE)
    this.name = 'OrcaIdentityError'
  }
}

export function createOrcaJwks(jwksUrl: string): JWTVerifyGetKey {
  let url: URL
  try {
    url = new URL(jwksUrl)
  } catch {
    throw new Error('orca jwks url must be an https url')
  }
  if (url.protocol !== 'https:') {
    throw new Error('orca jwks url must be an https url')
  }
  return createRemoteJWKSet(url)
}

export type OrcaIdentity = { userId: string; profileId: string; organizationId: string }

function nonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0
}

// Fails closed: sub and prof must be non-empty strings and org must be present as a
// string. The host challenge transcript binds all three. An empty org is valid:
// production uses it for personal accounts (relay host-session-registry.ts `org ?? ''`).
export async function verifyOrcaAccessToken(args: {
  token: string
  getKey: JWTVerifyGetKey
  issuer: string
  audience: string
}): Promise<OrcaIdentity> {
  let claims: { sub: unknown; prof: unknown; org: unknown }
  try {
    const { payload } = await jwtVerify(args.token, args.getKey, {
      algorithms: ALLOWED_ALGORITHMS,
      issuer: args.issuer,
      audience: args.audience,
      requiredClaims: ['exp', 'sub']
    })
    claims = { sub: payload.sub, prof: payload.prof, org: payload.org }
  } catch {
    throw new OrcaIdentityError()
  }
  const { sub, prof, org } = claims
  if (!nonEmptyString(sub) || !nonEmptyString(prof) || typeof org !== 'string') {
    throw new OrcaIdentityError()
  }
  return { userId: sub, profileId: prof, organizationId: org }
}
