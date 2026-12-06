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

export async function verifyOrcaAccessToken(args: {
  token: string
  getKey: JWTVerifyGetKey
  issuer: string
  audience: string
}): Promise<{ userId: string }> {
  let sub: unknown
  try {
    const { payload } = await jwtVerify(args.token, args.getKey, {
      algorithms: ALLOWED_ALGORITHMS,
      issuer: args.issuer,
      audience: args.audience,
      requiredClaims: ['exp', 'sub']
    })
    sub = payload.sub
  } catch {
    throw new OrcaIdentityError()
  }
  if (typeof sub !== 'string' || sub.length === 0) {
    throw new OrcaIdentityError()
  }
  return { userId: sub }
}
