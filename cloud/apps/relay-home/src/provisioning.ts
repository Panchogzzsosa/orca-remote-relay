import { RELAY_PROTOCOL_LIMITS } from '@orca-cloud/relay-contract/protocol-limits'
import { OpaqueIdSchema, RelayHostIdSchema } from '@orca-cloud/relay-contract'
import { Hono } from 'hono'
import { bodyLimit } from 'hono/body-limit'
import { createMiddleware } from 'hono/factory'
import { z } from 'zod'
import {
  RELAY_HOST_OWNER_CONFLICT_MESSAGE,
  type HomeRelayCredentialStore
} from './credential-store.js'
import type { OrcaIdentity } from './orca-identity.js'

const BEARER_RE = /^Bearer ([^\s]+)$/
const INVITE_MAX_LIFETIME_MS = 10 * 60 * 1000
const RESUME_MAX_LIFETIME_MS = 30 * 24 * 60 * 60 * 1000

// No owner field: the owner comes only from the verified token. zod drops unknown keys,
// so an ownerSub in the body is never read. A host credential carries no relay device;
// a client credential (invite or resume) must name the relay device the Mac paired.
const ProvisionFieldsSchema = {
  relayHostId: RelayHostIdSchema,
  // sha256 base64url without padding. Refuses a plaintext bearer by shape.
  credentialHash: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  expiresAtMs: z.number().int()
}
const ProvisionRequestSchema = z.union([
  z.object({
    ...ProvisionFieldsSchema,
    kind: z.literal('host'),
    // Absent only: the key with any value, null included, is refused.
    relayDeviceId: z.never().optional()
  }),
  z.object({
    ...ProvisionFieldsSchema,
    kind: z.enum(['invite', 'resume']),
    relayDeviceId: OpaqueIdSchema
  })
])

// Host-level: every credential of the host is revoked (R5d-3).
const RevokeRequestSchema = z.object({ relayHostId: RelayHostIdSchema })

// The refusal for a host the caller does not own, the same body for provision and revoke.
const NOT_OWNER_STATUS = 409
const NOT_OWNER_BODY = { error: 'relay_host_owned_by_another_account' } as const

type Env = { Variables: { identity: OrcaIdentity } }

// POST /v1/provision: the Mac installs its host credential and mints client
// invites. Only hashes cross the wire; the owner is the verified Orca token's sub.
// POST /v1/revoke: the owner revokes a host; closeHost ends its live sockets.
export function createProvisioningRoutes(args: {
  store: HomeRelayCredentialStore
  verifyIdentity: (token: string) => Promise<OrcaIdentity>
  now: () => number
  log: (line: string) => void
  closeHost: (relayHostId: string) => void
}): Hono<Env> {
  const app = new Hono<Env>()
  // Authenticate before reading any body. Every refusal is a bare 401; the bearer and
  // the verification error are never logged.
  const requireIdentity = createMiddleware<Env>(async (context, next) => {
    const bearer = BEARER_RE.exec(context.req.header('authorization') ?? '')?.[1]
    if (!bearer) {
      return context.body(null, 401)
    }
    let identity: OrcaIdentity
    try {
      identity = await args.verifyIdentity(bearer)
    } catch {
      return context.body(null, 401)
    }
    context.set('identity', identity)
    await next()
  })
  // Same limit and response as the director route.
  const limit = bodyLimit({
    maxSize: RELAY_PROTOCOL_LIMITS.maxHttpBodyBytes,
    onError: (context) => context.json({ error: 'request_too_large' }, 413)
  })
  app.post('/v1/provision', requireIdentity, limit, async (context) => {
    const body = ProvisionRequestSchema.safeParse(await context.req.json().catch(() => null))
    if (!body.success) {
      return context.json({ error: 'invalid_request' }, 400)
    }
    const { relayHostId, kind, credentialHash, expiresAtMs } = body.data
    const relayDeviceId = body.data.kind === 'host' ? null : body.data.relayDeviceId
    const nowMs = args.now()
    const maxLifetimeMs = kind === 'invite' ? INVITE_MAX_LIFETIME_MS : RESUME_MAX_LIFETIME_MS
    if (expiresAtMs <= nowMs || expiresAtMs > nowMs + maxLifetimeMs) {
      return context.json({ error: 'invalid_request' }, 400)
    }
    let credentialVersion: number
    try {
      credentialVersion = args.store.provision({
        relayHostId,
        kind,
        relayDeviceId,
        credentialHash,
        expiresAtMs,
        ownerSub: context.get('identity').userId
      })
    } catch (error) {
      if (error instanceof Error && error.message === RELAY_HOST_OWNER_CONFLICT_MESSAGE) {
        return context.json(NOT_OWNER_BODY, NOT_OWNER_STATUS)
      }
      // Fixed message; the error may carry the hash in a constraint message, so it is
      // neither returned nor logged.
      return context.json({ error: 'internal_error' }, 500)
    }
    args.log(`relay-home: provisioned relayHostId=${relayHostId} kind=${kind}`)
    return context.json({ credentialVersion }, 201)
  })
  // Same identity check as provision: the owner is the verified sub, never the body. A
  // host with no credentials is refused like a foreign one, so the route says no more
  // than provision does.
  app.post('/v1/revoke', requireIdentity, limit, async (context) => {
    const body = RevokeRequestSchema.safeParse(await context.req.json().catch(() => null))
    if (!body.success) {
      return context.json({ error: 'invalid_request' }, 400)
    }
    const { relayHostId } = body.data
    try {
      if (!args.store.ownsHost(relayHostId, context.get('identity').userId)) {
        return context.json(NOT_OWNER_BODY, NOT_OWNER_STATUS)
      }
      args.store.revoke(relayHostId)
    } catch {
      return context.json({ error: 'internal_error' }, 500)
    }
    args.closeHost(relayHostId)
    args.log(`relay-home: revoked relayHostId=${relayHostId} kind=host`)
    return context.json({ revoked: true }, 200)
  })
  return app
}
