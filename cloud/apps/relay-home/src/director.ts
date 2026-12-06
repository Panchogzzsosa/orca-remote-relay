import { ASSIGNMENT_LIMITS } from '@orca-cloud/relay-contract/assignment-invariants'
import {
  ResolveRequestSchema,
  type ResolveResponse
} from '@orca-cloud/relay-contract/director-messages'
import { RELAY_PROTOCOL_LIMITS } from '@orca-cloud/relay-contract/protocol-limits'
import { Hono } from 'hono'
import { bodyLimit } from 'hono/body-limit'
import { RELAY_HOME_ASSIGNMENT_EPOCH } from './assignment-epoch.js'

// Routing only: the director names this relay as the cell. It does not check the
// resume token; admission happens on the socket (controller ruling R4).
export function createDirectorRoutes(args: { publicOrigin: string; now: () => number }): Hono {
  const app = new Hono()
  // bodyLimit checks a declared content-length and also counts a chunked body as it
  // streams, so a body with no declared length cannot exceed the limit either.
  const limit = bodyLimit({
    maxSize: RELAY_PROTOCOL_LIMITS.maxHttpBodyBytes,
    onError: (context) => context.json({ error: 'request_too_large' }, 413)
  })
  app.post('/v1/resolve', limit, async (context) => {
    // Malformed JSON is a bad request, the same as a body that fails the schema.
    const body = ResolveRequestSchema.safeParse(await context.req.json().catch(() => null))
    if (!body.success) {
      return context.json({ error: 'invalid_request' }, 400)
    }
    const response: ResolveResponse = {
      v: 1,
      cellUrl: args.publicOrigin,
      assignmentEpoch: RELAY_HOME_ASSIGNMENT_EPOCH,
      leaseExpiresAt: args.now() + ASSIGNMENT_LIMITS.activityLeaseMs
    }
    return context.json(response)
  })
  return app
}
