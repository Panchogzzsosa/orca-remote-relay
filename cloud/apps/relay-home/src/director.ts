import { ASSIGNMENT_LIMITS } from '@orca-cloud/relay-contract/assignment-invariants'
import {
  ResolveRequestSchema,
  type ResolveResponse
} from '@orca-cloud/relay-contract/director-messages'
import { RELAY_PROTOCOL_LIMITS } from '@orca-cloud/relay-contract/protocol-limits'
import { Hono } from 'hono'

// A home relay is a single cell that never moves, so its assignment epoch never
// changes. Clients only compare epochs to accept a newer move, which never comes.
export const HOME_RELAY_ASSIGNMENT_EPOCH = 1

// Routing only: the director names this relay as the cell. It does not check the
// resume token; admission happens on the socket (controller ruling R4).
export function createDirectorRoutes(args: { publicOrigin: string; now: () => number }): Hono {
  const app = new Hono()
  app.post('/v1/resolve', async (context) => {
    const declaredLength = Number(context.req.header('content-length') ?? 0)
    if (declaredLength > RELAY_PROTOCOL_LIMITS.maxHttpBodyBytes) {
      return context.json({ error: 'request_too_large' }, 413)
    }
    // Malformed JSON is a bad request, the same as a body that fails the schema.
    const body = ResolveRequestSchema.safeParse(await context.req.json().catch(() => null))
    if (!body.success) {
      return context.json({ error: 'invalid_request' }, 400)
    }
    const response: ResolveResponse = {
      v: 1,
      cellUrl: args.publicOrigin,
      assignmentEpoch: HOME_RELAY_ASSIGNMENT_EPOCH,
      leaseExpiresAt: args.now() + ASSIGNMENT_LIMITS.activityLeaseMs
    }
    return context.json(response)
  })
  return app
}
