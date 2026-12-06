import { z } from 'zod'
import { lazyZodSchema } from '../../schema/lazy-zod-schema'

/**
 * The host keeps a relay-paired desktop's resume credential itself (D4): it pushes the credential it
 * minted, waits for the desktop to keep it, installs it with Relay, then says it committed. The
 * desktop never calls a pairing method for it.
 */
export const RELAY_RESUME_CREDENTIAL_PUSH = 'relay.resumeCredential'
export const RELAY_RESUME_CREDENTIAL_KEPT = 'relay.resumeCredentialKept'

function isHttpsOrigin(value: string): boolean {
  try {
    const parsed = new URL(value)
    return parsed.protocol === 'https:' && parsed.origin === value
  } catch {
    return false
  }
}

const ReqIdSchema = lazyZodSchema(() => z.string().min(1).max(128))

export const RelayResumeCredentialPushSchema = lazyZodSchema(() =>
  z.discriminatedUnion('stage', [
    z
      .object({
        type: z.literal(RELAY_RESUME_CREDENTIAL_PUSH),
        v: z.literal(1),
        stage: z.literal('pending'),
        reqId: ReqIdSchema,
        token: z.string().regex(/^[A-Za-z0-9_-]{43}$/)
      })
      .strict(),
    z
      .object({
        type: z.literal(RELAY_RESUME_CREDENTIAL_PUSH),
        v: z.literal(1),
        stage: z.literal('committed'),
        reqId: ReqIdSchema,
        version: z.number().int().positive(),
        relay: z
          .object({
            cellUrl: z.string().refine(isHttpsOrigin),
            relayHostId: z.string().regex(/^[A-Za-z0-9_-]{16}$/)
          })
          .strict()
      })
      .strict(),
    z
      .object({
        type: z.literal(RELAY_RESUME_CREDENTIAL_PUSH),
        v: z.literal(1),
        stage: z.literal('failed'),
        reqId: ReqIdSchema
      })
      .strict()
  ])
)

export type RelayResumeCredentialPush = z.infer<typeof RelayResumeCredentialPushSchema>

export const RelayResumeCredentialKeptSchema = lazyZodSchema(() =>
  z
    .object({ type: z.literal(RELAY_RESUME_CREDENTIAL_KEPT), v: z.literal(1), reqId: ReqIdSchema })
    .strict()
)

/** The JSON object in `plaintext` when it names `type`; null for anything else, RPC frames included. */
export function parseTypedFrame(plaintext: string, type: string): unknown {
  if (!plaintext.includes(type)) {
    return null
  }
  try {
    const value: unknown = JSON.parse(plaintext)
    return typeof value === 'object' && value !== null && 'type' in value && value.type === type
      ? value
      : null
  } catch {
    return null
  }
}
