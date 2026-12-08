import { z } from 'zod'
import { toRuntimeExecutionHostId } from '../../../shared/execution-host/execution-host'
import { lazyZodSchema } from '../../../shared/schema/lazy-zod-schema'
import type { RuntimeRpcResponse } from '../../../shared/remote-runtime/rpc/runtime-rpc-envelope'
import type { MobileRelayServerWorktreeRow } from '../../../shared/remote-runtime/relay/mobile-relay-hosts-contract'

// Default pages stop at 200; the phone has no pagination.
const SERVER_WORKTREE_LIMIT = 10_000
// Stay below the phone 30s timeout so hung servers can fall back to cached rows.
export const SERVER_FETCH_TIMEOUT_MS = 5_000

const WorktreePsReplySchema = lazyZodSchema(() =>
  z.object({ worktrees: z.array(z.looseObject({})) })
)

/** Collapse server-relative local/SSH hosts to the server id, matching the desktop sidebar. */
function stampServerWorktreeRows<Row extends { hostId?: string }>(
  environmentId: string,
  rows: readonly Row[]
): (Row & { hostId: `runtime:${string}` })[] {
  const hostId = toRuntimeExecutionHostId(environmentId)
  return rows.map((row) => ({ ...row, hostId }))
}

/** A server's rows as one desktop worktree.ps answered them, and when that call was sent. */
export type FetchedServerWorktreeRows = {
  rows: MobileRelayServerWorktreeRow[]
  sentAt: number
}

/** Every row of a server, read as the desktop; null when it did not answer with rows. */
export async function fetchServerWorktreeRows(
  environmentId: string,
  call: (method: 'worktree.ps', params: unknown) => Promise<RuntimeRpcResponse<unknown>>
): Promise<FetchedServerWorktreeRows | null> {
  // performance.now() before sending, so any change heard after it outdates these rows.
  const sentAt = performance.now()
  const response = await call('worktree.ps', {
    limit: SERVER_WORKTREE_LIMIT,
    supportsWorktreeVisibilitySourceDefaults: true
  }).catch((error: unknown) => {
    console.log('[paired-server-diag] worktree.ps THREW', String(error).slice(0, 300))
    return null
  })
  // DIAG-TEMP: remove before commit
  console.log(
    '[paired-server-diag] worktree.ps reply ok=',
    response?.ok,
    'error=',
    JSON.stringify((response as { error?: unknown } | null)?.error ?? null).slice(0, 400),
    'resultKeys=',
    response?.ok ? Object.keys((response.result ?? {}) as object).join(',') : '-'
  )
  const reply = response?.ok ? WorktreePsReplySchema.safeParse(response.result) : null
  if (response?.ok && reply && !reply.success) {
    console.log(
      '[paired-server-diag] worktree.ps schema issue',
      reply.error.issues
        .slice(0, 2)
        .map((issue) => `${issue.path.join('.')}: ${issue.message}`)
        .join(' | ')
        .slice(0, 400)
    )
  }
  return reply?.success
    ? { rows: stampServerWorktreeRows(environmentId, reply.data.worktrees), sentAt }
    : null
}
