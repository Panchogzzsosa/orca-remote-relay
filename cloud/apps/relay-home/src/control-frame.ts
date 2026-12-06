import type WebSocket from 'ws'
import type { RawData } from 'ws'

const FORCE_CLOSE_MS = 1_000

// Control frames are JSON objects tagged with `type`; the contract schemas are strict
// and omit `type`. Accept a frame only when its type matches exactly, then hand the
// rest to the schema (same rule as production host-session-registry.ts `payload`).
export function untypedFrame(raw: RawData, expectedType: string): unknown {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw.toString())
  } catch {
    // Not JSON: the caller's schema refuses null, which refuses the frame.
    return null
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return null
  }
  const { type, ...rest } = parsed as Record<string, unknown>
  return type === expectedType ? rest : null
}

export function sendTypedFrame(socket: WebSocket, type: string, message: object): void {
  socket.send(JSON.stringify({ type, ...message }))
}

// Sends the close frame now and terminates a peer that never answers it.
export function closeControlSocket(socket: WebSocket, code: number, reason: string): void {
  if (socket.readyState === socket.CLOSED) {
    return
  }
  const timer = setTimeout(() => {
    if (socket.readyState !== socket.CLOSED) {
      socket.terminate()
    }
  }, FORCE_CLOSE_MS)
  timer.unref()
  socket.once('close', () => clearTimeout(timer))
  if (socket.readyState === socket.OPEN) {
    socket.close(code, reason)
  }
}

// Waits for the next frame. If none arrives in time or the socket closes first, the
// listener is removed; on timeout, onTimeout runs.
export function awaitNextFrame(
  socket: WebSocket,
  timeoutMs: number,
  onFrame: (raw: RawData, isBinary: boolean) => void,
  onTimeout: () => void
): void {
  const cleanup = (): void => {
    clearTimeout(timer)
    socket.off('message', handle)
    socket.off('close', cleanup)
  }
  const handle = (raw: RawData, isBinary: boolean): void => {
    cleanup()
    onFrame(raw, isBinary)
  }
  const timer = setTimeout(() => {
    cleanup()
    onTimeout()
  }, timeoutMs)
  timer.unref()
  socket.on('message', handle)
  socket.once('close', cleanup)
}

// Runs one step of a socket handshake. A throw (for example a store failure) closes
// this socket with 1011 and is logged by error name only, so it neither crashes the
// relay nor leaks a bearer that a message might carry.
export function guardSocketStep(
  socket: WebSocket,
  log: (line: string) => void,
  step: () => void
): void {
  try {
    step()
  } catch (error) {
    log(`relay-home: internal-error name=${error instanceof Error ? error.name : 'unknown'}`)
    closeControlSocket(socket, 1011, 'relay internal error')
  }
}
