import { EventEmitter } from 'node:events'
import { describe, expect, it } from 'vitest'
import type WebSocket from 'ws'
import { HostDataLegRegistry } from './host-data-leg.js'
import { HostSessionRegistry } from './host-session.js'
import type { OrcaIdentity } from './orca-identity.js'

const IDENTITY: OrcaIdentity = { userId: 'user-1', profileId: 'profile-1', organizationId: 'org-1' }
const RELAY_HOST_ID = 'AAAAAAAAAAAAAAAA'

// An open socket that records nothing; enough for the registries' readyState checks.
function openSocket(): WebSocket {
  const socket = new EventEmitter() as EventEmitter & Record<string, unknown>
  Object.assign(socket, { OPEN: 1, CLOSED: 3, readyState: 1, close() {}, terminate() {} })
  return socket as unknown as WebSocket
}

// R5d-5: the attach guard refuses a pending connection whose control socket is no longer
// the session's live socket, even when its generation still matches (a rebind keeps it).
// Replacement closes pending clients first, so the server never reaches this state.
describe('host data leg attach guard', () => {
  // A live session at generation 1, and one pending connection admitted on either that
  // session's socket or another socket at the same generation (the stale state).
  function claimPending(admittedOnLiveControl: boolean) {
    const sessions = new HostSessionRegistry()
    const liveControl = openSocket()
    sessions.install({
      relayHostId: RELAY_HOST_ID,
      identity: IDENTITY,
      socket: liveControl,
      generation: 1,
      controlResumeSecret: 'secret'
    })
    const legs = new HostDataLegRegistry(() => () => {})
    const opened = legs.open({
      relayHostId: RELAY_HOST_ID,
      hostSocket: admittedOnLiveControl ? liveControl : openSocket(),
      generation: 1,
      client: openSocket(),
      nowMs: 0,
      attachDeadlineMs: 10_000,
      onAttach: () => {},
      onExpire: () => {}
    })
    const claim = legs.claim({
      ...opened,
      generation: 1,
      nowMs: 1,
      isCurrentControl: (relayHostId, hostSocket, generation) =>
        sessions.isCurrentControl(relayHostId, hostSocket, generation)
    })
    return { claim, pendingLeft: legs.size }
  }

  it('refuses a claim whose admitting control socket was replaced at the same generation', () => {
    expect(claimPending(false)).toEqual({ claim: null, pendingLeft: 1 })
  })

  it('accepts the same claim when the admitting control is still the live one', () => {
    const { claim, pendingLeft } = claimPending(true)
    expect(claim?.relayHostId).toBe(RELAY_HOST_ID)
    expect(pendingLeft).toBe(0)
  })
})
