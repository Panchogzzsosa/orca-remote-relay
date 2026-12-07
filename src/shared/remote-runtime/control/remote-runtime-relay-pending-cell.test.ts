import { expect, it } from 'vitest'
import { pairedRuntimeConnectionFromOffer } from '../pairing/paired-runtime-connection'
import type { RelayClientPlatform } from '../relay/client/relay-client-platform'
import { NODE_RELAY_CLIENT_PLATFORM } from '../relay/client/node/node-relay-client-platform'
import { relayRuntimeChannelOpener } from './remote-runtime-relay-authenticated-channel'
import { RelayRuntimeDialMemory } from './remote-runtime-relay-dial-memory'

it('dials a pending resume at its own cell once a refused resume left no other (R16-19)', async () => {
  // Settles on the dial itself: the cell its first socket is created for.
  let socketCreated: (host: string) => void = () => {}
  const dialedCell = new Promise<string>((resolve) => {
    socketCreated = resolve
  })
  const platform: RelayClientPlatform = {
    ...NODE_RELAY_CLIENT_PLATFORM,
    createSocket: (url) => {
      socketCreated(new URL(url).host)
      return { OPEN: 1, readyState: 0, bufferedAmount: 0, send: () => {}, close: () => {} }
    }
  }
  const reach = { cellUrl: 'https://c1.relay.test', relayHostId: 'H'.repeat(16) }
  const connection = pairedRuntimeConnectionFromOffer({
    endpoint: `orca-relay:${btoa(JSON.stringify({ ...reach, directorUrl: 'https://relay.test' }))}`,
    deviceToken: 'device-token',
    publicKeyB64: Buffer.alloc(32, 7).toString('base64')
  })
  const opener = relayRuntimeChannelOpener(connection, {
    platform,
    // The resume was refused and the offer stripped: only the pending credential and its cell.
    store: {
      entry: () => ({
        pendingResume: {
          token: 'pending-token',
          hash: 'pending-hash',
          reqId: 'r1',
          relay: { ...reach, cellUrl: 'https://c9.relay.test' }
        }
      }),
      save: () => {}
    },
    clientCapabilities: [],
    randomBytes: (length) => new Uint8Array(length),
    newId: () => 'id',
    credentialKeeper: 'host',
    memory: new RelayRuntimeDialMemory()
  })
  const ignore = (): void => {}
  const opened = opener({
    onTransportOpen: ignore,
    onAuthenticating: ignore,
    onAuthenticated: ignore,
    onText: ignore,
    onBinary: ignore,
    onAnswer: ignore,
    onClosed: ignore
  })
  // A refused opener fails here, before waiting on a socket it would never create.
  expect(opened.ok).toBe(true)
  expect(await dialedCell).toBe('c9.relay.test')
  if (opened.ok) {
    opened.channel.close()
  }
})
