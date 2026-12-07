import { describe, expect, it } from 'vitest'
import {
  createRemoteRuntimeClientHandshake,
  noteRemoteRuntimeCloseBeforeReady,
  observeRemoteRuntimeHostStatusCapabilities,
  withRemoteRuntimeFramingFallback,
  type RemoteRuntimeClientHandshake
} from '../remote-runtime-client-framing'
import { RemoteRuntimeClientError } from '../remote-runtime-client-error'
import { E2EE_V2_AES256GCM_RUNTIME_CAPABILITY } from './device-key-capability'
import { remoteRuntimeSocketCloseError } from './second-factor-close'

function aesHost(fill: number): string {
  const host = Buffer.alloc(32, fill).toString('base64')
  observeRemoteRuntimeHostStatusCapabilities(host, {
    runtimeId: 'runtime-1',
    capabilities: [E2EE_V2_AES256GCM_RUNTIME_CAPABILITY]
  })
  return host
}

function offersAes(host: string): boolean {
  return createRemoteRuntimeClientHandshake(host, { probeV2: true })
    .helloText()
    .includes('aes-256-gcm')
}

async function dialClosedWith(host: string, reason: string) {
  const dialed: RemoteRuntimeClientHandshake[] = []
  const outcome = await withRemoteRuntimeFramingFallback(host, {
    attempt: async (handshake) => {
      dialed.push(handshake)
      if (dialed.length === 1) {
        throw remoteRuntimeSocketCloseError(4001, Buffer.from(reason), { closeCode: 4001 })
      }
      return 'redialed'
    },
    readStatus: async () => {
      throw new Error('no status check expected')
    }
  }).catch((error: unknown) => error)
  return { dialed, outcome }
}

describe('second-factor close on 4001 (R16-4)', () => {
  it.each(['locked', 'second-factor-expired'])(
    "a '%s' close keeps AES-256-GCM support and never redials on XSalsa20",
    async (reason) => {
      const host = aesHost(reason === 'locked' ? 1 : 2)
      noteRemoteRuntimeCloseBeforeReady(host, 4001, reason)
      expect(offersAes(host)).toBe(true)

      const { dialed, outcome } = await dialClosedWith(host, reason)
      expect(dialed).toHaveLength(1)
      expect(outcome).toBeInstanceOf(RemoteRuntimeClientError)
      expect((outcome as RemoteRuntimeClientError).code).toBe(
        reason === 'locked' ? 'second_factor_locked' : 'second_factor_expired'
      )
      expect(offersAes(host)).toBe(true)
    }
  )

  it('an unsupported-hello 4001 still drops AES and redials on XSalsa20', async () => {
    const host = aesHost(3)
    const { dialed, outcome } = await dialClosedWith(host, 'unsupported hello')
    expect(outcome).toBe('redialed')
    expect(dialed).toHaveLength(2)
    expect(dialed[1]!.helloText()).not.toContain('aes-256-gcm')

    const other = aesHost(4)
    noteRemoteRuntimeCloseBeforeReady(other, 4001, 'unsupported hello')
    expect(offersAes(other)).toBe(false)
  })
})
