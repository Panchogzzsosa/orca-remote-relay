import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import type { HostChallenge, HostChallengeAck } from '@orca-cloud/relay-contract/control-messages'
import {
  buildHostChallengePlaintext,
  buildHostProofMacInput,
  buildHostProofTranscript
} from '@orca-cloud/relay-contract/host-proof-transcript'
import nacl from 'tweetnacl'
import type { OrcaIdentity } from './orca-identity.js'

// The host must answer within this window; the desktop refuses a wider one
// (relay-host-proof.ts MAX_HOST_PROOF_CHALLENGE_WINDOW_MS).
export const HOST_CHALLENGE_WINDOW_MS = 10_000

export function decodeCanonicalBase64(value: string, bytes: number): Uint8Array | null {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    return null
  }
  const decoded = Buffer.from(value, 'base64')
  return decoded.length === bytes && decoded.toString('base64') === value ? decoded : null
}

// The relay host id is derived from the host key, so a hello cannot claim another host's id.
export function relayHostIdForKey(hostPublicKey: Uint8Array): string {
  return createHash('sha256').update(hostPublicKey).digest('base64url').slice(0, 16)
}

export type IssuedHostChallenge = {
  frame: HostChallenge
  // True only for the right challenge id, a 32-byte proof, inside the window.
  verify(ack: HostChallengeAck, nowMs: number): boolean
}

// Seals a random secret to the host key with the transcript that binds this relay,
// the account identity and the hello. Only the holder of the host secret key can
// return the HMAC (production: host-session-registry.ts beginProof).
export function issueHostChallenge(args: {
  relayOrigin: string
  identity: OrcaIdentity
  relayHostId: string
  hostPublicKey: Uint8Array
  assignmentEpoch: number
  previousGeneration: number | undefined
  resumeRequested: boolean
  nowMs: number
}): IssuedHostChallenge {
  const ephemeral = nacl.box.keyPair()
  const challengeNonce = randomBytes(nacl.box.nonceLength)
  const challengeSecret = randomBytes(32)
  const challengeId = randomUUID()
  const expiresAt = args.nowMs + HOST_CHALLENGE_WINDOW_MS
  const transcript = buildHostProofTranscript({
    relayOrigin: args.relayOrigin,
    relayEphemeralPublicKey: ephemeral.publicKey,
    challengeNonce,
    challengeId,
    issuedAt: args.nowMs,
    expiresAt,
    userId: args.identity.userId,
    profileId: args.identity.profileId,
    organizationId: args.identity.organizationId,
    relayHostId: args.relayHostId,
    hostPublicKey: args.hostPublicKey,
    assignmentEpoch: args.assignmentEpoch,
    previousGeneration: args.previousGeneration,
    resumeRequested: args.resumeRequested
  })
  const ciphertext = nacl.box(
    buildHostChallengePlaintext(transcript, challengeSecret),
    challengeNonce,
    args.hostPublicKey,
    ephemeral.secretKey
  )
  const expectedProof = createHmac('sha256', challengeSecret)
    .update(buildHostProofMacInput(transcript))
    .digest()
  return {
    frame: {
      challengeId,
      relayEphemeralPublicKeyB64: Buffer.from(ephemeral.publicKey).toString('base64'),
      nonceB64: Buffer.from(challengeNonce).toString('base64'),
      ciphertextB64: Buffer.from(ciphertext).toString('base64'),
      expiresAt
    },
    verify(ack, nowMs) {
      const proof = decodeCanonicalBase64(ack.proofB64, 32)
      return (
        ack.challengeId === challengeId &&
        proof !== null &&
        nowMs <= expiresAt &&
        timingSafeEqual(proof, expectedProof)
      )
    }
  }
}
