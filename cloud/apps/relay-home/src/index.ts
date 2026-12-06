import { loadHomeRelayConfig, type HomeRelayConfig } from './config.js'
import { HomeRelayCredentialStore } from './credential-store.js'
import { createOrcaJwks, verifyOrcaAccessToken } from './orca-identity.js'
import { createHomeRelayServer } from './server.js'

let config: HomeRelayConfig
try {
  config = loadHomeRelayConfig(process.env)
} catch (error) {
  console.error('relay-home: invalid configuration')
  console.error(error instanceof Error ? error.message : error)
  process.exit(1)
}

const store = new HomeRelayCredentialStore(config.dataFile)
// Built once at boot: the key getter caches the issuer's key set across requests.
const getKey = createOrcaJwks(config.orcaJwksUrl)
const verifyIdentity = (token: string) =>
  verifyOrcaAccessToken({
    token,
    getKey,
    issuer: config.orcaIssuer,
    audience: config.orcaAudience
  })
const server = createHomeRelayServer({
  config,
  store,
  verifyIdentity,
  log: (line) => console.log(line)
})

let stopping = false
async function stop(): Promise<void> {
  if (stopping) {
    return
  }
  stopping = true
  await server.close()
  store.close()
}

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, () => {
    stop().then(
      () => process.exit(0),
      (error: unknown) => {
        console.error('relay-home: shutdown failed', error instanceof Error ? error.message : '')
        process.exit(1)
      }
    )
  })
}

await server.listen()
console.log(`relay-home: listening on port ${server.port()} for ${config.publicOrigin}`)
