import { loadHomeRelayConfig } from './config.js'

try {
  const config = loadHomeRelayConfig(process.env)
  console.log(`relay-home config loaded for ${config.publicOrigin} (server not started yet)`)
} catch (error) {
  console.error('relay-home: invalid configuration')
  console.error(error instanceof Error ? error.message : error)
  process.exit(1)
}
