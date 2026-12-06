import { z } from 'zod'

const httpsOrigin = z.string().refine(
  (value) => {
    try {
      const url = new URL(value)
      return url.protocol === 'https:' && url.origin === value
    } catch {
      return false
    }
  },
  { message: 'must be an https origin with no path or trailing slash' }
)

const httpsUrl = z.string().refine(
  (value) => {
    try {
      const url = new URL(value)
      return url.protocol === 'https:' && url.username === '' && url.password === ''
    } catch {
      return false
    }
  },
  { message: 'must be an https url without credentials' }
)

const envSchema = z.object({
  ORCA_HOME_RELAY_PORT: z.coerce.number().int().min(1).max(65535).default(8080),
  ORCA_HOME_RELAY_PUBLIC_ORIGIN: httpsOrigin,
  ORCA_HOME_RELAY_DATA_FILE: z.string().min(1),
  ORCA_HOME_RELAY_ORCA_ISSUER: httpsOrigin,
  ORCA_HOME_RELAY_ORCA_JWKS_URL: httpsUrl,
  ORCA_HOME_RELAY_ORCA_AUDIENCE: z.string().min(1)
})

export type HomeRelayConfig = {
  port: number
  publicOrigin: string
  dataFile: string
  orcaIssuer: string
  orcaJwksUrl: string
  orcaAudience: string
}

export function loadHomeRelayConfig(env: NodeJS.ProcessEnv): HomeRelayConfig {
  const parsed = envSchema.parse(env)
  return {
    port: parsed.ORCA_HOME_RELAY_PORT,
    publicOrigin: parsed.ORCA_HOME_RELAY_PUBLIC_ORIGIN,
    dataFile: parsed.ORCA_HOME_RELAY_DATA_FILE,
    orcaIssuer: parsed.ORCA_HOME_RELAY_ORCA_ISSUER,
    orcaJwksUrl: parsed.ORCA_HOME_RELAY_ORCA_JWKS_URL,
    orcaAudience: parsed.ORCA_HOME_RELAY_ORCA_AUDIENCE
  }
}
