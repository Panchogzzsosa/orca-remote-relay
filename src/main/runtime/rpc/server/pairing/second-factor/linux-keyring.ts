const REAL_KEYRING_BACKENDS: ReadonlySet<string> = new Set([
  'gnome_libsecret',
  'kwallet',
  'kwallet5',
  'kwallet6'
])

/** basic_text reports encryption as available, so the backend name decides, not availability. */
export function isRealKeyringBackend(backend: string): boolean {
  return REAL_KEYRING_BACKENDS.has(backend)
}

export class RelayCredentialStorageRefusedError extends Error {
  readonly reason = 'linux_keyring_not_real'

  constructor(backend: string | null) {
    super(
      `The Linux secret store is not a real keyring (${backend ?? 'unreadable'}), and basic_text is not safe for the Relay credential. Install and unlock gnome-keyring or kwallet, then restart Orca.`
    )
    this.name = 'RelayCredentialStorageRefusedError'
  }
}

/** Throws the typed refusal on Linux unless the selected backend is a real keyring. */
export function assertRelayCredentialStorable(options: {
  platform: NodeJS.Platform
  readBackend: () => string | null
}): void {
  if (options.platform !== 'linux') {
    return
  }
  const backend = options.readBackend()
  if (backend === null || !isRealKeyringBackend(backend)) {
    throw new RelayCredentialStorageRefusedError(backend)
  }
}
