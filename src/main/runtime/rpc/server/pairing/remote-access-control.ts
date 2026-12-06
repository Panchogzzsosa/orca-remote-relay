import type {
  RemoteAccessDisableResult,
  RemoteAccessEnableResult,
  RemoteAccessStatus
} from '../../../../../shared/remote-runtime/pairing/remote-access-contract'
import type {
  SecondFactorEnrollmentStatus,
  SecondFactorResetResult
} from '../../../../../shared/remote-runtime/pairing/second-factor-enrollment-contract'
import type { MobileRelayStatusDetail } from '../../../../../shared/remote-runtime/relay/mobile-relay-status'
import type { GlobalSettings } from '../../../../../shared/settings/global-settings-types'
import type { DeviceEntry } from './device-entry'

export type RemoteAccessDevice = Pick<DeviceEntry, 'deviceId' | 'scope' | 'relayBinding'>

type RemoteAccessSetting = Pick<GlobalSettings, 'remoteAccessEnabled'>

export type RemoteAccessControlDeps = {
  /** 15a's SecondFactorEnrollment.status(), read as is: storage and supported are never recomputed here. */
  enrollmentStatus: () => SecondFactorEnrollmentStatus
  testSwitchOn: () => boolean
  relayStatus: () => MobileRelayStatusDetail
  /** The app settings store; null before it loads. */
  settings: () => {
    getSettings: () => RemoteAccessSetting
    updateSettingsAndFlush: (updates: RemoteAccessSetting) => Promise<unknown>
  } | null
  grants: {
    list: () => readonly RemoteAccessDevice[]
    /** revokeRuntimeAccess: removes the row, queues the Relay revoke and closes the device's sockets. */
    revoke: (deviceId: string) => boolean
  }
  log?: (line: string) => void
}

// A mint that passed the gate just before turn-off can bind after a pass lists the grants.
const REVOKE_PASSES = 3

/** R15b1: the "Allow remote access" flag, its turn-on gates and its turn-off revoke. */
export class RemoteAccessControl {
  private disabling = false
  private queue: Promise<unknown> = Promise.resolve()
  private readonly log: (line: string) => void

  constructor(private readonly deps: RemoteAccessControlDeps) {
    this.log = deps.log ?? ((line) => console.info(line))
  }

  /** R15b1-8, checked at each mint: the flag on, no turn-off running, and a current enrollment. */
  mayMintAccessLink(): boolean {
    if (this.disabling || !this.flag()) {
      return false
    }
    const enrollment = this.deps.enrollmentStatus()
    return enrollment.enrolled && enrollment.storage === 'ready'
  }

  async status(): Promise<RemoteAccessStatus> {
    const enrollment = this.deps.enrollmentStatus()
    return {
      available: this.deps.testSwitchOn(),
      supported: enrollment.supported,
      enabled: this.flag(),
      enrolled: enrollment.enrolled,
      relay: this.deps.relayStatus(),
      storage: enrollment.storage
    }
  }

  enable(): Promise<RemoteAccessEnableResult> {
    return this.enqueue(async () => {
      const refused = await this.enableRefusal()
      if (refused) {
        this.log(`[remote-access] turn on refused: ${refused}`)
        return { ok: false, reason: refused }
      }
      const settings = this.deps.settings()
      if (!settings) {
        return { ok: false, reason: 'settings-unavailable' }
      }
      try {
        await settings.updateSettingsAndFlush({ remoteAccessEnabled: true })
      } catch {
        this.log('[remote-access] turn on failed: save-failed')
        return { ok: false, reason: 'save-failed' }
      }
      this.log('[remote-access] turned on')
      return { ok: true }
    })
  }

  disable(): Promise<RemoteAccessDisableResult> {
    return this.enqueue(async () => {
      const settings = this.deps.settings()
      if (!settings) {
        return { ok: false, reason: 'settings-unavailable' }
      }
      this.disabling = true
      try {
        const { revoked, failed } = this.revokeRelayGrants()
        if (failed > 0) {
          this.log(`[remote-access] turn off failed: ${failed} relay grant(s) not revoked`)
          return { ok: false, reason: 'revoke-failed', failed }
        }
        try {
          await settings.updateSettingsAndFlush({ remoteAccessEnabled: false })
        } catch {
          this.log('[remote-access] turn off failed: save-failed')
          return { ok: false, reason: 'save-failed' }
        }
        this.log(`[remote-access] turned off; ${revoked} relay grant(s) revoked`)
        return { ok: true, revoked }
      } finally {
        this.disabling = false
      }
    })
  }

  /** R15b1-9: the 15a reset; with the flag on, it goes off first (fail closed), then the grants, then the enrollment. */
  resetEnrollment(reset: () => Promise<SecondFactorResetResult>): Promise<SecondFactorResetResult> {
    return this.enqueue(async () => {
      const settings = this.deps.settings()
      if (!settings || !this.flag()) {
        return reset()
      }
      this.disabling = true
      try {
        try {
          await settings.updateSettingsAndFlush({ remoteAccessEnabled: false })
        } catch {
          this.log('[remote-access] reset refused: save-failed')
          return { ok: false, reason: 'reset-failed' }
        }
        const { failed } = this.revokeRelayGrants()
        const result = await reset()
        if (!result.ok || failed === 0) {
          return result
        }
        this.log(`[remote-access] reset: ${failed} relay grant(s) not revoked`)
        return { ok: false, reason: 'revoke-failed', failed }
      } finally {
        this.disabling = false
      }
    })
  }

  private async enableRefusal(): Promise<
    Extract<RemoteAccessEnableResult, { ok: false }>['reason'] | null
  > {
    if (!this.deps.testSwitchOn()) {
      return 'test-switch-off'
    }
    const enrollment = this.deps.enrollmentStatus()
    if (!enrollment.supported) {
      return 'platform-unsupported'
    }
    if (enrollment.storage !== 'ready') {
      return 'storage-not-ready'
    }
    return enrollment.enrolled ? null : 'not-enrolled'
  }

  private revokeRelayGrants(): { revoked: number; failed: number } {
    let revoked = 0
    for (let pass = 0; pass < REVOKE_PASSES; pass++) {
      const result = this.revokeRelayGrantsOnce()
      revoked += result.revoked
      if (result.failed > 0 || result.revoked === 0) {
        return { revoked, failed: result.failed }
      }
    }
    return { revoked, failed: 0 }
  }

  private revokeRelayGrantsOnce(): { revoked: number; failed: number } {
    let listed: readonly RemoteAccessDevice[]
    try {
      listed = this.deps.grants.list()
    } catch {
      return { revoked: 0, failed: 1 }
    }
    const relayGrants = listed.filter((d) => d.scope === 'runtime' && d.relayBinding !== undefined)
    let revoked = 0
    let failed = 0
    for (const grant of relayGrants) {
      // An earlier revoke in this pass may have cascaded to this row already.
      if (!this.stillListed(grant.deviceId)) {
        continue
      }
      if (this.deps.grants.revoke(grant.deviceId)) {
        revoked += 1
      } else {
        failed += 1
      }
    }
    return { revoked, failed }
  }

  private stillListed(deviceId: string): boolean {
    try {
      return this.deps.grants.list().some((d) => d.deviceId === deviceId)
    } catch {
      // Unknown: let the revoke itself report.
      return true
    }
  }

  private flag(): boolean {
    return this.deps.settings()?.getSettings().remoteAccessEnabled === true
  }

  private enqueue<T>(run: () => Promise<T>): Promise<T> {
    const next = this.queue.then(run, run)
    this.queue = next.catch(() => undefined)
    return next
  }
}
