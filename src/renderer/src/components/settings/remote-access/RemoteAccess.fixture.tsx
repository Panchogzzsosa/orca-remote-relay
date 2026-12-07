import type { RemoteAccessStatus } from '../../../../../shared/remote-runtime/pairing/remote-access-contract'
import { defineFixture } from '../../../component-fixtures/component-fixture'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle
} from '../../ui/dialog'
import { BackupCodesStep, EnrollmentQrStep } from './EnrollmentSteps'
import { RemoteAccessView, type RemoteAccessViewProps } from './RemoteAccessView'

const base: RemoteAccessStatus = {
  available: true,
  supported: true,
  enabled: false,
  enrolled: true,
  relay: { status: 'offline' },
  storage: 'ready'
}
const noop = (): void => undefined

function view(
  status: Partial<RemoteAccessStatus> | null,
  extra: Partial<RemoteAccessViewProps> = {}
): React.JSX.Element {
  return (
    <RemoteAccessView
      status={status ? { ...base, ...status } : null}
      pending={null}
      notice={null}
      onToggle={noop}
      onCopyLink={noop}
      onRetryDisable={noop}
      onReset={noop}
      {...extra}
    />
  )
}

export const hidden = defineFixture({
  width: 560,
  render: () => view({ available: false })
})
export const off = defineFixture({ width: 560, render: () => view({ enrolled: false }) })
export const onConnected = defineFixture({
  width: 560,
  render: () => view({ enabled: true, relay: { status: 'registered' } })
})
export const onConnecting = defineFixture({
  width: 560,
  render: () => view({ enabled: true, relay: { status: 'connecting' } })
})
export const onUnreachable = defineFixture({
  width: 560,
  render: () => view({ enabled: true, relay: { status: 'offline' } })
})
export const storageUnavailable = defineFixture({
  width: 560,
  render: () => view({ enrolled: false, storage: 'unavailable' })
})
export const storageUnreadable = defineFixture({
  width: 560,
  render: () => view({ enrolled: false, storage: 'unreadable' })
})
export const revokeFailed = defineFixture({
  width: 560,
  render: () =>
    view(
      { enabled: true, relay: { status: 'registered' } },
      { notice: { kind: 'disable-revoke-failed' } }
    )
})

// Seeded sample values only; none is a real secret.
const SAMPLE_URI =
  'otpauth://totp/Orca:remote-access?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Orca&algorithm=SHA1&digits=6&period=30'

export const enrollmentQr = defineFixture({
  width: 480,
  render: () => (
    <Dialog open>
      <DialogContent className="sm:max-w-md" showCloseButton={false}>
        <DialogHeader>
          <DialogTitle>Set up your authenticator</DialogTitle>
          <DialogDescription>
            Scan the QR code with an authenticator app, then enter the six-digit code it shows.
          </DialogDescription>
        </DialogHeader>
        <EnrollmentQrStep
          otpauthUri={SAMPLE_URI}
          error="invalid-code"
          busy={false}
          onConfirm={noop}
          onCancel={noop}
        />
      </DialogContent>
    </Dialog>
  )
})

export const backupCodes = defineFixture({
  width: 480,
  render: () => (
    <Dialog open>
      <DialogContent className="sm:max-w-md" showCloseButton={false}>
        <DialogHeader>
          <DialogTitle>Save your backup codes</DialogTitle>
          <DialogDescription>Each code works once. They are shown only now.</DialogDescription>
        </DialogHeader>
        <BackupCodesStep
          backupCodes={Array.from({ length: 10 }, (_, i) => `AAAA-${String(1000 + i)}`)}
          onCopy={noop}
          onDone={noop}
        />
      </DialogContent>
    </Dialog>
  )
})
