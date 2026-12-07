import { KeyRound, Link2 } from 'lucide-react'
import { useTranslate } from '@/i18n/use-translate'
import type { RemoteAccessStatus } from '../../../../../shared/remote-runtime/pairing/remote-access-contract'
import { Button } from '../../ui/button'
import { Switch } from '../../ui/switch'
import { relayStateLabel } from './relay-state-label'

export type RemoteAccessNotice =
  | { kind: 'disable-revoke-failed' }
  | { kind: 'reset-revoke-failed' }
  | { kind: 'guidance'; text: string }
  | { kind: 'error' }

export type RemoteAccessViewProps = {
  status: RemoteAccessStatus | null
  // The action in flight; the toggle and buttons wait for it.
  pending: 'enable' | 'disable' | 'copy' | 'reset' | null
  notice: RemoteAccessNotice | null
  onToggle: (next: boolean) => void
  onCopyLink: () => void
  onRetryDisable: () => void
  onReset: () => void
}

/** Renders nothing unless the dev switch is on and this is macOS. */
export function RemoteAccessView({
  status,
  pending,
  notice,
  onToggle,
  onCopyLink,
  onRetryDisable,
  onReset
}: RemoteAccessViewProps): React.JSX.Element | null {
  const t = useTranslate()
  if (!status || !status.available || !status.supported) {
    return null
  }
  const busy = pending !== null
  const storageUnavailable = status.storage === 'unavailable'
  return (
    <div data-settings-section="remote-access" className="scroll-mt-8 space-y-2">
      <h3 className="border-x border-transparent px-4 text-xs font-medium text-muted-foreground">
        {t('auto.components.settings.remoteAccess.heading', 'Remote access')}
      </h3>
      <div className="space-y-2 rounded-lg border border-border bg-card px-4 py-3">
        <div className="flex items-center gap-3">
          <div className="min-w-0 flex-1">
            <div className="text-sm font-medium">
              {t('auto.components.settings.remoteAccess.title', 'Allow remote access')}
            </div>
            <div className="text-xs text-muted-foreground">
              {t(
                'auto.components.settings.remoteAccess.description',
                'Let a Linux machine reach this computer through the relay. Each link needs your authenticator code.'
              )}
            </div>
          </div>
          <Switch
            aria-label={t('auto.components.settings.remoteAccess.title', 'Allow remote access')}
            checked={status.enabled}
            disabled={busy || (!status.enabled && storageUnavailable)}
            pending={
              pending === 'enable' ? 'turning-on' : pending === 'disable' ? 'saving' : undefined
            }
            onCheckedChange={onToggle}
          />
        </div>
        {status.enabled ? (
          <div className="flex items-center gap-3 border-t border-border pt-2">
            <div
              role="status"
              className={
                status.relay.status === 'offline'
                  ? 'min-w-0 flex-1 text-xs text-destructive'
                  : 'min-w-0 flex-1 text-xs text-muted-foreground'
              }
            >
              {relayStateLabel(status.relay.status, t)}
            </div>
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={busy}
              onClick={onCopyLink}
              className="shrink-0"
            >
              <Link2 aria-hidden />
              {t('auto.components.settings.remoteAccess.copyLink', 'Copy access link')}
            </Button>
          </div>
        ) : null}
        <SecondFactorRow status={status} busy={busy} onReset={onReset} />
        {notice ? <NoticeText notice={notice} busy={busy} onRetryDisable={onRetryDisable} /> : null}
      </div>
    </div>
  )
}

function SecondFactorRow({
  status,
  busy,
  onReset
}: {
  status: RemoteAccessStatus
  busy: boolean
  onReset: () => void
}): React.JSX.Element {
  const t = useTranslate()
  let text: string
  let canReset = false
  if (status.storage === 'unavailable') {
    text = t(
      'auto.components.settings.remoteAccess.storageUnavailable',
      'Secure storage is unavailable. The second factor is not loaded.'
    )
  } else if (status.storage === 'unreadable') {
    text = t(
      'auto.components.settings.remoteAccess.storageUnreadable',
      'The saved second factor cannot be read. Reset it to enroll again.'
    )
    canReset = true
  } else if (status.enrolled) {
    text = t('auto.components.settings.remoteAccess.enrolled', 'Authenticator app enrolled.')
    canReset = true
  } else {
    text = t(
      'auto.components.settings.remoteAccess.notEnrolled',
      'No authenticator app enrolled. Turning this on starts enrollment.'
    )
  }
  return (
    <div className="flex items-center gap-3 border-t border-border pt-2">
      <KeyRound aria-hidden className="size-4 shrink-0 text-muted-foreground" />
      <div className="min-w-0 flex-1 text-xs text-muted-foreground">{text}</div>
      {canReset ? (
        <Button
          type="button"
          variant="outline"
          size="xs"
          disabled={busy}
          onClick={onReset}
          className="shrink-0"
        >
          {t('auto.components.settings.remoteAccess.reset', 'Reset')}
        </Button>
      ) : null}
    </div>
  )
}

function NoticeText({
  notice,
  busy,
  onRetryDisable
}: {
  notice: RemoteAccessNotice
  busy: boolean
  onRetryDisable: () => void
}): React.JSX.Element {
  const t = useTranslate()
  if (notice.kind === 'guidance') {
    return <p className="text-xs text-muted-foreground">{notice.text}</p>
  }
  const retry = (
    <Button type="button" variant="outline" size="xs" disabled={busy} onClick={onRetryDisable}>
      {t('auto.components.settings.remoteAccess.retry', 'Retry')}
    </Button>
  )
  if (notice.kind === 'error') {
    return (
      <p role="alert" className="text-xs text-destructive">
        {t('auto.components.settings.remoteAccess.error', 'That did not work. Try again.')}
      </p>
    )
  }
  return (
    <div role="alert" className="flex items-center gap-3 text-xs text-destructive">
      <p className="min-w-0 flex-1">
        {notice.kind === 'disable-revoke-failed'
          ? t(
              'auto.components.settings.remoteAccess.disableRevokeFailed',
              'Remote access is still on. Some relay grants could not be removed.'
            )
          : t(
              'auto.components.settings.remoteAccess.resetRevokeFailed',
              'The enrollment was reset and remote access is off, but the relay grants could not all be removed.'
            )}
      </p>
      {retry}
    </div>
  )
}
