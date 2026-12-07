import { useState } from 'react'
import { useTranslate } from '@/i18n/use-translate'
import { Button } from '../../ui/button'
import { Checkbox } from '../../ui/checkbox'
import { DialogFooter } from '../../ui/dialog'
import { Input } from '../../ui/input'
import { Label } from '../../ui/label'
import { useOtpauthQr } from './use-otpauth-qr'

export type EnrollmentCodeError = 'invalid-code' | 'locked' | 'other' | null

export function EnrollmentQrStep({
  otpauthUri,
  error,
  busy,
  onConfirm,
  onCancel
}: {
  otpauthUri: string
  error: EnrollmentCodeError
  busy: boolean
  onConfirm: (code: string) => void
  onCancel: () => void
}): React.JSX.Element {
  const t = useTranslate()
  const { qrDataUrl, secret } = useOtpauthQr(otpauthUri)
  const [code, setCode] = useState('')
  const complete = /^\d{6}$/.test(code)
  return (
    <form
      className="space-y-4"
      onSubmit={(event) => {
        event.preventDefault()
        if (complete && !busy) {
          onConfirm(code)
        }
      }}
    >
      <div className="flex flex-col items-center gap-3">
        {qrDataUrl ? (
          <img
            src={qrDataUrl}
            alt={t(
              'auto.components.settings.remoteAccess.qrAlt',
              'QR code for your authenticator app'
            )}
            className="size-48 rounded-md bg-white"
          />
        ) : (
          <div className="size-48 rounded-md bg-muted" aria-hidden />
        )}
        {secret ? (
          <div className="space-y-1 text-center">
            <div className="text-xs text-muted-foreground">
              {t('auto.components.settings.remoteAccess.manualEntry', 'Or enter this key by hand')}
            </div>
            <code className="block break-all font-mono text-xs select-text">{secret}</code>
          </div>
        ) : null}
      </div>
      <div className="space-y-1.5">
        <Label htmlFor="remote-access-totp-code">
          {t('auto.components.settings.remoteAccess.codeLabel', 'Six-digit code')}
        </Label>
        <Input
          id="remote-access-totp-code"
          inputMode="numeric"
          autoComplete="off"
          maxLength={6}
          value={code}
          aria-invalid={error !== null}
          onChange={(event) => setCode(event.target.value.replace(/\D/g, ''))}
        />
        {error ? (
          <p role="alert" className="text-xs text-destructive">
            {error === 'invalid-code'
              ? t(
                  'auto.components.settings.remoteAccess.codeInvalid',
                  'That code is not right. Check the app and try again.'
                )
              : error === 'locked'
                ? t(
                    'auto.components.settings.remoteAccess.codeLocked',
                    'Too many wrong codes. Wait 15 minutes and try again.'
                  )
                : t(
                    'auto.components.settings.remoteAccess.codeFailed',
                    'Could not confirm the code.'
                  )}
          </p>
        ) : null}
      </div>
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onCancel}>
          {t('auto.components.settings.remoteAccess.cancel', 'Cancel')}
        </Button>
        <Button type="submit" disabled={!complete || busy}>
          {t('auto.components.settings.remoteAccess.confirm', 'Confirm')}
        </Button>
      </DialogFooter>
    </form>
  )
}

export function BackupCodesStep({
  backupCodes,
  onCopy,
  onDone
}: {
  backupCodes: string[]
  onCopy: () => void
  onDone: () => void
}): React.JSX.Element {
  const t = useTranslate()
  const [acknowledged, setAcknowledged] = useState(false)
  return (
    <div className="space-y-4">
      <ul className="grid grid-cols-2 gap-x-4 gap-y-1 rounded-md border border-border bg-muted/40 p-3">
        {backupCodes.map((backupCode, index) => (
          // Index key: the codes are shown once and never reorder.
          <li key={index} className="font-mono text-sm select-text">
            {backupCode}
          </li>
        ))}
      </ul>
      <div className="flex items-center gap-2">
        <Checkbox
          id="remote-access-backup-ack"
          checked={acknowledged}
          onCheckedChange={(next) => setAcknowledged(next === true)}
        />
        <Label htmlFor="remote-access-backup-ack" variant="dialog">
          {t('auto.components.settings.remoteAccess.saved', 'I saved these codes')}
        </Label>
      </div>
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onCopy}>
          {t('auto.components.settings.remoteAccess.copyCodes', 'Copy codes')}
        </Button>
        <Button type="button" disabled={!acknowledged} onClick={onDone}>
          {t('auto.components.settings.remoteAccess.done', 'Done')}
        </Button>
      </DialogFooter>
    </div>
  )
}
