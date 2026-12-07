import { useEffect, useState } from 'react'
import { toast } from 'sonner'
import { useMountedRef } from '@/hooks/useMountedRef'
import { useTranslate } from '@/i18n/use-translate'
import { Button } from '../../ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle
} from '../../ui/dialog'
import { BackupCodesStep, EnrollmentQrStep, type EnrollmentCodeError } from './EnrollmentSteps'

type Step =
  | { kind: 'starting' }
  | { kind: 'failed'; unreadable: boolean }
  | { kind: 'scan'; otpauthUri: string }
  | { kind: 'codes'; backupCodes: string[] }

type Props = {
  open: boolean
  onClose: () => void
  // Runs once the second factor is confirmed, so the caller can turn remote access on.
  onConfirmed: () => void
}

// The flow is mounted only while open, so closing drops the URI, codes and code field from state.
export function SecondFactorEnrollmentDialog({
  open,
  onClose,
  onConfirmed
}: Props): React.JSX.Element | null {
  return open ? <EnrollmentFlow onClose={onClose} onConfirmed={onConfirmed} /> : null
}

function EnrollmentFlow({ onClose, onConfirmed }: Omit<Props, 'open'>): React.JSX.Element {
  const t = useTranslate()
  const mountedRef = useMountedRef()
  const [step, setStep] = useState<Step>({ kind: 'starting' })
  const [error, setError] = useState<EnrollmentCodeError>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let cancelled = false
    void window.api.mobile.secondFactorEnrollment
      .enroll()
      .then((result) => {
        if (!cancelled) {
          setStep(
            result.ok
              ? { kind: 'scan', otpauthUri: result.otpauthUri }
              : { kind: 'failed', unreadable: result.reason === 'enrollment-unreadable' }
          )
        }
      })
      .catch(() => {
        if (!cancelled) {
          setStep({ kind: 'failed', unreadable: false })
        }
      })
    return () => {
      cancelled = true
    }
  }, [])

  const confirm = async (code: string): Promise<void> => {
    setBusy(true)
    setError(null)
    const result = await window.api.mobile.secondFactorEnrollment
      .confirm({ code })
      .catch(() => null)
    if (!mountedRef.current) {
      return
    }
    setBusy(false)
    if (result?.ok) {
      setStep({ kind: 'codes', backupCodes: result.backupCodes })
      onConfirmed()
    } else if (result?.reason === 'invalid-code' || result?.reason === 'locked') {
      setError(result.reason)
    } else {
      setError('other')
    }
  }

  const copyCodes = async (backupCodes: string[]): Promise<void> => {
    try {
      await window.api.ui.writeClipboardText(backupCodes.join('\n'))
      toast.success(t('auto.components.settings.remoteAccess.copiedCodes', 'Copied backup codes.'))
    } catch {
      toast.error(t('auto.components.settings.remoteAccess.copyFailed', 'Failed to copy.'))
    }
  }

  const onCodesStep = step.kind === 'codes'
  return (
    <Dialog
      open
      onOpenChange={(next) => {
        // The backup codes show once, so only Done closes that step.
        if (!next && !onCodesStep) {
          onClose()
        }
      }}
    >
      <DialogContent className="sm:max-w-md" scrollable showCloseButton={!onCodesStep}>
        <DialogHeader>
          <DialogTitle>
            {onCodesStep
              ? t('auto.components.settings.remoteAccess.codesTitle', 'Save your backup codes')
              : t('auto.components.settings.remoteAccess.enrollTitle', 'Set up your authenticator')}
          </DialogTitle>
          <DialogDescription>
            {onCodesStep
              ? t(
                  'auto.components.settings.remoteAccess.codesDescription',
                  'Each code works once if you lose your authenticator. They are shown only now.'
                )
              : t(
                  'auto.components.settings.remoteAccess.enrollDescription',
                  'Scan the QR code with an authenticator app, then enter the six-digit code it shows.'
                )}
          </DialogDescription>
        </DialogHeader>
        {step.kind === 'scan' ? (
          <EnrollmentQrStep
            otpauthUri={step.otpauthUri}
            error={error}
            busy={busy}
            onConfirm={(code) => void confirm(code)}
            onCancel={onClose}
          />
        ) : step.kind === 'codes' ? (
          <BackupCodesStep
            backupCodes={step.backupCodes}
            onCopy={() => void copyCodes(step.backupCodes)}
            onDone={onClose}
          />
        ) : (
          <>
            <p
              className="text-sm text-muted-foreground"
              role={step.kind === 'failed' ? 'alert' : 'status'}
            >
              {step.kind === 'failed'
                ? step.unreadable
                  ? t(
                      'auto.components.settings.remoteAccess.enrollUnreadable',
                      'The saved second factor cannot be read. Close this and use Reset in Remote access.'
                    )
                  : t(
                      'auto.components.settings.remoteAccess.enrollFailed',
                      'Enrollment could not start. Close this and try again.'
                    )
                : t(
                    'auto.components.settings.remoteAccess.enrollStarting',
                    'Preparing enrollment...'
                  )}
            </p>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={onClose}>
                {t('auto.components.settings.remoteAccess.cancel', 'Cancel')}
              </Button>
            </DialogFooter>
          </>
        )}
      </DialogContent>
    </Dialog>
  )
}
