import { useEffect, useState } from 'react'
import { Loader2 } from 'lucide-react'
import { useTranslate } from '@/i18n/use-translate'
import { LOCKOUT_MS } from '../../../../../../shared/remote-runtime/pairing/second-factor-enrollment-contract'
import { Button } from '../../../ui/button'
import { Input } from '../../../ui/input'
import { Label } from '../../../ui/label'
import { installWindowVisibilityInterval } from '@/lib/window-activity/window-visibility-interval'

export type SecondFactorPromptProps = {
  state: 'required' | 'locked'
  invalidCode: boolean
  /** When this window first saw `locked`; the host enforces the real end (R16-7). */
  lockedSinceMs: number | null
  busy: boolean
  onSubmit: (code: string) => void
  onCancel: () => void
}

function formatRemaining(ms: number): string {
  const totalSeconds = Math.ceil(ms / 1000)
  const minutes = Math.floor(totalSeconds / 60)
  const seconds = totalSeconds % 60
  return `${minutes}:${seconds.toString().padStart(2, '0')}`
}

/** The six-digit code a server reached over Relay asks for before it opens. */
export function SecondFactorPrompt({
  state,
  invalidCode,
  lockedSinceMs,
  busy,
  onSubmit,
  onCancel
}: SecondFactorPromptProps): React.JSX.Element {
  const t = useTranslate()
  const [code, setCode] = useState('')
  const [nowMs, setNowMs] = useState(Date.now)
  const lockEndsMs = state === 'locked' && lockedSinceMs !== null ? lockedSinceMs + LOCKOUT_MS : 0
  useEffect(() => {
    if (lockEndsMs === 0) {
      return
    }
    // A visible countdown ticks each second while shown, and stops once the lock ends.
    let uninstall = (): void => {}
    uninstall = installWindowVisibilityInterval({
      intervalMs: 1000,
      run: () => {
        const now = Date.now()
        setNowMs(now)
        if (now >= lockEndsMs) {
          uninstall()
        }
      }
    })
    return () => uninstall()
  }, [lockEndsMs])
  // Clamped: the tick clock may lag the moment the lock was first seen by up to a second.
  const remainingMs = Math.min(LOCKOUT_MS, Math.max(0, lockEndsMs - nowMs))
  const locked = remainingMs > 0
  const complete = /^\d{6}$/.test(code)

  return (
    <form
      className="space-y-4"
      onSubmit={(event) => {
        event.preventDefault()
        if (complete && !busy && !locked) {
          const submitted = code
          setCode('')
          onSubmit(submitted)
        }
      }}
    >
      <p className="text-sm text-muted-foreground">
        {t(
          'auto.components.settings.secondFactorPrompt.description',
          'Open the authenticator app on your phone and enter the code it shows for the other computer.'
        )}
      </p>
      <div className="space-y-1.5">
        <Label htmlFor="runtime-server-second-factor-code" variant="dialog">
          {t('auto.components.settings.secondFactorPrompt.codeLabel', 'Six-digit code')}
        </Label>
        <Input
          id="runtime-server-second-factor-code"
          inputMode="numeric"
          autoComplete="one-time-code"
          maxLength={6}
          value={code}
          disabled={busy || locked}
          aria-invalid={invalidCode || locked}
          aria-describedby={
            locked || invalidCode ? 'runtime-server-second-factor-error' : undefined
          }
          onChange={(event) => setCode(event.target.value.replace(/\D/g, ''))}
          variant="code"
          autoFocus
        />
        {locked ? (
          <p
            id="runtime-server-second-factor-error"
            role="alert"
            className="text-xs text-destructive"
          >
            {t(
              'auto.components.settings.secondFactorPrompt.locked',
              'Too many wrong codes. Try again in {{time}}.',
              { time: formatRemaining(remainingMs) }
            )}
          </p>
        ) : invalidCode ? (
          <p
            id="runtime-server-second-factor-error"
            role="alert"
            className="text-xs text-destructive"
          >
            {t(
              'auto.components.settings.secondFactorPrompt.invalid',
              'That code is not right. Check the app and try again.'
            )}
          </p>
        ) : null}
      </div>
      <div className="flex justify-end gap-2">
        <Button type="button" variant="ghost" size="sm" onClick={onCancel} disabled={busy}>
          {t('auto.components.settings.secondFactorPrompt.cancel', 'Cancel')}
        </Button>
        <Button type="submit" size="sm" disabled={!complete || busy || locked}>
          {busy ? <Loader2 className="animate-spin" /> : null}
          {t('auto.components.settings.secondFactorPrompt.verify', 'Verify')}
        </Button>
      </div>
    </form>
  )
}
