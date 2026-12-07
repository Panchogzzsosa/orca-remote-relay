import { useState } from 'react'
import { useTranslate } from '@/i18n/use-translate'
import { Button } from '../../../ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle
} from '../../../ui/dialog'
import { SecondFactorPrompt } from './SecondFactorPrompt'

type PromptState = {
  state: 'required' | 'locked'
  invalidCode: boolean
  lockedSinceMs: number | null
  failure: string | null
}

/** A saved relay server waiting for the owner's code: the row's action and its prompt (R16-13). */
export function SavedRelaySecondFactorAction({
  environmentId,
  initialState,
  disabled,
  onVerified
}: {
  environmentId: string
  initialState: 'required' | 'locked'
  disabled: boolean
  /** The code passed: the row reconnects the server. */
  onVerified: () => void
}): React.JSX.Element {
  const t = useTranslate()
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [prompt, setPrompt] = useState<PromptState>(() => ({
    state: initialState,
    invalidCode: false,
    lockedSinceMs: initialState === 'locked' ? Date.now() : null,
    failure: null
  }))
  const submit = async (code: string): Promise<void> => {
    const verifySaved = window.api.runtimeEnvironments.relayPairing?.verifySaved
    if (!verifySaved) {
      return
    }
    setBusy(true)
    const result = await verifySaved({ selector: environmentId, code }).catch(() => null)
    setBusy(false)
    if (result?.ok) {
      setOpen(false)
      onVerified()
      return
    }
    setPrompt((previous) =>
      !result || result.state === 'failed'
        ? {
            ...previous,
            invalidCode: false,
            failure: t(
              'auto.components.settings.secondFactorPrompt.savedFailed',
              'Could not reach the other computer over Relay. Try again.'
            )
          }
        : {
            state: result.state,
            invalidCode: result.invalidCode === true,
            lockedSinceMs:
              result.state !== 'locked'
                ? null
                : previous.state === 'locked' && previous.lockedSinceMs !== null
                  ? previous.lockedSinceMs
                  : Date.now(),
            failure: null
          }
    )
  }
  return (
    <>
      <Button
        type="button"
        variant="ghost"
        size="xs"
        disabled={disabled}
        onClick={() => setOpen(true)}
      >
        {t('auto.components.settings.secondFactorPrompt.enterCode', 'Enter code…')}
      </Button>
      <Dialog open={open} onOpenChange={(next) => !busy && setOpen(next)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {t('auto.components.settings.serverList.secondFactorTitle', 'Enter your code')}
            </DialogTitle>
            <DialogDescription>
              {t(
                'auto.components.settings.secondFactorPrompt.savedDescription',
                'This server asks for a new code from your authenticator app before it reconnects.'
              )}
            </DialogDescription>
          </DialogHeader>
          <SecondFactorPrompt
            state={prompt.state}
            invalidCode={prompt.invalidCode}
            lockedSinceMs={prompt.lockedSinceMs}
            busy={busy}
            onSubmit={(code) => void submit(code)}
            onCancel={() => setOpen(false)}
          />
          {prompt.failure ? (
            <p role="alert" className="text-xs text-destructive">
              {prompt.failure}
            </p>
          ) : null}
        </DialogContent>
      </Dialog>
    </>
  )
}
