import { useTranslate } from '@/i18n/use-translate'
import { useAppStore } from '@/store/index'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle
} from '../../../ui/dialog'
import { RuntimeHostAccessForm } from '../../../runtime-access/RuntimeHostAccessForm'
import type { RuntimeHostAccessFailure } from '../../../runtime-access/RuntimeHostAccessFailureAlert'
import { SecondFactorPrompt } from '../remote-access/SecondFactorPrompt'
import type { PendingSecondFactor } from '../catalog/use-runtime-environment-mutation-actions'

const ignoreCode = (_code: string): void => {}
const ignore = (): void => {}

type RuntimeAddServerDialogProps = {
  open: boolean
  name: string
  accessLink: string
  busy: boolean
  failure: RuntimeHostAccessFailure | null
  onNameChange: (value: string) => void
  onAccessLinkChange: (value: string) => void
  onClose: () => void
  onCloseAutoFocus: (event: Event) => void
  onSubmit: (allowLoopback: boolean) => void
  acceptRelayLinks?: boolean
  /** A relay link's pairing waiting for the owner's code; the prompt replaces the form. */
  secondFactor?: PendingSecondFactor | null
  onSubmitSecondFactor?: (code: string) => void
  onCancelSecondFactor?: () => void
}

export function RuntimeAddServerDialog({
  open,
  name,
  accessLink,
  busy,
  failure,
  onNameChange,
  onAccessLinkChange,
  onClose,
  onCloseAutoFocus,
  onSubmit,
  acceptRelayLinks = false,
  secondFactor = null,
  onSubmitSecondFactor = ignoreCode,
  onCancelSecondFactor = ignore
}: RuntimeAddServerDialogProps): React.JSX.Element {
  const t = useTranslate()
  const takenNames = useAppStore((state) => state.runtimeEnvironments)
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) {
          onClose()
        }
      }}
    >
      <DialogContent scrollable onCloseAutoFocus={onCloseAutoFocus}>
        <DialogHeader>
          <DialogTitle>
            {secondFactor
              ? t('auto.components.settings.serverList.secondFactorTitle', 'Enter your code')
              : t('auto.components.settings.serverList.addTitle', 'Add server')}
          </DialogTitle>
          <DialogDescription>
            {secondFactor
              ? t(
                  'auto.components.settings.serverList.secondFactorDescription',
                  'The other computer asks for a code before this one can connect over Relay.'
                )
              : t(
                  'auto.components.settings.serverList.addDescriptionShort',
                  'Paste the access link from Share this computer on the other machine.'
                )}
          </DialogDescription>
        </DialogHeader>
        {secondFactor ? (
          <SecondFactorPrompt
            state={secondFactor.state}
            invalidCode={secondFactor.invalidCode}
            lockedSinceMs={secondFactor.lockedSinceMs}
            busy={busy}
            onSubmit={onSubmitSecondFactor}
            onCancel={onCancelSecondFactor}
          />
        ) : (
          <RuntimeHostAccessForm
            name={name}
            takenNames={takenNames}
            accessLink={accessLink}
            busy={busy}
            failure={failure}
            onNameChange={onNameChange}
            onAccessLinkChange={onAccessLinkChange}
            onCancel={onClose}
            onSubmit={onSubmit}
            acceptRelayLinks={acceptRelayLinks}
          />
        )}
      </DialogContent>
    </Dialog>
  )
}
