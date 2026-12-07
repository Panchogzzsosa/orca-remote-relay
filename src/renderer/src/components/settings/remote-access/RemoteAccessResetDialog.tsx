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

export function RemoteAccessResetDialog({
  open,
  onCancel,
  onConfirm
}: {
  open: boolean
  onCancel: () => void
  onConfirm: () => void
}): React.JSX.Element {
  const t = useTranslate()
  return (
    <Dialog open={open} onOpenChange={(next) => (next ? undefined : onCancel())}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>
            {t('auto.components.settings.remoteAccess.resetTitle', 'Reset the second factor?')}
          </DialogTitle>
          <DialogDescription>
            {t(
              'auto.components.settings.remoteAccess.resetDescription',
              'Remote access turns off and every linked device must pair again.'
            )}
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onCancel}>
            {t('auto.components.settings.remoteAccess.cancel', 'Cancel')}
          </Button>
          <Button type="button" variant="destructive" onClick={onConfirm}>
            {t('auto.components.settings.remoteAccess.reset', 'Reset')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
