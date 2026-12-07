import { useCallback, useEffect, useState } from 'react'
import { toast } from 'sonner'
import { useMountedRef } from '@/hooks/useMountedRef'
import { useTranslate } from '@/i18n/use-translate'
import type {
  RemoteAccessEnableResult,
  RemoteAccessStatus
} from '../../../../../shared/remote-runtime/pairing/remote-access-contract'
import { RemoteAccessResetDialog } from './RemoteAccessResetDialog'
import { RemoteAccessView, type RemoteAccessNotice } from './RemoteAccessView'
import { SecondFactorEnrollmentDialog } from './SecondFactorEnrollmentDialog'

const requestEnable = (): Promise<RemoteAccessEnableResult | null> =>
  window.api.mobile.remoteAccess.enable().catch(() => null)

type Pending = 'enable' | 'disable' | 'copy' | 'reset' | null

/** "Allow remote access": the toggle, access link, relay state and second-factor enrollment. */
export function RemoteAccessSection(): React.JSX.Element | null {
  const t = useTranslate()
  const mountedRef = useMountedRef()
  const [status, setStatus] = useState<RemoteAccessStatus | null>(null)
  const [pending, setPending] = useState<Pending>(null)
  const [notice, setNotice] = useState<RemoteAccessNotice | null>(null)
  const [enrolling, setEnrolling] = useState(false)
  const [confirmingReset, setConfirmingReset] = useState(false)

  const refresh = useCallback(async (): Promise<void> => {
    const next = await window.api.mobile.remoteAccess.status().catch(() => null)
    if (next && mountedRef.current) {
      setStatus(next)
    }
  }, [mountedRef])

  useEffect(() => {
    void refresh()
    const unsubscribe = window.api.mobile.onRelayStatusChanged((relay) => {
      setStatus((current) => (current ? { ...current, relay } : current))
    })
    window.addEventListener('focus', refresh)
    return () => {
      unsubscribe()
      window.removeEventListener('focus', refresh)
    }
  }, [refresh])

  const enable = async (): Promise<RemoteAccessEnableResult | null> => {
    setPending('enable')
    const result = await requestEnable()
    if (!mountedRef.current) {
      return null
    }
    setPending(null)
    await refresh()
    return result
  }

  const handleToggleOn = async (): Promise<void> => {
    setNotice(null)
    const result = await enable()
    if (
      result?.ok === false &&
      (result.reason === 'not-enrolled' || result.reason === 'storage-not-ready')
    ) {
      setEnrolling(true)
    } else if (result?.ok !== true && mountedRef.current) {
      setNotice({ kind: 'error' })
    }
  }

  const handleDisable = async (): Promise<void> => {
    setNotice(null)
    setPending('disable')
    const result = await window.api.mobile.remoteAccess.disable().catch(() => null)
    if (!mountedRef.current) {
      return
    }
    setPending(null)
    if (result && !result.ok && result.reason === 'revoke-failed') {
      setNotice({ kind: 'disable-revoke-failed' })
    } else if (!result?.ok) {
      setNotice({ kind: 'error' })
    }
    await refresh()
  }

  const handleCopyLink = async (): Promise<void> => {
    setNotice(null)
    setPending('copy')
    // Relay only: copying the link must never open an inbound port on this computer.
    const offer = await window.api.mobile
      .getRuntimePairingUrl({ relayOnly: true })
      .catch(() => null)
    try {
      if (offer?.available && offer.relayAccessLink) {
        await window.api.ui.writeClipboardText(offer.relayAccessLink)
        toast.success(t('auto.components.settings.remoteAccess.copiedLink', 'Copied access link.'))
      } else if (offer && !offer.available && offer.guidance) {
        setNotice({ kind: 'guidance', text: offer.guidance })
      } else {
        setNotice({ kind: 'error' })
      }
    } catch {
      toast.error(t('auto.components.settings.remoteAccess.copyFailed', 'Failed to copy.'))
    }
    if (mountedRef.current) {
      setPending(null)
    }
  }

  const handleReset = async (): Promise<void> => {
    setConfirmingReset(false)
    setNotice(null)
    setPending('reset')
    const result = await window.api.mobile.secondFactorEnrollment.reset().catch(() => null)
    if (!mountedRef.current) {
      return
    }
    setPending(null)
    if (result && !result.ok && result.reason === 'revoke-failed') {
      setNotice({ kind: 'reset-revoke-failed' })
    } else if (!result?.ok) {
      setNotice({ kind: 'error' })
    }
    await refresh()
  }

  return (
    <>
      <RemoteAccessView
        status={status}
        pending={pending}
        notice={notice}
        onToggle={(next) => void (next ? handleToggleOn() : handleDisable())}
        onCopyLink={() => void handleCopyLink()}
        onRetryDisable={() => void handleDisable()}
        onReset={() => setConfirmingReset(true)}
      />
      <SecondFactorEnrollmentDialog
        open={enrolling}
        onClose={() => {
          setEnrolling(false)
          void refresh()
        }}
        onConfirmed={() => {
          void enable().then((result) => {
            if (result?.ok !== true && mountedRef.current) {
              setNotice({ kind: 'error' })
            }
          })
        }}
      />
      <RemoteAccessResetDialog
        open={confirmingReset}
        onCancel={() => setConfirmingReset(false)}
        onConfirm={() => void handleReset()}
      />
    </>
  )
}
