import { useEffect, useState, type MutableRefObject } from 'react'
import { toast } from 'sonner'
import { useTranslate } from '@/i18n/use-translate'
import { useAppStore } from '@/store/index'
import type { GlobalSettings } from '../../../../../../shared/settings/global-settings-types'
import type { PublicKnownRuntimeEnvironment } from '../../../../../../shared/remote-runtime/host-catalog/runtime-environments'
import type { RuntimeStatus } from '../../../../../../shared/remote-runtime/session-graph/runtime-session-contracts'
import { isRuntimeEnvironmentRemovalBlocked } from './runtime-environment-host-details'
import { defaultServerNameForAccessLink } from '../../../../../../shared/remote-runtime/host-catalog/runtime-host-default-name'
import { forgetCachedRuntimeHostDetails } from './use-runtime-environment-catalog'
import type { RuntimeHostAccessFailure } from '../../../runtime-access/RuntimeHostAccessFailureAlert'
import { warnWslHostServerStop } from '../../../sidebar/host-lifecycle/wsl-host-removal'
import { parseRelayAccessLink } from '../../../../../../shared/remote-runtime/pairing/remote-pairing-address'
import {
  RELAY_LINK_SPENT_ERROR_CODE,
  type RelayPairingResult
} from '../../../../../../shared/remote-runtime/pairing/relay-pairing-contract'
import type { VerifyAndAddRuntimeEnvironmentResult } from '../../../../../../shared/remote-runtime/pairing/remote-pairing-verification'

/** A relay link's pairing waiting for the owner's code; never holds the link, ticket or code. */
export type PendingSecondFactor = {
  attemptId: string
  state: 'required' | 'locked'
  invalidCode: boolean
  /** When this window first saw `locked`, for the countdown (R16-7). */
  lockedSinceMs: number | null
}

type RuntimeEnvironmentMutationActionParams = {
  settings: GlobalSettings
  allowLocalRuntime: boolean
  mountedRef: MutableRefObject<boolean>
  setAddServerFormOpen: (open: boolean) => void
  loadEnvironments: (verified?: {
    environmentId: string
    runtimeStatus: RuntimeStatus
  }) => Promise<void>
  connectEnvironment: (environment: PublicKnownRuntimeEnvironment) => Promise<boolean>
}

export function useRuntimeEnvironmentMutationActions({
  settings,
  allowLocalRuntime,
  mountedRef,
  setAddServerFormOpen,
  loadEnvironments,
  connectEnvironment
}: RuntimeEnvironmentMutationActionParams) {
  const t = useTranslate()
  const [isSaving, setIsSaving] = useState(false)
  const [removingId, setRemovingId] = useState<string | null>(null)
  const [removeError, setRemoveError] = useState<string | null>(null)
  const [name, setName] = useState('')
  const [pairingCode, setPairingCode] = useState('')
  const [addServerFailure, setAddServerFailure] = useState<RuntimeHostAccessFailure | null>(null)
  const [secondFactor, setSecondFactor] = useState<PendingSecondFactor | null>(null)
  const [relayLinksAccepted, setRelayLinksAccepted] = useState(false)
  useEffect(() => {
    let live = true
    void window.api.runtimeEnvironments.relayPairing
      ?.available()
      .then((available) => live && setRelayLinksAccepted(available))
      .catch(() => {})
    return () => {
      live = false
    }
  }, [])

  const closeAddServerForm = (): void => {
    if (isSaving) {
      return
    }
    if (secondFactor) {
      void window.api.runtimeEnvironments.relayPairing?.cancel({
        attemptId: secondFactor.attemptId
      })
      setSecondFactor(null)
    }
    setAddServerFormOpen(false)
    setName('')
    setPairingCode('')
    setAddServerFailure(null)
  }

  const finishVerifiedAdd = async (result: VerifyAndAddRuntimeEnvironmentResult): Promise<void> => {
    if (!result.ok) {
      if (mountedRef.current) {
        setAddServerFailure(result)
      }
      return
    }
    if (mountedRef.current) {
      setName('')
      setPairingCode('')
    }
    await loadEnvironments({
      environmentId: result.environment.id,
      runtimeStatus: result.runtimeStatus
    })
    if (result.updatedExisting && mountedRef.current) {
      toast.success(
        t(
          'auto.components.settings.RuntimeEnvironmentsPane.serverAlreadyPaired',
          'This server is already paired as {{value0}}; updated its connection.',
          { value0: result.environment.name }
        )
      )
    }
    if (!allowLocalRuntime) {
      const connected = await connectEnvironment(result.environment)
      // Rollback must not remove an existing server refreshed by this pairing.
      if (!connected && !result.updatedExisting) {
        await window.api.runtimeEnvironments.remove({ selector: result.environment.id })
        await loadEnvironments()
        return
      }
    } else if (!result.updatedExisting) {
      if (mountedRef.current) {
        toast.success(
          t(
            'auto.components.settings.RuntimeEnvironmentsPane.connectedNewProjectsRowMenuHint',
            'Connected to {{value0}}. To create new projects there by default, choose Open new projects here in its ⋯ menu.',
            { value0: result.environment.name }
          )
        )
      }
    }
    if (mountedRef.current) {
      setAddServerFormOpen(false)
    }
  }

  /** A relay pairing's answer: the code prompt again, a failure, or the saved server. */
  const applyRelayPairingResult = async (result: RelayPairingResult): Promise<void> => {
    if (!result.ok && result.kind === 'second-factor') {
      if (mountedRef.current) {
        setSecondFactor((previous) => ({
          attemptId: result.attemptId,
          state: result.state,
          invalidCode: result.invalidCode === true,
          lockedSinceMs:
            result.state !== 'locked'
              ? null
              : previous?.state === 'locked' && previous.lockedSinceMs !== null
                ? previous.lockedSinceMs
                : Date.now()
        }))
      }
      return
    }
    if (mountedRef.current) {
      setSecondFactor(null)
    }
    await finishVerifiedAdd(result)
  }

  const relayPairingInterrupted = (): VerifyAndAddRuntimeEnvironmentResult => ({
    ok: false,
    kind: 'connection-interrupted',
    errorCode: RELAY_LINK_SPENT_ERROR_CODE,
    message: t(
      'auto.components.settings.RuntimeEnvironmentsPane.relayPairingFailed',
      'Could not finish pairing over Relay. Ask the owner for a new access link from the other computer.'
    )
  })

  const submitSecondFactorCode = async (code: string): Promise<void> => {
    const pending = secondFactor
    const relayPairing = window.api.runtimeEnvironments.relayPairing
    if (!pending || !relayPairing) {
      return
    }
    setIsSaving(true)
    const result = await relayPairing
      .submitCode({ attemptId: pending.attemptId, code })
      .catch(() => relayPairingInterrupted())
    // finishVerifiedAdd reports its own failures; the busy state still ends.
    await applyRelayPairingResult(result).catch(() => {})
    if (mountedRef.current) {
      setIsSaving(false)
    }
  }

  const cancelSecondFactor = (): void => {
    if (secondFactor) {
      void window.api.runtimeEnvironments.relayPairing?.cancel({
        attemptId: secondFactor.attemptId
      })
    }
    setSecondFactor(null)
  }

  const addEnvironment = async (allowLoopback: boolean): Promise<void> => {
    const trimmedPairingCode = pairingCode.trim()
    const trimmedName =
      name.trim() ||
      defaultServerNameForAccessLink(trimmedPairingCode, useAppStore.getState().runtimeEnvironments)
    if (!trimmedName || !trimmedPairingCode) {
      toast.error(
        t(
          'auto.components.settings.RuntimeEnvironmentsPane.0c55a47480',
          'Name and pairing code are required.'
        )
      )
      return
    }
    setAddServerFailure(null)
    setIsSaving(true)
    try {
      const relayPairing = relayLinksAccepted
        ? window.api.runtimeEnvironments.relayPairing
        : undefined
      if (relayPairing && parseRelayAccessLink(trimmedPairingCode).ok) {
        // Fixed copy on a throw: the error text could name the link (R16-6).
        const started = await relayPairing
          .start({ name: trimmedName, pairingCode: trimmedPairingCode })
          .catch(() => null)
        // The link carries a single-use ticket: it leaves the form once main holds it (R16-3).
        if (mountedRef.current) {
          setPairingCode('')
        }
        await applyRelayPairingResult(started ?? relayPairingInterrupted())
        return
      }
      // Main distinguishes duplicate names from refreshing the same saved server.
      const result = await window.api.runtimeEnvironments.verifyAndAddFromPairingCode({
        name: trimmedName,
        pairingCode: trimmedPairingCode,
        allowLoopback
      })
      await finishVerifiedAdd(result)
    } catch (error) {
      if (mountedRef.current) {
        toast.error(
          error instanceof Error
            ? error.message
            : t(
                'auto.components.settings.RuntimeEnvironmentsPane.6cb6eae14f',
                'Failed to save runtime environment.'
              )
        )
      }
    } finally {
      if (mountedRef.current) {
        setIsSaving(false)
      }
    }
  }

  const removeEnvironment = async (
    environment: PublicKnownRuntimeEnvironment
  ): Promise<boolean> => {
    setRemovingId(environment.id)
    setRemoveError(null)
    try {
      if (isRuntimeEnvironmentRemovalBlocked(settings.activeRuntimeEnvironmentId, environment.id)) {
        if (mountedRef.current) {
          setRemoveError(
            t(
              'auto.components.settings.RuntimeEnvironmentsPane.removeDefaultServerRowMenuBlocked',
              'This server is the default host for new projects. Change the default from a server’s ⋯ menu before removing it.'
            )
          )
        }
        return false
      }
      const removal = await window.api.runtimeEnvironments.remove({ selector: environment.id })
      forgetCachedRuntimeHostDetails(environment.id)
      await loadEnvironments()
      // A WSL host whose Remove couldn't prove its server stopped says so instead of "Removed".
      if (mountedRef.current && !warnWslHostServerStop(removal?.serverStop)) {
        toast.success(
          t('auto.components.settings.RuntimeEnvironmentsPane.b5b5114cb0', 'Removed {{value0}}.', {
            value0: environment.name
          })
        )
      }
      return true
    } catch (error) {
      const message =
        error instanceof Error ? error.message : 'Failed to remove runtime environment.'
      if (mountedRef.current) {
        setRemoveError(message)
        toast.error(message)
      }
      return false
    } finally {
      if (mountedRef.current) {
        setRemovingId(null)
      }
    }
  }

  return {
    isSaving,
    removingId,
    removeError,
    setRemoveError,
    name,
    setName,
    pairingCode,
    setPairingCode,
    addServerFailure,
    setAddServerFailure,
    secondFactor,
    relayLinksAccepted,
    submitSecondFactorCode,
    cancelSecondFactor,
    closeAddServerForm,
    addEnvironment,
    removeEnvironment
  }
}
