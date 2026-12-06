import { ipcMain } from 'electron'
import type { IpcHandleRegistrar } from '../../lazy-ipc-handle-group'
import {
  SECOND_FACTOR_ENROLLMENT_CHANNELS,
  SecondFactorConfirmRequestSchema
} from '../../../../shared/remote-runtime/pairing/second-factor-enrollment-contract'
import type { SecondFactorEnrollment } from '../../../runtime/rpc/server/pairing/second-factor/second-factor-enrollment'

/** `loaded` is the startup read of the record; until it settles, status would report not enrolled. */
export function registerSecondFactorEnrollmentHandlers(
  enrollment: Pick<SecondFactorEnrollment, 'status' | 'enroll' | 'confirm' | 'reset'>,
  loaded: Promise<unknown>,
  ipc: IpcHandleRegistrar = ipcMain
): void {
  ipc.handle(SECOND_FACTOR_ENROLLMENT_CHANNELS.status, async () => {
    await loaded
    return enrollment.status()
  })
  ipc.handle(SECOND_FACTOR_ENROLLMENT_CHANNELS.enroll, async () => {
    await loaded
    return enrollment.enroll()
  })
  ipc.handle(SECOND_FACTOR_ENROLLMENT_CHANNELS.confirm, async (_event, input: unknown) => {
    const { code } = SecondFactorConfirmRequestSchema.parse(input)
    await loaded
    return enrollment.confirm(code)
  })
  ipc.handle(SECOND_FACTOR_ENROLLMENT_CHANNELS.reset, async () => {
    await loaded
    return enrollment.reset()
  })
}
