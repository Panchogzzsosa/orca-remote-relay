import { ipcMain } from 'electron'
import type { IpcHandleRegistrar } from '../../lazy-ipc-handle-group'
import { REMOTE_ACCESS_CHANNELS } from '../../../../shared/remote-runtime/pairing/remote-access-contract'
import type { RemoteAccessControl } from '../../../runtime/rpc/server/pairing/remote-access-control'

/** `loaded` is the enrollment's startup read; until it settles, turn-on would read not enrolled. */
export function registerRemoteAccessHandlers(
  control: Pick<RemoteAccessControl, 'status' | 'enable' | 'disable'>,
  loaded: Promise<unknown>,
  ipc: IpcHandleRegistrar = ipcMain
): void {
  ipc.handle(REMOTE_ACCESS_CHANNELS.status, async () => {
    await loaded
    return control.status()
  })
  ipc.handle(REMOTE_ACCESS_CHANNELS.enable, async () => {
    await loaded
    return control.enable()
  })
  ipc.handle(REMOTE_ACCESS_CHANNELS.disable, async () => {
    await loaded
    return control.disable()
  })
}
