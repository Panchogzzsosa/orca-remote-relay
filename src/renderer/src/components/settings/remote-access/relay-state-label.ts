import type { Translate } from '@/i18n/use-translate'
import type { MobileRelayStatus } from '../../../../../shared/remote-runtime/relay/mobile-relay-status'

export function relayStateLabel(status: MobileRelayStatus, t: Translate): string {
  switch (status) {
    case 'registered':
      return t('auto.components.settings.remoteAccess.relayConnected', 'Connected')
    case 'offline':
      return t('auto.components.settings.remoteAccess.relayUnreachable', 'Relay unreachable')
    case 'connecting':
    case 'standby':
    case 'draining':
      return t('auto.components.settings.remoteAccess.relayConnecting', 'Connecting')
  }
}
