// Node.js type-stripping requires the explicit .ts extension for relative imports.
import { statusLabel } from '../utils/status-label.ts'

export interface ProviderCapabilities {
  authMode?: string
  runtimeAvailable?: boolean
  runtimeAuthorized?: boolean
  directAuthorization?: boolean
  accountCreation?: boolean
  [key: string]: unknown
}

export interface ProviderItem {
  id: string
  driver: string
  name: string
  description: string
  authSchema: unknown
  authMode: string
  capabilities: ProviderCapabilities
  enabled: boolean
  status: string
  cloud: unknown
}

/**
 * Creation is an allow-list decision, not a success prediction. Per the user's
 * confirmed rule ("只要启动都是开放的，用户都可以使用"), an admin-enabled
 * provider is always selectable: runtimeAuthorized/directAuthorization/status
 * (AUTH_REQUIRED/UNVERIFIED/READY) describe the authorization runtime, never
 * selection eligibility. Only an admin-disabled provider or an explicitly
 * declared accountCreation===false capability blocks selection. Naming an auth
 * mode never changes availability; the concrete authorization form is resolved
 * by services/provider-catalog.ts, and the server remains the authority for
 * actual authorization outcomes.
 */
export function providerUnavailableReason(
  provider: Pick<ProviderItem, 'name' | 'enabled' | 'status' | 'authMode' | 'capabilities'>,
): string {
  const { name, enabled, status, capabilities } = provider
  if (!enabled) {
    // 展示服务端真实状态（已停用等），不吞掉状态词。
    return `${name}（${statusLabel(status)}）尚未启用。请由管理员完成配置后再试；当前不能创建存储空间。`
  }
  if (capabilities.accountCreation === false) {
    return `${name} 当前不可用（${statusLabel(status)}）：该存储类型声明不支持创建存储空间。`
  }
  return ''
}
