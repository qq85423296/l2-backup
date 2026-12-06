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
 * Creation is an allow-list decision, not a success prediction. Availability is
 * derived from the type metadata only: an admin-disabled provider is reported
 * with its server status, and only capabilities that are *explicitly* declared
 * missing can block selection. Naming an auth mode never changes availability;
 * the concrete authorization form is resolved by services/provider-catalog.ts,
 * and the server remains the authority for actual authorization outcomes.
 */
export function providerUnavailableReason(
  provider: Pick<ProviderItem, 'name' | 'enabled' | 'status' | 'authMode' | 'capabilities'>,
): string {
  const { name, enabled, status, capabilities } = provider
  if (!enabled) {
    // 展示服务端真实状态（已停用/待联调等），不吞掉状态词。
    return `${name}（${statusLabel(status)}）尚未启用。请由管理员完成配置后再试；当前不能创建存储空间。`
  }
  if (capabilities.accountCreation === false) {
    return `${name} 当前不可用（${statusLabel(status)}）：该存储类型声明不支持创建存储空间。`
  }
  if (capabilities.runtimeAuthorized === false) {
    return `${name} 当前不可用（${statusLabel(status)}）：运行时未完成授权。此页面不会生成二维码或模拟授权成功。`
  }
  if (capabilities.directAuthorization === false) {
    return `${name} 当前不可用（${statusLabel(status)}）：服务端尚未提供授权模块。`
  }
  return ''
}
