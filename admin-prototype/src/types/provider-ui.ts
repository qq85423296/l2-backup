// 通用 Provider 行为解析：只依据类型元数据（authMode / authSchema / capabilities）
// 推导界面行为，前端不包含、也不识别任何具体存储供应商品牌或 ID。
// 本文件保持零服务依赖，便于 Node 直跑测试（Node.js type-stripping 需显式 .ts 后缀）。
import type { ProviderCapabilities, ProviderItem } from './provider.ts'

export type { ProviderCapabilities, ProviderItem }

/** 授权交互形态，由 Provider 元数据推导；后端可用 capabilities.authUi 显式覆盖。 */
export type ProviderAuthUi = 'none' | 'interactive' | 'local-runtime'
/** 任务加密策略：fixed = 该类型任务固定加密；optional = 可选加密。 */
export type ProviderEncryptionPolicy = 'fixed' | 'optional'

export interface ResolvedProviderUi {
  providerId: string
  /** 服务端返回的 Provider 定义；为空表示元数据暂不可用，界面使用通用外部插件默认值。 */
  meta: ProviderItem | null
  displayName: string
  authUi: ProviderAuthUi
  /** 是否需要创建后授权（二维码 / 授权页 / 本地运行时）。 */
  requiresInteractiveAuth: boolean
  /** 最终备份路径是否由服务端按固定目录与任务坐标自动生成（界面只读展示）。 */
  serverManagedTarget: boolean
  /** 该类型任务是否支持文件变更监听。 */
  taskWatch: boolean
  /** 该类型是否支持显式手动测试任务（不启用定时调度）。 */
  manualTestTasks: boolean
  encryptionPolicy: ProviderEncryptionPolicy
  /** 是否支持在任务详情浏览备份批次对象。 */
  backupBrowse: boolean
  /** 是否支持把对象下载到节点独立暂存区。 */
  nodeStagingDownload: boolean
}

/** 存储账号携带的 Provider 元数据（账号 DTO 可内嵌，避免依赖额外目录请求）。 */
export interface AccountProviderMetadata {
  provider: string
  providerName?: string | null
  providerAuthMode?: string | null
  providerCapabilities?: ProviderCapabilities | null
}

const AUTH_UI_VALUES: ReadonlySet<string> = new Set(['none', 'interactive', 'local-runtime'])

/** 服务端已确认的“已授权”状态集合（状态值来自服务端 DTO，与任何品牌无关）。 */
const AUTHORIZED_ACCOUNT_STATUSES = ['manual-test-ready', 'active', 'authorized', 'available', 'ready', '可用', '授权有效']

function capabilityBoolean(capabilities: ProviderCapabilities | null | undefined, key: string): boolean | null {
  const value = capabilities?.[key]
  return typeof value === 'boolean' ? value : null
}

function authUiOf(authMode: string, capabilities: ProviderCapabilities | null): ProviderAuthUi {
  const explicit = typeof capabilities?.authUi === 'string' ? capabilities.authUi : ''
  if (AUTH_UI_VALUES.has(explicit)) return explicit as ProviderAuthUi
  if (authMode === 'local-path') return 'none'
  if (authMode === 'local-app') return 'local-runtime'
  // 未提供 authMode 的外部插件一律按需要交互授权处理，不允许静默跳过授权。
  return 'interactive'
}

/**
 * 按 Provider 元数据解析界面行为。任何外部签名插件只要由服务端给出 authMode /
 * capabilities，即可获得与内置流程一致的通用管理、授权与浏览体验。
 */
export function resolveProviderUi(providerId: string, meta: ProviderItem | null): ResolvedProviderUi {
  const capabilities = (meta?.capabilities ?? null) as ProviderCapabilities | null
  const authMode = meta?.authMode ?? ''
  const authUi = authUiOf(authMode, capabilities)
  const requiresInteractiveAuth = authUi !== 'none' && capabilities?.accountCreation !== false
  const serverManagedTarget = capabilityBoolean(capabilities, 'serverManagedTarget')
    ?? (authUi === 'interactive')
  const taskWatch = capabilityBoolean(capabilities, 'taskWatch')
    ?? (authMode === 'local-path')
  const manualTestTasks = capabilityBoolean(capabilities, 'manualTestTasks') ?? serverManagedTarget
  const encryptionExplicit = capabilities?.encryptionPolicy
  const encryptionPolicy: ProviderEncryptionPolicy = encryptionExplicit === 'fixed' || encryptionExplicit === 'optional'
    ? encryptionExplicit
    : (authMode === 'local-path' ? 'fixed' : 'optional')
  const backupBrowse = capabilityBoolean(capabilities, 'backupBrowse') ?? serverManagedTarget
  const nodeStagingDownload = capabilityBoolean(capabilities, 'nodeStagingDownload') ?? serverManagedTarget
  return {
    providerId,
    meta,
    displayName: meta?.name || providerId,
    authUi,
    requiresInteractiveAuth,
    serverManagedTarget,
    taskWatch,
    manualTestTasks,
    encryptionPolicy,
    backupBrowse,
    nodeStagingDownload,
  }
}

/** 依据 Provider 定义解析（用于创建对话框等已持有完整元数据的场景）。 */
export function resolveProviderCapabilities(provider: ProviderItem): ResolvedProviderUi {
  return resolveProviderUi(provider.id, provider)
}

/**
 * 依据存储账号解析 Provider 行为：优先使用账号 DTO 内嵌的元数据，其次查目录快照，
 * 均缺失时按通用外部插件默认值处理（需要授权、服务端托管目标路径）。
 */
export function resolveAccountProviderUi(
  account: AccountProviderMetadata,
  catalog: Map<string, ProviderItem> | null,
): ResolvedProviderUi {
  const embeddedAuthMode = account.providerAuthMode
  let meta: ProviderItem | null = null
  if (embeddedAuthMode) {
    meta = {
      id: account.provider,
      driver: account.provider,
      name: account.providerName || account.provider,
      description: '',
      authSchema: null,
      authMode: embeddedAuthMode,
      capabilities: (account.providerCapabilities ?? {}) as ProviderCapabilities,
      enabled: true,
      status: '',
      cloud: null,
    }
  } else {
    meta = catalog?.get(account.provider) ?? null
  }
  const resolved = resolveProviderUi(account.provider, meta)
  return { ...resolved, displayName: account.providerName || meta?.name || account.provider }
}

/** 通用“账号已授权”判定：只看服务端状态值，不看 Provider 品牌。 */
export function isAccountAuthorizedStatus(status: string | null | undefined): boolean {
  return AUTHORIZED_ACCOUNT_STATUSES.includes((status || '').trim().toLowerCase())
}

/** 从 authSchema 生成账号默认 config；未提供 default 的字段保持为空。 */
export function buildDefaultAccountConfig(authSchema: unknown): Record<string, unknown> {
  if (typeof authSchema !== 'object' || authSchema === null) return {}
  const properties = (authSchema as { properties?: unknown }).properties
  if (typeof properties !== 'object' || properties === null) return {}
  const config: Record<string, unknown> = {}
  for (const [key, schema] of Object.entries(properties as Record<string, unknown>)) {
    if (typeof schema !== 'object' || schema === null) continue
    const fallback = (schema as { default?: unknown }).default
    if (fallback !== undefined && fallback !== null && typeof fallback !== 'function') config[key] = fallback
  }
  return config
}
