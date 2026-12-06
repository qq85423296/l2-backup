// Provider 目录服务：缓存服务端类型元数据，并从 types/provider-ui.ts 重导出
// 通用行为解析（按元数据驱动，不识别任何具体存储供应商）。
// Node.js type-stripping requires the explicit .ts extension for relative imports.
import type { ProviderItem } from '../types/provider.ts'
import { listProviderCatalog } from './storage.ts'

export type { ProviderItem, ProviderCapabilities } from '../types/provider.ts'
export type { ProviderAuthUi, ProviderEncryptionPolicy, ResolvedProviderUi, AccountProviderMetadata } from '../types/provider-ui.ts'
export {
  buildDefaultAccountConfig,
  isAccountAuthorizedStatus,
  resolveAccountProviderUi,
  resolveProviderCapabilities,
  resolveProviderUi,
} from '../types/provider-ui.ts'

/** Provider 目录快照缓存；真实模式在页面挂载时加载一次。 */
let catalogCache: Map<string, ProviderItem> | null = null
let catalogPromise: Promise<Map<string, ProviderItem>> | null = null

export function providerCatalogCache(): Map<string, ProviderItem> {
  return catalogCache ?? new Map()
}

/** 加载（并缓存）认证后的 Provider 目录；失败时抛出，由调用方就地提示并回退默认值。 */
export async function ensureProviderCatalog(force = false): Promise<Map<string, ProviderItem>> {
  if (!force && catalogCache) return catalogCache
  if (!force && catalogPromise) return catalogPromise
  const request = listProviderCatalog().then((items) => {
    catalogCache = new Map(items.map(item => [item.id, item]))
    return catalogCache
  })
  catalogPromise = request
  try {
    return await request
  } finally {
    if (catalogPromise === request) catalogPromise = null
  }
}
