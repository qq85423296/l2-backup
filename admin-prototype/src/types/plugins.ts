export interface PluginSignature {
  algorithm: string
  keyId: string
}

/** Package state returned by the plugin manager; runtime enablement is separate. */
export interface PluginItem {
  id: string
  app: string
  kind: string
  name: string
  version: string
  currentVersion: string
  apiVersion: number
  entry: string
  enabled: boolean
  status: 'enabled' | 'disabled'
  versions: string[]
  installedAt: string
  updatedAt: string
  disabledAt: string | null
  signatureStatus?: 'LOCAL_UNSIGNED'
  signature: PluginSignature | null
}

export interface PluginInstallInput {
  filename: string
  dataBase64: string
  allowUnsigned?: boolean
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function requiredString(value: unknown, label: string): string {
  if (typeof value !== 'string' || !value.trim()) throw new Error(`插件服务未返回有效的${label}。`)
  return value.trim()
}

export function parsePlugin(value: unknown): PluginItem {
  if (!isRecord(value)) throw new Error('插件服务响应不完整。')
  if (!Array.isArray(value.versions) || !value.versions.every(item => typeof item === 'string')) {
    throw new Error('插件服务未返回有效的已保留版本列表。')
  }
  const localUnsigned = value.signatureStatus === 'LOCAL_UNSIGNED'
  if (value.signatureStatus !== undefined && !localUnsigned) throw new Error('插件服务未返回有效的签名状态。')
  let signature: PluginSignature | null = null
  if (localUnsigned) {
    if (value.signature !== null) throw new Error('本地未签名插件不得返回签名证据。')
  } else {
    if (!isRecord(value.signature)) throw new Error('插件服务未返回签名证据。')
    signature = {
      algorithm: requiredString(value.signature.algorithm, '签名算法'),
      keyId: requiredString(value.signature.keyId, '签名密钥 ID'),
    }
  }
  if (value.status !== 'enabled' && value.status !== 'disabled') throw new Error('插件服务未返回有效的包状态。')
  return {
    id: requiredString(value.id, '插件 ID'),
    app: requiredString(value.app, '应用标识'),
    kind: requiredString(value.kind, '插件类型'),
    name: requiredString(value.name, '插件名称'),
    version: requiredString(value.version, '插件版本'),
    currentVersion: requiredString(value.currentVersion, '当前版本'),
    apiVersion: typeof value.apiVersion === 'number' ? value.apiVersion : 1,
    entry: requiredString(value.entry, '入口'),
    enabled: value.enabled === true,
    status: value.status,
    versions: [...value.versions],
    installedAt: requiredString(value.installedAt, '安装时间'),
    updatedAt: requiredString(value.updatedAt, '更新时间'),
    disabledAt: typeof value.disabledAt === 'string' ? value.disabledAt : null,
    ...(localUnsigned ? { signatureStatus: 'LOCAL_UNSIGNED' as const } : {}),
    signature,
  }
}

export function parsePluginList(value: unknown): PluginItem[] {
  if (!isRecord(value) || !Array.isArray(value.items)) throw new Error('插件列表响应不完整。')
  return value.items.map(parsePlugin)
}

/** Chunked conversion avoids exceeding the argument limit for large ZIP archives. */
export function bytesToBase64(bytes: Uint8Array): string {
  const chunks: string[] = []
  const chunkSize = 0x8000
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    const chunk = bytes.subarray(offset, Math.min(offset + chunkSize, bytes.length))
    chunks.push(String.fromCharCode(...chunk))
  }
  return btoa(chunks.join(''))
}

export async function fileToBase64(file: File): Promise<string> {
  return bytesToBase64(new Uint8Array(await file.arrayBuffer()))
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '未知大小'
  if (bytes < 1024) return `${bytes} B`
  const units = ['KB', 'MB', 'GB']
  let value = bytes / 1024
  let unit = units[0]
  for (let index = 1; index < units.length && value >= 1024; index += 1) {
    value /= 1024
    unit = units[index]
  }
  return `${value >= 10 ? value.toFixed(1) : value.toFixed(2)} ${unit}`
}
