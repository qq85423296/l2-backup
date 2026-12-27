import { apiFetch } from './api.ts'
import type { ProviderItem } from '../types/provider.ts'

export type { ProviderCapabilities, ProviderItem } from '../types/provider.ts'
export { providerUnavailableReason } from '../types/provider.ts'

export interface CreateStorageAccountBody {
  providerId: string
  name: string
  rootRef?: string
  config: Record<string, unknown>
}

export interface StorageBrowseEntry {
  name: string
  type: string
  sizeBytes: number | null
  modifiedAt: string | null
  path: string
}

export interface StorageBrowseResult {
  entries: StorageBrowseEntry[]
  nextCursor: string | null
  truncated: boolean
  provider: string
  status: string
  browseId: string | null
  error?: string
  errorCode?: string
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function assertProvider(value: unknown): asserts value is ProviderItem {
  if (!isRecord(value)
    || typeof value.id !== 'string'
    || typeof value.driver !== 'string'
    || typeof value.name !== 'string'
    || typeof value.description !== 'string'
    || typeof value.enabled !== 'boolean'
    || typeof value.status !== 'string'
    || typeof value.authMode !== 'string'
    || !('authSchema' in value)
    || !isRecord(value.capabilities)
    || !('cloud' in value)) {
    throw new Error('Provider API 返回了不符合约定的 Provider 字段。')
  }
}

async function requestProviders(path: string): Promise<ProviderItem[]> {
  const data = await apiFetch<{ items: unknown[] }>(path)
  if (!Array.isArray(data.items)) throw new Error('Provider API 响应缺少 items 数组。')
  return data.items.map((item) => {
    assertProvider(item)
    return item
  })
}

export function listProviders(admin = false): Promise<ProviderItem[]> {
  return requestProviders(admin ? '/api/admin/v1/providers' : '/api/v1/providers')
}

/** Authenticated creation catalog: includes disabled/unavailable entries for honest display. */
export function listProviderCatalog(): Promise<ProviderItem[]> {
  return requestProviders('/api/v1/providers?catalog=1')
}

/** 关闭/开启存储类型的服务端结果：provider 为最新定义，impact 为实际影响统计。 */
export interface ProviderUpdateResult {
  provider?: unknown
  impact?: { accounts: number; tasks: number; invalidateExisting: boolean }
}

export async function updateProvider(providerId: string, body: { enabled: boolean; description?: string; invalidateExisting?: boolean }): Promise<ProviderUpdateResult> {
  return apiFetch<ProviderUpdateResult>(`/api/admin/v1/providers/${encodeURIComponent(providerId)}`, {
    method: 'PATCH',
    json: body,
  })
}


export async function createStorageAccount(body: CreateStorageAccountBody): Promise<Record<string, unknown>> {
  const data = await apiFetch<{ account: unknown }>('/api/v1/storage-accounts', {
    method: 'POST',
    json: body,
  })
  if (!isRecord(data.account) || typeof data.account.id !== 'string' || !data.account.id) {
    throw new Error('存储账号 API 响应缺少有效的 account.id。')
  }
  return data.account
}

export interface StorageAuthorization {
  authId: string
  status: 'PENDING' | 'AUTH_REQUIRED' | 'SUCCEEDED' | 'FAILED' | 'UNKNOWN'
  authPageUrl?: string | null
  qrImageDataUri?: string | null
  rootRef?: string | null
  namePath?: string | null
  error?: string | { code?: string; message?: string } | null
}

export interface StorageDownload {
  downloadId: string
  status: 'PENDING' | 'SUCCEEDED' | 'FAILED' | 'UNKNOWN'
  path: string
  targetPath?: string | null
  name?: string | null
  sizeBytes?: number | null
  sha256?: string | null
  error?: string | { code?: string; message?: string } | null
}

export async function authorizeStorageAccount(accountId: string, authId?: string): Promise<StorageAuthorization> {
  const data = await apiFetch<{ authorization: StorageAuthorization }>(`/api/v1/storage-accounts/${encodeURIComponent(accountId)}/authorize`, {
    method: 'POST',
    ...(authId ? { json: { authId } } : {}),
  })
  return data.authorization
}

export async function getStorageAuthorization(accountId: string, authId: string): Promise<StorageAuthorization> {
  const data = await apiFetch<{ authorization: StorageAuthorization }>(`/api/v1/storage-accounts/${encodeURIComponent(accountId)}/authorization?authId=${encodeURIComponent(authId)}`)
  return data.authorization
}

export interface StorageRetentionSettings {
  id?: string
  accountId?: string
  keepLast: number
  autoCleanup: boolean
  fixedBackupDirectory?: string | null
  manualOnly?: boolean
}

export interface StoragePreviewResult {
  name: string
  sizeBytes: number
  sha256: string
  mimeType: string
  kind: 'text' | 'image' | 'binary'
  text?: string
  dataUri?: string
}

export interface StoragePreview {
  previewId: string
  status: 'PENDING' | 'RUNNING' | 'SUCCEEDED' | 'FAILED' | 'EXPIRED' | 'UNKNOWN'
  result?: StoragePreviewResult | null
  error?: string | { code?: string; message?: string } | null
}

export interface BackupDeletion {
  deletionId: string
  status: 'PENDING' | 'RUNNING' | 'SUCCEEDED' | 'FAILED' | 'EXPIRED' | 'UNKNOWN'
  error?: string | { code?: string; message?: string } | null
}

export interface ResourceDeletion {
  deletionId: string
  status: string
  statusCode?: string
  resourceType?: 'storage-account' | 'node' | 'backup-task' | string
  resourceId?: string
  error?: string | { code?: string; message?: string } | null
}

export interface StorageFolderOperation {
  folderId: string
  status: 'PENDING' | 'RUNNING' | 'SUCCEEDED' | 'FAILED' | 'EXPIRED' | 'UNKNOWN'
  parentPath?: string | null
  path?: string | null
  name?: string | null
  created?: boolean
  deleted?: boolean
  existed?: boolean
  error?: string | { code?: string; message?: string } | null
}

function unwrapNestedRecord(value: unknown, key: string, label: string): Record<string, unknown> {
  const unwrapped = isRecord(value) && isRecord(value[key]) ? value[key] : value
  if (!isRecord(unwrapped)) throw new Error(`${label} API 响应缺少有效对象。`)
  return unwrapped
}

function operationError(error: unknown): string {
  if (typeof error === 'string') return error
  if (isRecord(error) && typeof error.message === 'string') return error.message
  return ''
}

export async function updateStorageAccountRetention(
  accountId: string,
  body: { keepLast: number; autoCleanup: boolean },
): Promise<StorageRetentionSettings> {
  const data = await apiFetch<unknown>(`/api/v1/storage-accounts/${encodeURIComponent(accountId)}/retention`, {
    method: 'PATCH',
    json: body,
  })
  const container = isRecord(data) && isRecord(data.settings) ? data.settings : data
  const settings = unwrapNestedRecord(container, 'account', '账号保留策略')
  if (!Number.isInteger(settings.keepLast) || typeof settings.autoCleanup !== 'boolean') {
    throw new Error('账号保留策略 API 响应缺少有效的 keepLast 或 autoCleanup。')
  }
  return settings as unknown as StorageRetentionSettings
}

export async function createStoragePreview(accountId: string, path: string): Promise<StoragePreview> {
  const data = await apiFetch<unknown>(`/api/v1/storage-accounts/${encodeURIComponent(accountId)}/previews`, {
    method: 'POST',
    json: { path },
  })
  const preview = unwrapNestedRecord(data, 'preview', '文件预览')
  if (typeof preview.previewId !== 'string' || !preview.previewId || typeof preview.status !== 'string') {
    throw new Error('文件预览 API 响应缺少有效的 previewId 或 status。')
  }
  return preview as unknown as StoragePreview
}

export async function getStoragePreview(accountId: string, previewId: string): Promise<StoragePreview> {
  const data = await apiFetch<unknown>(`/api/v1/storage-accounts/${encodeURIComponent(accountId)}/previews/${encodeURIComponent(previewId)}`)
  const preview = unwrapNestedRecord(data, 'preview', '文件预览')
  if (typeof preview.previewId !== 'string' || !preview.previewId || typeof preview.status !== 'string') {
    throw new Error('文件预览 API 响应缺少有效的 previewId 或 status。')
  }
  return preview as unknown as StoragePreview
}

export async function deleteBackupSet(backupSetId: string): Promise<BackupDeletion> {
  const data = await apiFetch<unknown>(`/api/v1/backup-sets/${encodeURIComponent(backupSetId)}`, { method: 'DELETE' })
  const deletion = unwrapNestedRecord(data, 'deletion', '版本删除')
  if (typeof deletion.deletionId !== 'string' || !deletion.deletionId || typeof deletion.status !== 'string') {
    throw new Error('版本删除 API 响应缺少有效的 deletionId 或 status。')
  }
  return deletion as unknown as BackupDeletion
}

export async function getBackupDeletion(deletionId: string): Promise<BackupDeletion> {
  const data = await apiFetch<unknown>(`/api/v1/backup-deletions/${encodeURIComponent(deletionId)}`)
  const deletion = unwrapNestedRecord(data, 'deletion', '版本删除')
  if (typeof deletion.deletionId !== 'string' || !deletion.deletionId || typeof deletion.status !== 'string') {
    throw new Error('版本删除 API 响应缺少有效的 deletionId 或 status。')
  }
  return deletion as unknown as BackupDeletion
}

export function storageOperationError(error: unknown): string {
  return operationError(error)
}

function parseResourceDeletion(value: unknown): ResourceDeletion {
  const container = isRecord(value) && isRecord(value.resourceDeletion)
    ? value.resourceDeletion
    : unwrapNestedRecord(value, 'deletion', '资源删除')
  const deletionId = container.deletionId ?? container.resourceDeletionId ?? container.id
  if (typeof deletionId !== 'string' || !deletionId || typeof container.status !== 'string') {
    throw new Error('资源删除 API 响应缺少有效的 deletionId 或 status。')
  }
  return { ...container, deletionId } as unknown as ResourceDeletion
}

export function deleteStorageAccount(accountId: string): Promise<ResourceDeletion> {
  return apiFetch<unknown>(`/api/v1/storage-accounts/${encodeURIComponent(accountId)}`, { method: 'DELETE' }).then(parseResourceDeletion)
}

export function deleteNode(nodeId: string, options: { deleteCloudFiles?: boolean; uninstall?: boolean } = {}): Promise<ResourceDeletion> {
  return apiFetch<unknown>(`/api/v1/nodes/${encodeURIComponent(nodeId)}`, {
    method: 'DELETE',
    json: { deleteCloudFiles: Boolean(options.deleteCloudFiles), uninstall: options.uninstall !== false },
  }).then(parseResourceDeletion)
}

export async function updateNodeInfo(nodeId: string, body: { name?: string; host?: string }): Promise<void> {
  await apiFetch<unknown>(`/api/v1/nodes/${encodeURIComponent(nodeId)}`, { method: 'PATCH', json: body })
}

export function deleteBackupTask(taskId: string, deleteContents = false): Promise<ResourceDeletion> {
  return apiFetch<unknown>(`/api/v1/backup-tasks/${encodeURIComponent(taskId)}`, {
    method: 'DELETE',
    json: { deleteContents },
  }).then(parseResourceDeletion)
}

export function cancelResourceDeletion(deletionId: string): Promise<ResourceDeletion> {
  return apiFetch<unknown>(`/api/v1/resource-deletions/${encodeURIComponent(deletionId)}`, { method: 'DELETE' }).then(parseResourceDeletion)
}

export function getResourceDeletion(deletionId: string): Promise<ResourceDeletion> {
  return apiFetch<unknown>(`/api/v1/resource-deletions/${encodeURIComponent(deletionId)}`).then(parseResourceDeletion)
}

function parseFolderOperation(value: unknown): StorageFolderOperation {
  const folder = unwrapNestedRecord(value, 'folder', '目录创建')
  const folderId = folder.folderId ?? folder.id
  if (typeof folderId !== 'string' || !folderId || typeof folder.status !== 'string') {
    throw new Error('目录创建 API 响应缺少有效的 folderId 或 status。')
  }
  const status = folder.status.trim().toUpperCase()
  if (!status) throw new Error('目录创建 API 响应缺少有效的 status。')
  return { ...folder, folderId, status } as unknown as StorageFolderOperation
}

function idempotencyHeaders(idempotencyKey?: string): Record<string, string> {
  return idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : {}
}

export function createStorageFolder(
  accountId: string,
  body: { parentPath: string; name: string },
  idempotencyKey?: string,
): Promise<StorageFolderOperation> {
  return apiFetch<unknown>(`/api/v1/storage-accounts/${encodeURIComponent(accountId)}/folders`, {
    method: 'POST', json: body, headers: idempotencyHeaders(idempotencyKey),
  }).then(parseFolderOperation)
}

export function deleteStorageFolder(
  accountId: string,
  body: { parentPath: string; name: string },
  idempotencyKey?: string,
): Promise<StorageFolderOperation> {
  return apiFetch<unknown>(`/api/v1/storage-accounts/${encodeURIComponent(accountId)}/folders`, {
    method: 'DELETE', json: body, headers: idempotencyHeaders(idempotencyKey),
  }).then(parseFolderOperation)
}

export function getStorageFolder(accountId: string, folderId: string): Promise<StorageFolderOperation> {
  return apiFetch<unknown>(`/api/v1/storage-accounts/${encodeURIComponent(accountId)}/folders/${encodeURIComponent(folderId)}`).then(parseFolderOperation)
}

export async function unbindNodeStorageAccount(nodeId: string, accountId: string): Promise<void> {
  await apiFetch(`/api/v1/nodes/${encodeURIComponent(nodeId)}/storage-account/unbind`, {
    method: 'POST', json: { accountId },
  })
}

export async function bindNodeStorageAccount(nodeId: string, accountId: string): Promise<Record<string, unknown>> {
  const data = await apiFetch<{ account: unknown }>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/storage-account`, {
    method: 'POST', json: { accountId },
  })
  if (!isRecord(data.account) || typeof data.account.id !== 'string') throw new Error('节点存储绑定响应缺少 account.id')
  return data.account
}

export async function createStorageDownload(accountId: string, path: string): Promise<StorageDownload> {
  const data = await apiFetch<{ download: StorageDownload }>(`/api/v1/storage-accounts/${encodeURIComponent(accountId)}/downloads`, {
    method: 'POST', json: { path },
  })
  return data.download
}

export async function getStorageDownload(accountId: string, downloadId: string): Promise<StorageDownload> {
  const data = await apiFetch<{ download: StorageDownload }>(`/api/v1/storage-accounts/${encodeURIComponent(accountId)}/downloads/${encodeURIComponent(downloadId)}`)
  return data.download
}

export async function browseStorageAccount(accountId: string, path: string, cursor = '', browseId = ''): Promise<StorageBrowseResult> {
  const query = new URLSearchParams({ path })
  if (!browseId) query.set('wait', '1')
  if (cursor) query.set('cursor', cursor)
  if (browseId) query.set('browseId', browseId)
  const data = await apiFetch<{
    entries: unknown[]
    nextCursor: unknown
    truncated: unknown
    provider: unknown
    status: unknown
    browseId?: unknown
    error?: unknown
  }>(`/api/v1/storage-accounts/${encodeURIComponent(accountId)}/browse?${query.toString()}`)

  if (!Array.isArray(data.entries) || typeof data.provider !== 'string' || typeof data.status !== 'string') {
    throw new Error('目录浏览 API 响应缺少 entries、provider 或 status。')
  }
  const entries = data.entries.map((value): StorageBrowseEntry => {
    if (!isRecord(value) || typeof value.name !== 'string' || typeof value.type !== 'string' || typeof value.path !== 'string') {
      throw new Error('目录浏览 API 返回了不符合约定的目录项。')
    }
    if (value.sizeBytes !== null && (typeof value.sizeBytes !== 'number' || !Number.isFinite(value.sizeBytes) || value.sizeBytes < 0)) {
      throw new Error(`目录项 ${value.name} 的 sizeBytes 无效。`)
    }
    if (value.modifiedAt !== null && typeof value.modifiedAt !== 'string') {
      throw new Error(`目录项 ${value.name} 的 modifiedAt 无效。`)
    }
    return {
      name: value.name,
      type: value.type,
      sizeBytes: value.sizeBytes as number | null,
      modifiedAt: value.modifiedAt as string | null,
      path: value.path,
    }
  })
  if (data.nextCursor !== null && typeof data.nextCursor !== 'string') {
    throw new Error('目录浏览 API 的 nextCursor 无效。')
  }
  if (typeof data.truncated !== 'boolean') throw new Error('目录浏览 API 的 truncated 无效。')
  if (data.browseId !== undefined && data.browseId !== null && typeof data.browseId !== 'string') throw new Error('目录浏览 API 的 browseId 无效。')
  let errorMessage: string | undefined
  let errorCode: string | undefined
  if (typeof data.error === 'string') errorMessage = data.error
  else if (isRecord(data.error) && typeof data.error.message === 'string') {
    errorCode = typeof data.error.code === 'string' ? data.error.code : undefined
    errorMessage = data.error.message
  } else if (data.error !== undefined && data.error !== null) throw new Error('目录浏览 API 的 error 无效。')

  return {
    entries,
    nextCursor: data.nextCursor as string | null,
    truncated: data.truncated,
    provider: data.provider,
    status: data.status,
    browseId: typeof data.browseId === 'string' ? data.browseId : null,
    ...(errorMessage !== undefined ? { error: errorMessage } : {}),
    ...(errorCode !== undefined ? { errorCode } : {}),
  }
}

export async function browseNodeSourceDirectories(
  nodeId: string,
  root: string,
  path: string,
  cursor = '',
  browseId = '',
): Promise<StorageBrowseResult> {
  const query = new URLSearchParams({ root, path, includeFiles: '1' })
  if (cursor) query.set('cursor', cursor)
  if (browseId) query.set('browseId', browseId)
  const data = await apiFetch<unknown>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/source-directories?${query.toString()}`)
  let container = unwrapNestedRecord(data, 'browse', '节点目录浏览')
  if (isRecord(container.result)) container = { ...container, ...container.result }
  if (typeof container.status !== 'string') throw new Error('节点目录浏览 API 响应缺少 status。')
  const pending = ['PENDING', 'RUNNING'].includes(container.status.toUpperCase())
  if (!Array.isArray(container.entries) && pending) container.entries = []
  if (!Array.isArray(container.entries)) {
    throw new Error('节点目录浏览 API 响应缺少 entries。')
  }
  const entries = container.entries.map((value): StorageBrowseEntry => {
    if (!isRecord(value) || typeof value.name !== 'string' || typeof value.path !== 'string') {
      throw new Error('节点目录浏览 API 返回了不符合约定的目录项。')
    }
    return {
      name: value.name,
      path: value.path,
      type: typeof value.type === 'string' ? value.type : 'directory',
      sizeBytes: typeof value.sizeBytes === 'number' && Number.isSafeInteger(value.sizeBytes) && value.sizeBytes >= 0 ? value.sizeBytes : null,
      modifiedAt: typeof value.modifiedAt === 'string' ? value.modifiedAt : null,
    }
  })
  if (container.nextCursor !== undefined && container.nextCursor !== null && typeof container.nextCursor !== 'string') {
    throw new Error('节点目录浏览 API 的 nextCursor 无效。')
  }
  return {
    entries,
    nextCursor: typeof container.nextCursor === 'string' ? container.nextCursor : null,
    truncated: container.truncated === true,
    provider: 'node',
    status: container.status,
    browseId: typeof container.browseId === 'string' ? container.browseId : null,
    ...(container.error != null ? { error: operationError(container.error) || '节点目录浏览失败。' } : {}),
  }
}
