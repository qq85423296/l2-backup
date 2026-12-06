import { apiFetch } from './api'
import { statusLabel } from '../utils/status-label'
import type {
  CloudDownloadTarget,
  CloudRecycleItem,
  CloudRecycleResult,
  CloudUploadCompletion,
  CloudUploadPreparation,
  CloudWorkspace,
  CloudWorkspaceActivity,
} from '../types/cloud-workspace'

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function text(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback
}

function byteCount(value: unknown): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null
}

function requiredBytes(value: unknown, label: string): number {
  const parsed = byteCount(value)
  if (parsed === null) throw new Error(`${label} 响应缺少有效的 sizeBytes。`)
  return parsed
}

function errorText(value: unknown): string {
  if (typeof value === 'string') return value
  if (isRecord(value)) return text(value.message)
  return ''
}

function accountBase(accountId: string): string {
  return `/api/v1/storage-accounts/${encodeURIComponent(accountId)}`
}

function parseActivity(value: unknown): CloudWorkspaceActivity[] {
  if (!Array.isArray(value)) return []
  return value.flatMap((item, index) => {
    if (!isRecord(item)) return []
    return [{
      id: text(item.id, `activity-${index}`),
      time: text(item.time, text(item.createdAt, text(item.timestamp))),
      type: text(item.type, text(item.action, text(item.kind, '操作'))),
      status: text(item.status, text(item.result, 'UNKNOWN')),
      message: text(item.message, text(item.detail, text(item.resource))),
    }]
  })
}

export function parseCloudWorkspace(value: unknown, accountId: string): CloudWorkspace {
  if (!isRecord(value) || !isRecord(value.account) || !isRecord(value.quota) || !isRecord(value.authorization)) {
    throw new Error('云盘工作区响应缺少 account、quota 或 authorization。')
  }
  const account = value.account
  const quota = value.quota
  const authorization = value.authorization
  const stats = isRecord(value.backupStats) ? value.backupStats : {}
  const usedBytes = byteCount(quota.usedBytes)
  const totalBytes = byteCount(quota.totalBytes)
  const freeBytes = byteCount(quota.freeBytes)
    ?? (usedBytes !== null && totalBytes !== null ? Math.max(0, totalBytes - usedBytes) : null)
  const activity = parseActivity(value.recentActivity ?? value.activity ?? value.activities)
  const pendingErrors = byteCount(stats.pendingErrors ?? value.pendingErrors)
    ?? activity.filter(item => ['FAILED', 'UNKNOWN'].includes(item.status.toUpperCase())).length

  return {
    account: {
      id: text(account.id, accountId),
      name: text(account.name),
      provider: text(account.provider),
      type: text(account.type),
      fixedBackupDirectory: text(account.fixedBackupDirectory, text(account.namePath, '/L2云备份')),
      status: text(account.status),
    },
    quota: {
      totalBytes,
      usedBytes,
      freeBytes,
      usedPercent: typeof quota.usedPercent === 'number' && Number.isFinite(quota.usedPercent)
        ? Math.min(100, Math.max(0, quota.usedPercent))
        : usedBytes !== null && totalBytes && totalBytes > 0 ? Math.min(100, usedBytes / totalBytes * 100) : null,
      source: text(quota.source),
    },
    authorization: {
      status: text(authorization.status, 'UNKNOWN'),
      lastCheckedAt: text(authorization.lastCheckedAt, text(authorization.checkedAt)),
      error: errorText(authorization.error),
    },
    activity,
    backupStats: {
      fileCount: byteCount(stats.fileCount ?? stats.backupFileCount ?? stats.backupSetCount),
      sizeBytes: byteCount(stats.backupBytes ?? stats.sizeBytes ?? stats.usedBytes),
      pendingErrors,
    },
  }
}

export async function getCloudWorkspace(accountId: string): Promise<CloudWorkspace> {
  const data = await apiFetch<unknown>(`${accountBase(accountId)}/workspace`)
  return parseCloudWorkspace(data, accountId)
}

export async function listCloudRecycleBin(accountId: string, cursor = ''): Promise<CloudRecycleResult> {
  const query = cursor ? `?cursor=${encodeURIComponent(cursor)}` : ''
  const data = await apiFetch<unknown>(`${accountBase(accountId)}/recycle-bin${query}`)
  if (!isRecord(data) || !Array.isArray(data.items)) throw new Error('回收站响应缺少 items 数组。')
  const items = data.items.flatMap((item, index): CloudRecycleItem[] => {
    if (!isRecord(item) || typeof item.name !== 'string') return []
    return [{
      id: text(item.id, `${text(item.path, item.name)}-${index}`),
      name: item.name,
      path: text(item.path, text(item.originalPath)),
      sizeBytes: byteCount(item.sizeBytes ?? item.size),
      deletedAt: text(item.deletedAt, text(item.deletedTime, text(item.time))),
      type: text(item.type, 'file'),
    }]
  })
  if (data.nextCursor !== undefined && data.nextCursor !== null && typeof data.nextCursor !== 'string') {
    throw new Error('回收站响应的 nextCursor 无效。')
  }
  return {
    items,
    nextCursor: typeof data.nextCursor === 'string' && data.nextCursor ? data.nextCursor : null,
    truncated: data.truncated === true,
  }
}

export function requireHttpsDirectUrl(value: unknown, label: string): string {
  if (typeof value !== 'string' || !value) throw new Error(`${label}响应缺少临时地址。`)
  let target: URL
  try { target = new URL(value) } catch { throw new Error(`${label}返回了无效临时地址。`) }
  if (target.protocol !== 'https:' || target.username || target.password) {
    throw new Error(`${label}临时地址必须使用不含凭据的 HTTPS URL。`)
  }
  return target.href
}

export async function createCloudDownloadUrl(accountId: string, path: string): Promise<CloudDownloadTarget> {
  const data = await apiFetch<unknown>(`${accountBase(accountId)}/download-url`, {
    method: 'POST',
    json: { path },
  })
  const container = isRecord(data) && isRecord(data.download) ? data.download : data
  if (!isRecord(container)) throw new Error('下载地址响应缺少有效对象。')
  const status = text(container.status, 'UNKNOWN').toUpperCase()
  if (status !== 'SUCCEEDED') throw new Error(errorText(container.error) || `下载地址未就绪（${statusLabel(status)}）。`)
  return {
    downloadId: text(container.downloadId, text(container.id)),
    url: requireHttpsDirectUrl(container.url ?? container.downloadUrl ?? container.temporaryUrl, '下载'),
    expiresAt: text(container.expiresAt),
    name: text(container.name),
    sizeBytes: byteCount(container.sizeBytes),
    status,
  }
}

function parseUploadHeaders(value: unknown): Record<string, string> {
  if (value === undefined || value === null) return {}
  if (!isRecord(value)) throw new Error('上传准备响应的 uploadHeaders 无效。')
  const headers: Record<string, string> = {}
  for (const [key, headerValue] of Object.entries(value)) {
    if (typeof headerValue !== 'string') throw new Error('上传准备响应包含非字符串请求头。')
    headers[key] = headerValue
  }
  return headers
}

export async function prepareCloudUpload(
  accountId: string,
  body: { parentPath: string; name: string; sizeBytes: number; sha256: string },
  idempotencyKey: string,
  signal?: AbortSignal,
): Promise<CloudUploadPreparation> {
  const data = await apiFetch<unknown>(`${accountBase(accountId)}/uploads/prepare`, {
    method: 'POST',
    json: body,
    headers: { 'Idempotency-Key': idempotencyKey },
    signal,
  })
  const upload = isRecord(data) && isRecord(data.upload) ? data.upload : null
  if (!upload) throw new Error('上传准备响应缺少 upload 对象。')
  const uploadId = text(upload.uploadId)
  if (!uploadId) throw new Error('上传准备响应缺少 uploadId。')
  const expiresAt = text(upload.expiresAt)
  if (!expiresAt || !Number.isFinite(Date.parse(expiresAt))) throw new Error('上传准备响应缺少有效 expiresAt。')
  return {
    uploadId,
    uploadUrl: requireHttpsDirectUrl(upload.uploadUrl ?? upload.url, '上传'),
    uploadHeaders: parseUploadHeaders(upload.uploadHeaders ?? upload.headers),
    expiresAt,
    name: text(upload.name, body.name),
    path: text(upload.path),
    sizeBytes: requiredBytes(upload.sizeBytes ?? body.sizeBytes, '上传准备'),
    status: text(upload.status, 'PENDING').toUpperCase(),
  }
}

export async function completeCloudUpload(
  accountId: string,
  uploadId: string,
  sha256: string,
  idempotencyKey: string,
  signal?: AbortSignal,
): Promise<CloudUploadCompletion> {
  const data = await apiFetch<unknown>(`${accountBase(accountId)}/uploads/${encodeURIComponent(uploadId)}/complete`, {
    method: 'POST',
    json: { sha256 },
    headers: { 'Idempotency-Key': idempotencyKey },
    signal,
  })
  const upload = isRecord(data) && isRecord(data.upload) ? data.upload : data
  if (!isRecord(upload)) throw new Error('上传完成响应缺少 upload 对象。')
  const status = text(upload.status, 'UNKNOWN').toUpperCase()
  return {
    uploadId: text(upload.uploadId, uploadId),
    status,
    name: text(upload.name),
    path: text(upload.path),
    sizeBytes: byteCount(upload.sizeBytes),
    sha256: text(upload.sha256, sha256),
    error: errorText(upload.error),
  }
}
