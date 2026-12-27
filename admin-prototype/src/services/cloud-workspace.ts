import { apiFetch } from './api.ts'
import { statusLabel } from '../utils/status-label.ts'
import type {
  CloudDownloadTarget,
  CloudQuotaResult,
  CloudRecycleItem,
  CloudRecycleResult,
  CloudUploadCompletion,
  CloudUploadPreparation,
  CloudWorkspace,
  CloudWorkspaceActivity,
  CloudWorkspaceQuota,
} from '../types/cloud-workspace.ts'

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function text(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback
}

function byteCount(value: unknown): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null
}

function parseQuota(value: unknown): CloudWorkspaceQuota | null {
  if (!isRecord(value)) return null
  const usedBytes = byteCount(value.usedBytes)
  const totalBytes = byteCount(value.totalBytes)
  const freeBytes = byteCount(value.freeBytes)
    ?? (usedBytes !== null && totalBytes !== null ? Math.max(0, totalBytes - usedBytes) : null)
  const usedPercent = typeof value.usedPercent === 'number' && Number.isFinite(value.usedPercent)
    ? Math.min(100, Math.max(0, value.usedPercent))
    : usedBytes !== null && totalBytes && totalBytes > 0 ? Math.min(100, usedBytes / totalBytes * 100) : null
  return {
    totalBytes,
    usedBytes,
    freeBytes,
    usedPercent,
    source: text(value.source),
  }
}

export interface CloudWorkspaceErrorDetail {
  message: string
  accessError: boolean
  accountLevel: boolean
  capabilityUnavailable: boolean
  timeout: boolean
  code: string
  status: number
}

const AUTH_CODES = new Set([
  'UNAUTHENTICATED', 'UNAUTHORIZED', 'AUTH_REQUIRED', 'AUTH_INVALID', 'AUTH_EXPIRED',
  'SESSION_CHANGED', 'LOGIN_REQUIRED', 'AUTH_UNAUTHORIZED', 'PROVIDER_AUTH_REQUIRED',
])
const FORBIDDEN_CODES = new Set([
  'FORBIDDEN', 'PERMISSION_DENIED', 'ACCESS_DENIED', 'NO_PERMISSION',
  'WORKSPACE_FORBIDDEN', 'RESOURCE_FORBIDDEN', 'ACCOUNT_FORBIDDEN', 'ACCOUNT_OWNER_REQUIRED',
])
const DISABLED_CODES = new Set([
  'STORAGE_ACCOUNT_DISABLED', 'ACCOUNT_DISABLED', 'STORAGE_ACCOUNT_INACTIVE',
  'ACCOUNT_INACTIVE', 'STORAGE_DISABLED', 'ACCOUNT_SUSPENDED',
  'ACCOUNT_REVOKED', 'PROVIDER_DISABLED',
])
const CAPABILITY_CODES = new Set([
  'CAPABILITY_UNAVAILABLE', 'NOT_SUPPORTED', 'UNSUPPORTED', 'NOT_IMPLEMENTED',
])
const ACCOUNT_LEVEL_CODES = new Set([
  ...AUTH_CODES, ...FORBIDDEN_CODES, ...DISABLED_CODES,
  'ACCOUNT_AUTH_REQUIRED', 'ACCOUNT_CREDENTIAL_REQUIRED', 'ACCOUNT_CONTEXT_CHANGED',
  'ACCOUNT_DELETED', 'ACCOUNT_NOT_FOUND',
])
const OPERATION_LEVEL_CODES = new Set([
  'FOLDER_NOT_EMPTY', 'DIRECTORY_NOT_EMPTY', 'NOT_EMPTY', 'FOLDER_DELETE_PROTECTED',
  'FOLDER_NAME_INVALID', 'FOLDER_RESULT_INVALID', 'FOLDER_ACK_INVALID', 'FOLDER_ACK_MISMATCH',
  'FOLDER_ACK_ORPHAN', 'FOLDER_NOT_FOUND', 'FOLDER_CREATE_FAILED', 'FOLDER_DELETE_FAILED',
  'FOLDER_UNKNOWN', 'UNSAFE_PATH', 'INVALID_IDEMPOTENCY_KEY', 'IDEMPOTENCY_CONFLICT',
  'IDEMPOTENCY_IN_FLIGHT', 'DIRECT_FOLDER_UNAVAILABLE',
  ...CAPABILITY_CODES,
])

export function describeCloudWorkspaceError(
  error: unknown,
  fallback = '云盘工作区加载失败，请稍后重试。',
): CloudWorkspaceErrorDetail {
  const record = isRecord(error) ? error : {}
  const status = typeof record.status === 'number' ? record.status : 0
  const code = typeof record.code === 'string' ? record.code.toUpperCase() : ''
  const raw = error instanceof Error
    ? error.message
    : typeof error === 'string'
      ? error
      : typeof record.message === 'string' ? record.message : ''
  const hasChinese = /[\u3400-\u9fff]/.test(raw)
  const timeout = ['TIMEOUT', 'ABORT_ERR', 'ETIMEDOUT'].includes(code) || /超时/.test(raw)
  const operationDenied = OPERATION_LEVEL_CODES.has(code)
    || code.startsWith('FOLDER_') || code.startsWith('DIRECTORY_') || code.startsWith('DIRECT_')
  const auth = status === 401 || AUTH_CODES.has(code) || /登录.*(失效|过期)|未登录|认证失败|鉴权失败/.test(raw)
  const forbidden = status === 403 || FORBIDDEN_CODES.has(code) || /无权|权限不足|没有权限|禁止访问/.test(raw)
  const disabled = DISABLED_CODES.has(code)
    || (code.includes('DISABLED') && !CAPABILITY_CODES.has(code))
    || /停用|禁用|授权(?:已)?(?:失效|过期)|重新授权/.test(raw)
  const accountLevel = status === 401
    || ACCOUNT_LEVEL_CODES.has(code)
    || (!operationDenied && (status === 403 || auth || forbidden || disabled))
  const capabilityUnavailable = !accountLevel && (CAPABILITY_CODES.has(code) || /不支持|能力不可用|暂不提供/.test(raw))
  const accessError = accountLevel
  let mapped = fallback
  if (accountLevel) {
    if (code === 'ACCOUNT_OWNER_REQUIRED') mapped = '无权访问该存储空间，仅账号所有者可执行此操作。'
    else if (code === 'ACCOUNT_AUTH_REQUIRED') mapped = '存储账号尚未完成有效授权，请重新授权后再试。'
    else if (code === 'ACCOUNT_CREDENTIAL_REQUIRED') mapped = '存储账号需要重新授权凭据，请重新授权后再试。'
    else if (code === 'ACCOUNT_CONTEXT_CHANGED') mapped = '账号授权或凭据在操作期间发生变化，请重新加载后再试。'
    else if (code === 'ACCOUNT_DELETED') mapped = '存储空间已删除，不能再继续访问。'
    else if (code === 'ACCOUNT_NOT_FOUND') mapped = '存储空间不存在或已不可访问。'
    else if (code === 'PROVIDER_AUTH_REQUIRED') mapped = '云盘插件授权已失效，请重新授权后再试。'
    else if (code === 'ACCOUNT_REVOKED') mapped = '存储账号已被吊销，不能继续访问。'
    else if (code === 'PROVIDER_DISABLED') mapped = '该存储类型已停用并使此账号失效，请联系管理员重新开启。'
    else if (disabled) mapped = '存储空间已停用或授权已失效，请重新授权后再试。'
    else if (auth || code === 'ACCOUNT_CREDENTIAL_REQUIRED') mapped = '登录状态已失效，请重新登录后再试。'
    else if (forbidden) mapped = '无权访问该存储空间，请确认账号归属与权限。'
  } else if (timeout) mapped = '请求超时，未取得结果，请稍后重试。'
  else if (capabilityUnavailable) mapped = '当前存储类型暂不支持该能力。'
  else if (disabled) mapped = '存储空间已停用或授权已失效，请重新授权后再试。'
  else if (auth) mapped = '登录状态已失效，请重新登录后再试。'
  else if (forbidden) mapped = '无权访问该存储空间，请确认账号归属与权限。'
  return {
    message: hasChinese && !(accountLevel && /不支持|能力不可用|暂不提供/.test(raw)) ? raw : mapped,
    accessError,
    accountLevel,
    capabilityUnavailable,
    timeout: !accountLevel && timeout,
    code,
    status,
  }
}

export function cloudWorkspaceErrorMessage(error: unknown, fallback = '云盘工作区加载失败，请稍后重试。'): string {
  return describeCloudWorkspaceError(error, fallback).message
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
  if (!isRecord(value) || !isRecord(value.account) || !isRecord(value.authorization)) {
    throw new Error('云盘工作区响应缺少 account 或 authorization。')
  }
  const account = value.account
  const quota = parseQuota(value.quota)
  const authorization = value.authorization
  const stats = isRecord(value.backupStats) ? value.backupStats : {}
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
    quota,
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

export interface CloudWorkspaceRequestOptions {
  includeQuota?: boolean
  signal?: AbortSignal
}

export async function getCloudWorkspace(
  accountId: string,
  options: CloudWorkspaceRequestOptions = {},
): Promise<CloudWorkspace> {
  const query = options.includeQuota === false ? '?includeQuota=0' : ''
  const data = await apiFetch<unknown>(`${accountBase(accountId)}/workspace${query}`, { signal: options.signal })
  return parseCloudWorkspace(data, accountId)
}

export function parseCloudQuota(value: unknown): CloudQuotaResult {
  if (!isRecord(value)) throw new Error('容量查询响应缺少有效对象。')
  if (value.quota === null || value.quota === undefined) {
    return { quota: null, checkedAt: text(value.checkedAt) }
  }
  const quota = parseQuota(value.quota)
  if (!quota) throw new Error('容量查询响应的 quota 无效。')
  return { quota, checkedAt: text(value.checkedAt) }
}

export async function getCloudQuota(
  accountId: string,
  options: { signal?: AbortSignal } = {},
): Promise<CloudQuotaResult> {
  const data = await apiFetch<unknown>(`${accountBase(accountId)}/quota`, { signal: options.signal })
  return parseCloudQuota(data)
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

export async function createCloudDownloadUrl(
  accountId: string,
  path: string,
  options: { signal?: AbortSignal } = {},
): Promise<CloudDownloadTarget> {
  const data = await apiFetch<unknown>(`${accountBase(accountId)}/download-url`, {
    method: 'POST',
    json: { path },
    signal: options.signal,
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
