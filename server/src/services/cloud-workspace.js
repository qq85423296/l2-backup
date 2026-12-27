import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { ApiError } from '../lib/errors.js'
import { nowIso, transaction } from '../db.js'
import { audit } from '../policy.js'
import { requirePermission } from './access-control.js'
import { scopedActiveAccount } from './user-resources.js'
import {
  accountAuthGeneration, accountConfig, assertCloudManualReady, requireAccountOwner,
  requireEnabledAccountProvider, safeOperationError, selectOnlineNode, snapshotForAccount,
} from './storage-common.js'
import { isOfficialDirectProvider } from './provider-registry.js'
import { supportsProviderCapability } from '../../../agent/src/provider-capabilities.js'
import { directPluginFailure, openDirectStorageSession } from './direct-storage-browser.js'

const COMMAND_WAIT_MS = 20_000
const DIRECT_QUOTA_WAIT_MS = 20_000
const DIRECT_RECYCLE_WAIT_MS = 20_000
const MAX_DOWNLOAD_URL_TTL_MS = 5 * 60 * 1000
const MAX_RECYCLE_ITEMS = 100
const pendingCommands = new Map()

// 直读配额允许降级为“未知”的错误：能力缺失、上游容量统计不可用或等待
// 超时。鉴权、权限、坐标与协议错误一律如实拒绝，不得吞掉。
const QUOTA_DEGRADE_CODES = new Set(['CAPABILITY_UNAVAILABLE', 'PROVIDER_UNAVAILABLE', 'QUOTA_TIMEOUT'])
const DIRECT_PERMISSIONS = new Set(['version.read', 'task.manage'])


const COMMAND_LABELS = Object.freeze({
  BACKUP_RUN: '备份执行',
  RESTORE: '恢复执行',
  PROVIDER_OPERATION_CONFIRM: '云盘计划确认',
  SCAN_PREVIEW: '来源扫描预览',
  RECOVERY_EVIDENCE: '恢复验证',
  STORAGE_BROWSE: '云盘目录浏览',
  CLOUD_AUTH: '云盘插件授权',
  STORAGE_DOWNLOAD: '云盘暂存下载',
  BACKUP_DELETE: '备份版本删除',
  STORAGE_PREVIEW: '云盘文件预览',
  SOURCE_BROWSE: '来源目录浏览',
  STORAGE_FOLDER_CREATE: '云盘目录操作',
  STORAGE_QUOTA: '云盘配额核查',
  STORAGE_RECYCLE_LIST: '云盘回收站查看',
  STORAGE_DOWNLOAD_URL: '云盘直链生成',
  STORAGE_UPLOAD_PREPARE: '云盘上传准备',
  STORAGE_UPLOAD_COMPLETE: '云盘上传完成',
})

const STATUS_LABELS = Object.freeze({
  PENDING: '等待 Agent 拉取',
  DELIVERED: '已交付 Agent',
  ACCEPTED: 'Agent 已受理',
  COMPLETED: '已完成',
  FAILED: '失败',
  UNKNOWN: '结果未知',
  CANCELLED: '已取消',
})

function requestKey(type) {
  return {
    STORAGE_QUOTA: 'quotaId',
    STORAGE_RECYCLE_LIST: 'recycleId',
    STORAGE_DOWNLOAD_URL: 'downloadId',
  }[type]
}

function normalizeCursor(value) {
  if (value === undefined || value === null || value === '') return null
  // 严格分页校验：请求游标与回执游标同一安全字母表，未知形态一律拒绝，
  // 不得把任意客户端文本透传给上游。
  if (typeof value !== 'string' || value.length > 4096
    || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new ApiError(400, 'CURSOR_INVALID', '回收站游标格式无效')
  }
  return value
}

function normalizeDownloadPath(value) {
  if (typeof value !== 'string' || !value || value.length > 1024 || value.includes('\0')
    || value.includes('\\') || path.posix.isAbsolute(value) || path.win32.isAbsolute(value) || /[\r\n]/.test(value)) {
    throw new ApiError(400, 'UNSAFE_PATH', '下载路径必须是固定备份根内的非空安全相对文件路径')
  }
  const segments = value.split('/')
  if (segments.some(segment => !segment || segment === '.' || segment === '..')
    || path.posix.normalize(value) !== value) {
    throw new ApiError(400, 'UNSAFE_PATH', '下载路径包含不安全路径段')
  }
  return value
}

function assertWorkspaceCloudReady(db, account) {
  requireEnabledAccountProvider(db, account)
  if (account.provider === 'local-fs' || !isOfficialDirectProvider(account.provider)) {
    throw new ApiError(400, 'PROVIDER_INVALID', '该操作仅适用于已授权的外部存储插件账号')
  }
  const { config, generation } = assertCloudManualReady(db, account)
  if (!account.root || account.root === '/'
    || typeof config.namePath !== 'string' || !config.namePath || config.namePath === '/'
    || (config.dedicatedRootRef !== undefined && config.dedicatedRootRef !== account.root)
    || (config.profile !== undefined && config.profile !== 'default') || generation < 1) {
    throw new ApiError(409, 'ACCOUNT_AUTH_REQUIRED', '云盘账号尚未完成有效授权和备份根目录绑定')
  }
  return {
    config: { ...config, profile: 'default', dedicatedRootRef: config.dedicatedRootRef || account.root },
    generation,
  }
}

function cloudAccount(db, auth, accountId) {
  const account = scopedActiveAccount(db, auth, accountId)
  requireAccountOwner(account, auth)
  const { config, generation } = assertWorkspaceCloudReady(db, account)
  if (!Number.isSafeInteger(account.credential_version) || account.credential_version < 1) {
    throw new ApiError(409, 'ACCOUNT_CREDENTIAL_REQUIRED', '存储账号缺少有效的当前凭据版本')
  }
  const node = selectOnlineNode(db, auth, { permission: 'version.read', accountId: account.id })
  requirePermission(db, auth, 'version.read', { nodeId: node.id })
  requirePermission(db, auth, 'version.read', { accountId: account.id })
  return { account, node, config, generation }
}

/**
 * 控制面直读会话的统一账号门（同步）：归属、类型启用、授权固定根/凭据、
 * 授权代次、当前凭据版本与显式权限全部通过后才返回会话坐标。与旧
 * 节点命令门（cloudAccount）不同，它不选择任何节点：无节点或节点全部
 * 离线时直读照常可用，且绝不回落到 Agent 命令。permission 目前仅供
 * version.read（配额/回收站/浏览等读取）与 task.manage（目录写）。
 */
export function requireDirectStorageAccount(db, auth, accountId, permission = 'version.read') {
  if (!DIRECT_PERMISSIONS.has(permission)) {
    throw new ApiError(400, 'PERMISSION_INVALID', '直读会话仅支持 version.read 或 task.manage 权限')
  }
  const account = scopedActiveAccount(db, auth, accountId)
  requireAccountOwner(account, auth)
  requireEnabledAccountProvider(db, account)
  const { config, generation } = assertWorkspaceCloudReady(db, account)
  if (!Number.isSafeInteger(account.credential_version) || account.credential_version < 1) {
    throw new ApiError(409, 'ACCOUNT_CREDENTIAL_REQUIRED', '存储账号缺少有效的当前凭据版本')
  }
  requirePermission(db, auth, permission, { accountId: account.id })
  return { account, config, generation }
}

function withDirectTimeout(promise, timeoutMs, code, message) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new ApiError(504, code, message)), timeoutMs)
    timer.unref?.()
    promise.then(value => {
      clearTimeout(timer)
      resolve(value)
    }, error => {
      clearTimeout(timer)
      reject(error)
    })
  })
}

/** 直读共享安全映射（含插件授权失效统一 409 PROVIDER_AUTH_REQUIRED）。 */
function mapDirectError(error, fallbackCode, fallbackMessage) {
  return directPluginFailure(error, fallbackCode, fallbackMessage)
}

/**
 * 异步返回前复核上下文：直读等待期间账号可能被重新授权、换凭据或吊销。
 * 复用同一授权门重读账号，授权代次、凭据版本、固定根或状态发生变化时
 * 拒绝返回旧会话结果，避免旧授权数据回写或被当作当前结果交付。
 */
export function assertDirectContextUnchanged(db, auth, accountId, expected, permission) {
  const current = requireDirectStorageAccount(db, auth, accountId, permission)
  // 显式比对全部会话坐标：授权代次、凭据版本、根（rootRef）、固定根路径
  // （config.namePath）、Provider、账号状态、归属（owner）与组织。管理员
  // 会继续通过归属门，因此 owner 必须在这里显式比对；同根 ID 但根路径、
  // 归属或 Provider 变化一律拒绝旧结果。成功与失败分支共用本复核。
  if (current.generation !== expected.generation
    || current.account.credential_version !== expected.account.credential_version
    || current.account.root !== expected.account.root
    || current.account.status !== expected.account.status
    || current.account.provider !== expected.account.provider
    || current.account.owner_user_id !== expected.account.owner_user_id
    || current.account.organization_id !== expected.account.organization_id
    || current.config.namePath !== expected.config.namePath) {
    throw new ApiError(409, 'ACCOUNT_CONTEXT_CHANGED', '账号授权或凭据在查询期间发生变化，请重试')
  }
  return current
}

/**
 * 控制面直读上游配额：经插件会话调用 storageQuota，等待有界；返回值
 * 与旧 Agent 回执走同一 quotaResult 白名单校验。能力缺失由调用方按
 * “未知容量”降级，其余错误如实抛出。
 */
async function readDirectQuota(db, auth, accountId, serverConfig, { permission = 'version.read', waitMs = DIRECT_QUOTA_WAIT_MS } = {}) {
  const session = requireDirectStorageAccount(db, auth, accountId, permission)
  try {
    // 计时覆盖整个直读链路：会话打开（含 accountStatus/useAccount）与
    // 上游配额查询都在同一有界预算内；任一步超时后不再发起后续操作。
    const { provider, input } = await openDirectStorageSession(db, serverConfig, session.account, session.generation, {
      waitMs, timeoutCode: 'QUOTA_TIMEOUT',
    })
    if (!supportsProviderCapability(provider, 'quota', 'storageQuota')) {
      throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', '当前存储插件不支持配额直读')
    }
    const raw = await withDirectTimeout(provider.storageQuota(input), waitMs,
      'QUOTA_TIMEOUT', '上游容量查询超时；可在容量区域稍后重试')
    assertDirectContextUnchanged(db, auth, accountId, session, permission)
    return { quota: quotaResult(raw), checkedAt: nowIso() }
  } catch (error) {
    // 所有分支返回前复核：慢容量、出错或超时期间账号被吊销/停用/换根/
    // 重授权时，必须以上下文变化拒绝，不得用降级掩盖失效授权。
    assertDirectContextUnchanged(db, auth, accountId, session, permission)
    throw error
  }
}

function enqueueCloudCommand(db, auth, accountId, type, requestId, extra = {}, options = {}) {
  const { account, node, config, generation } = cloudAccount(db, auth, accountId)
  const operationId = randomUUID()
  const commandId = randomUUID()
  const key = requestKey(type)
  if (!key) throw new ApiError(500, 'INTERNAL_ERROR', '未知云工作区命令')
  const payload = {
    [key]: operationId,
    accountId: account.id,
    targetAccountId: account.id,
    provider: account.provider,
    rootRef: account.root,
    config: { ...config, authGeneration: generation },
    accountSnapshot: snapshotForAccount(account, auth.user.id),
    credentialVersion: account.credential_version,
    ...extra,
  }
  transaction(db, () => {
    db.prepare(`INSERT INTO commands(id,node_id,run_id,restore_job_id,type,payload_json,status,created_at)
      VALUES(?,?,NULL,NULL,?,?,'PENDING',?)`).run(commandId, node.id, type, JSON.stringify(payload), nowIso())
    if (type === 'STORAGE_DOWNLOAD_URL') {
      audit(db, auth, '请求云盘直接下载地址', account.id, requestId, '已受理', {
        downloadId: operationId, commandId, path: extra.path,
      })
    }
  })
  const timeoutMs = options.timeoutMs ?? COMMAND_WAIT_MS
  const timeoutCode = options.timeoutCode || 'AGENT_COMMAND_TIMEOUT'
  const promise = new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pendingCommands.delete(commandId)
      reject(new ApiError(504, timeoutCode, '等待 Agent 回执超时；请稍后核查命令状态后重试'))
    }, timeoutMs)
    timer.unref?.()
    pendingCommands.set(commandId, { resolve, reject, timer })
  })
  return { commandId, operationId, payload, account, config, promise }
}

function settleCommand(commandId, error, value) {
  const pending = pendingCommands.get(commandId)
  if (!pending) return
  pendingCommands.delete(commandId)
  clearTimeout(pending.timer)
  if (error) pending.reject(error)
  else pending.resolve(value)
}

function safeFailure(payload, fallbackCode, fallbackMessage, unknown = false) {
  const safe = safeOperationError(payload?.error, fallbackCode)
  const message = safe.message
    .replace(/https?:\/\/\S+/gi, '[REDACTED_URL]')
    .replace(/\b(token|authorization|credential|password|secret)(\s*[:=]\s*)\S+/gi, '$1$2[REDACTED]')
    .slice(0, 500)
  return new ApiError(unknown ? 409 : 502, unknown ? 'CLOUD_COMMAND_UNKNOWN' : safe.code,
    unknown ? 'Agent 未能确认命令结果，请核查后重试' : `${fallbackMessage}${message ? `：${message}` : ''}`)
}

function validateAckCoordinates(db, command, payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new ApiError(409, 'CLOUD_WORKSPACE_ACK_INVALID', '云工作区 ACK 必须是对象')
  }
  const key = requestKey(command.type)
  if (!key) throw new ApiError(409, 'CLOUD_WORKSPACE_ACK_INVALID', '命令类型不属于云工作区')
  let commandPayload
  try { commandPayload = JSON.parse(command.payload_json || '{}') } catch {
    throw new ApiError(409, 'CLOUD_WORKSPACE_ACK_INVALID', '云工作区命令坐标无法解析')
  }
  const account = db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(commandPayload.accountId)
  if (!account || account.provider === 'local-fs' || !isOfficialDirectProvider(account.provider)) {
    throw new ApiError(409, 'CLOUD_WORKSPACE_ACK_ORPHAN', '云工作区账号不存在或类型无效')
  }
  const { config, generation } = assertWorkspaceCloudReady(db, account)
  const expectedGeneration = commandPayload.config?.authGeneration
  if (payload[key] !== commandPayload[key] || typeof payload[key] !== 'string' || !payload[key]
    || payload.accountId !== commandPayload.accountId || commandPayload.targetAccountId !== commandPayload.accountId
    || payload.provider !== account.provider || commandPayload.provider !== account.provider
    || payload.rootRef !== commandPayload.rootRef || payload.authGeneration !== expectedGeneration
    || payload.namePath !== config.namePath || commandPayload.config?.namePath !== config.namePath
    || commandPayload.config?.profile !== 'default' || config.profile !== 'default'
    || commandPayload.config?.dedicatedRootRef !== commandPayload.rootRef
    || commandPayload.rootRef !== account.root || config.dedicatedRootRef !== account.root
    || generation !== expectedGeneration) {
    throw new ApiError(409, 'CLOUD_WORKSPACE_ACK_MISMATCH', '云工作区 ACK 的命令、账号、固定根或授权代次不匹配')
  }
  if (command.type === 'STORAGE_DOWNLOAD_URL' && payload.path !== commandPayload.path) {
    throw new ApiError(409, 'CLOUD_WORKSPACE_ACK_MISMATCH', '直链 ACK 下载路径不匹配')
  }
  if (command.type === 'STORAGE_RECYCLE_LIST'
    && (payload.cursor ?? null) !== (commandPayload.cursor ?? null)) {
    throw new ApiError(409, 'CLOUD_WORKSPACE_ACK_MISMATCH', '回收站 ACK 游标不匹配')
  }
  return { commandPayload, account }
}

function nonNegativeBytes(value, label) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new ApiError(409, 'CLOUD_WORKSPACE_ACK_INVALID', `${label} 必须是非负安全整数`)
  }
  return value
}

function quotaResult(payload) {
  const totalBytes = nonNegativeBytes(payload.totalBytes, 'totalBytes')
  const usedBytes = nonNegativeBytes(payload.usedBytes, 'usedBytes')
  const freeBytes = nonNegativeBytes(payload.freeBytes, 'freeBytes')
  if (payload.source !== 'upstream' || usedBytes > totalBytes || freeBytes > totalBytes) {
    throw new ApiError(409, 'QUOTA_ACK_INVALID', '上游配额来源或数值关系无效')
  }
  const usedPercent = totalBytes === 0 ? 0 : Math.round((usedBytes / totalBytes) * 10000) / 100
  if (typeof payload.usedPercent !== 'number' || !Number.isFinite(payload.usedPercent)
    || Math.abs(payload.usedPercent - usedPercent) > 0.001) {
    throw new ApiError(409, 'QUOTA_ACK_INVALID', '上游配额使用百分比与字节数不一致')
  }
  return { totalBytes, usedBytes, freeBytes, usedPercent, source: 'upstream' }
}

function safeItemName(value) {
  if (typeof value !== 'string' || !value || value.length > 255 || value === '.' || value === '..'
    || value.includes('/') || value.includes('\\') || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new ApiError(409, 'RECYCLE_ACK_INVALID', '回收站文件名无效')
  }
  return value
}

function optionalIso(value, label) {
  if (value === null || value === undefined || value === '') return null
  if (typeof value !== 'string' || !Number.isFinite(Date.parse(value))) {
    throw new ApiError(409, 'CLOUD_WORKSPACE_ACK_INVALID', `${label} 时间无效`)
  }
  return new Date(value).toISOString()
}

function recycleResult(payload) {
  if (!Array.isArray(payload.items) || payload.items.length > MAX_RECYCLE_ITEMS) {
    throw new ApiError(409, 'RECYCLE_ACK_INVALID', '回收站分页项目缺失或过多')
  }
  const items = payload.items.map(item => {
    if (!item || typeof item !== 'object' || Array.isArray(item)
      || !['file', 'directory'].includes(item.type)
      || typeof item.path !== 'string' || item.path.length > 1024 || /[\u0000-\u001f\u007f]/.test(item.path)) {
      throw new ApiError(409, 'RECYCLE_ACK_INVALID', '回收站项目格式无效')
    }
    return {
      name: safeItemName(item.name),
      path: item.path,
      sizeBytes: nonNegativeBytes(item.sizeBytes, '回收站文件大小'),
      deletedAt: optionalIso(item.deletedAt, 'deletedAt'),
      type: item.type,
    }
  })
  const nextCursor = payload.nextCursor === undefined || payload.nextCursor === null || payload.nextCursor === ''
    ? null : payload.nextCursor
  if (nextCursor !== null && (typeof nextCursor !== 'string' || nextCursor.length > 4096
    || !/^[A-Za-z0-9_-]+$/.test(nextCursor))) {
    throw new ApiError(409, 'RECYCLE_ACK_INVALID', '回收站下一页游标无效')
  }
  if (typeof payload.truncated !== 'boolean' || payload.truncated !== Boolean(nextCursor)) {
    throw new ApiError(409, 'RECYCLE_ACK_INVALID', '回收站 truncated 与 nextCursor 不一致')
  }
  return { items, nextCursor, truncated: payload.truncated }
}

function directDownloadResult(payload, commandPayload) {
  if (payload.status !== 'SUCCEEDED' || typeof payload.url !== 'string' || !payload.url
    || payload.url.length > 8192 || /[\u0000-\u001f\u007f]/.test(payload.url)) {
    throw new ApiError(409, 'DIRECT_DOWNLOAD_ACK_INVALID', '直链 ACK 状态或 URL 无效')
  }
  let parsed
  try { parsed = new URL(payload.url) } catch {
    throw new ApiError(409, 'DIRECT_DOWNLOAD_ACK_INVALID', '直链必须是合法 URL')
  }
  if (parsed.protocol !== 'https:' || !parsed.hostname || parsed.username || parsed.password) {
    throw new ApiError(409, 'DIRECT_DOWNLOAD_ACK_INVALID', '直链必须是无 userinfo 的 HTTPS 上游地址')
  }
  const expiresAt = optionalIso(payload.expiresAt, 'expiresAt')
  const expiresMs = Date.parse(expiresAt || '')
  if (!expiresAt || expiresMs <= Date.now() || expiresMs > Date.now() + MAX_DOWNLOAD_URL_TTL_MS) {
    throw new ApiError(409, 'DIRECT_DOWNLOAD_ACK_INVALID', '直链必须携带未来的短有效期元数据')
  }
  const name = safeItemName(payload.name)
  if (name !== path.posix.basename(commandPayload.path)) {
    throw new ApiError(409, 'DIRECT_DOWNLOAD_ACK_INVALID', '直链文件名与请求路径不一致')
  }
  return {
    downloadId: payload.downloadId,
    url: payload.url,
    expiresAt,
    name,
    sizeBytes: nonNegativeBytes(payload.sizeBytes, '下载文件大小'),
    status: 'SUCCEEDED',
  }
}

/** Validate and deliver the ACK in memory. In particular, signed URLs are never persisted. */
export function updateCloudWorkspaceForAck(db, command, body) {
  if (body.status === 'ACCEPTED') return
  try {
    const payload = body.payload || {}
    const { commandPayload } = validateAckCoordinates(db, command, payload)
    if (body.status === 'FAILED') {
      settleCommand(command.id, safeFailure(payload, 'CLOUD_COMMAND_FAILED', '云盘插件操作失败'))
      return
    }
    if (body.status === 'UNKNOWN') {
      settleCommand(command.id, safeFailure(payload, 'CLOUD_COMMAND_UNKNOWN', '云盘插件操作结果未知', true))
      return
    }
    if (body.status !== 'COMPLETED') {
      throw new ApiError(409, 'CLOUD_WORKSPACE_ACK_INVALID', '云工作区 ACK 状态无效')
    }
    let result
    if (command.type === 'STORAGE_QUOTA') {
      result = { quota: quotaResult(payload), checkedAt: nowIso() }
    } else if (command.type === 'STORAGE_RECYCLE_LIST') {
      result = recycleResult(payload)
    } else if (command.type === 'STORAGE_DOWNLOAD_URL') {
      result = directDownloadResult(payload, commandPayload)
    } else {
      throw new ApiError(409, 'CLOUD_WORKSPACE_ACK_INVALID', '未知云工作区完成命令')
    }
    settleCommand(command.id, null, result)
  } catch (error) {
    settleCommand(command.id, error)
    throw error
  }
}

function backupStats(db, accountId) {
  const row = db.prepare(`SELECT COUNT(*) AS backupSetCount,COALESCE(SUM(size_bytes),0) AS backupBytes,
    COALESCE(SUM(file_count),0) AS fileCount FROM backup_sets WHERE target_account_id=? AND deleted_at IS NULL`).get(accountId)
  for (const key of ['backupSetCount', 'backupBytes', 'fileCount']) nonNegativeBytes(row[key], key)
  return { backupSetCount: row.backupSetCount, backupBytes: row.backupBytes, fileCount: row.fileCount }
}

function recentActivity(db, account) {
  const rows = db.prepare(`SELECT c.type,c.status,c.message,c.created_at,c.completed_at FROM commands c
    JOIN nodes n ON n.id=c.node_id WHERE n.organization_id=? AND (
      json_extract(c.payload_json,'$.accountId')=? OR json_extract(c.payload_json,'$.targetAccountId')=?
      OR json_extract(c.payload_json,'$.task.targetAccountId')=?
      OR json_extract(c.payload_json,'$.accountSnapshot.taskSnapshot.targetAccountId')=?)
    ORDER BY COALESCE(c.completed_at,c.created_at) DESC,c.rowid DESC LIMIT 10`)
    .all(account.organization_id, account.id, account.id, account.id, account.id)
  return rows.map(row => ({
    time: row.completed_at || row.created_at,
    type: row.type,
    status: row.status,
    // Never relay Agent/upstream free text: it may contain a URL or credential.
    message: `${COMMAND_LABELS[row.type] || '云盘命令'}${STATUS_LABELS[row.status] || '状态已更新'}`,
  }))
}

/**
 * 独立容量查询：控制面经插件直读上游配额，不再创建 Agent 命令。能力
 * 缺失、上游统计不可用或等待超时按“未知容量”返回 quota:null（可解析
 * 的未知值）；鉴权、权限与数据校验错误如实拒绝。
 */
export async function getCloudQuota(db, auth, accountId, requestId = '', serverConfig = null, { waitMs = DIRECT_QUOTA_WAIT_MS } = {}) {
  try {
    return await readDirectQuota(db, auth, accountId, serverConfig, { waitMs })
  } catch (error) {
    const mapped = mapDirectError(error, 'CLOUD_DIRECT_QUOTA_FAILED', '云盘配额直读失败')
    if (QUOTA_DEGRADE_CODES.has(mapped.code)) {
      return { quota: null, checkedAt: nowIso() }
    }
    throw mapped
  }
}

// 旧版 1.0.12 前端默认概览要求 quota 是对象且不接受空值：容量不可用
// （能力缺失/上游不可用/超时）时返回数值字段全为 null 的可解析未知对象，
// 禁止伪 0。includeQuota=0 与独立 /quota 的未知值仍是 quota:null。
const UNKNOWN_QUOTA = Object.freeze({
  totalBytes: null, usedBytes: null, freeBytes: null, usedPercent: null, source: 'unknown',
})

/**
 * 账号工作区概览。includeQuota=0 时返回原概览结构且 quota:null，绝不
 * 打开插件会话、绝不请求上游容量；默认（旧客户端兼容）在上游容量不可
 * 用时降级为 quota:null，容量可用性问题不得导致整页失败，真鉴权错误
 * 仍如实拒绝。无节点或节点全离线不影响该接口。
 */
export async function getCloudWorkspace(db, auth, accountId, requestId = '', { serverConfig = null, includeQuota = true, quotaWaitMs = DIRECT_QUOTA_WAIT_MS } = {}) {
  const { account, config } = requireDirectStorageAccount(db, auth, accountId)
  let quota = null
  let checkedAt = nowIso()
  if (includeQuota) {
    try {
      const result = await readDirectQuota(db, auth, accountId, serverConfig, { waitMs: quotaWaitMs })
      quota = result.quota
      checkedAt = result.checkedAt
    } catch (error) {
      const mapped = mapDirectError(error, 'CLOUD_DIRECT_QUOTA_FAILED', '云盘配额直读失败')
      if (!QUOTA_DEGRADE_CODES.has(mapped.code)) throw mapped
      // Quota is optional. Capacity being slow, unsupported or unavailable must
      // not fail the whole workspace; the old-client default overview still
      // gets a parseable unknown object (null numeric fields, never fake 0).
      quota = { ...UNKNOWN_QUOTA }
    }
  }
  return {
    account: {
      id: account.id,
      name: account.name,
      provider: account.provider,
      type: account.provider,
      fixedBackupDirectory: config.namePath,
      status: account.status,
    },
    quota,
    authorization: { status: 'SUCCEEDED', lastCheckedAt: checkedAt },
    backupStats: backupStats(db, account.id),
    recentActivity: recentActivity(db, account),
  }
}

/**
 * 回收站按需分页直读：控制面经插件会话调用 listRecycleBin，不创建
 * Agent 命令。返回值沿用旧回执的 recycleResult 白名单校验（字段、分页
 * 与 truncated 语义一致），插件错误脱敏后如实抛出，不降级。
 */
export async function listCloudRecycleBin(db, auth, accountId, query = {}, requestId = '', serverConfig = null, { waitMs = DIRECT_RECYCLE_WAIT_MS } = {}) {
  const cursor = normalizeCursor(query.cursor)
  const session = requireDirectStorageAccount(db, auth, accountId)
  try {
    const { provider, input } = await openDirectStorageSession(db, serverConfig, session.account, session.generation, {
      waitMs, timeoutCode: 'RECYCLE_LIST_TIMEOUT',
    })
    if (!supportsProviderCapability(provider, 'recycle', 'listRecycleBin')) {
      throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', '当前存储插件不支持回收站直读')
    }
    const raw = await withDirectTimeout(provider.listRecycleBin({ ...input, cursor }), waitMs,
      'RECYCLE_LIST_TIMEOUT', '回收站直读超时；请稍后重试')
    assertDirectContextUnchanged(db, auth, accountId, session, 'version.read')
    return recycleResult(raw)
  } catch (error) {
    // 失败/超时分支同样复核上下文，吊销或换授权不得被插件错误掩盖。
    assertDirectContextUnchanged(db, auth, accountId, session, 'version.read')
    throw mapDirectError(error, 'CLOUD_DIRECT_RECYCLE_FAILED', '云盘回收站直读失败')
  }
}

export async function createCloudDownloadUrl(db, auth, accountId, body, requestId, options = {}) {
  const pathValue = normalizeDownloadPath(body?.path)
  const pending = enqueueCloudCommand(db, auth, accountId, 'STORAGE_DOWNLOAD_URL', requestId, { path: pathValue }, {
    ...options, timeoutCode: 'DIRECT_DOWNLOAD_TIMEOUT',
  })
  const result = await pending.promise
  audit(db, auth, '生成云盘直接下载地址', accountId, requestId, '成功', {
    downloadId: result.downloadId, expiresAt: result.expiresAt,
  })
  return result
}
