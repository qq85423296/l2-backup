import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
import { ApiError } from '../lib/errors.js'
import { canonicalize } from '../lib/json.js'
import { nowIso, transaction } from '../db.js'
import { audit } from '../policy.js'
import { requirePermission } from './access-control.js'
import { scopedActiveAccount } from './user-resources.js'
import {
  accountAuthGeneration, accountConfig, assertCloudManualReady, FIXED_BACKUP_DIRECTORY, requireAccountOwner,
  requireEnabledAccountProvider, safeOperationError, selectOnlineNode, snapshotForAccount,
} from './storage-common.js'

export const MANUAL_UPLOAD_ROOT_PATH = `${FIXED_BACKUP_DIRECTORY}/手动文件`
export const MANUAL_UPLOAD_MAX_BYTES = 100 * 1024 * 1024
const PROTECTED_BACKUP_ROOT = FIXED_BACKUP_DIRECTORY.split('/').filter(Boolean).pop()
const PROTECTED = new Set([PROTECTED_BACKUP_ROOT, 'backups', 'tasks'])
const TERMINAL = new Set(['SUCCEEDED', 'FAILED', 'UNKNOWN'])

export function ensureStorageUploadSchema(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS storage_upload_requests (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    account_id TEXT NOT NULL REFERENCES storage_accounts(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    prepare_command_id TEXT UNIQUE REFERENCES commands(id) ON DELETE SET NULL,
    complete_command_id TEXT UNIQUE REFERENCES commands(id) ON DELETE SET NULL,
    requester_user_id TEXT NOT NULL REFERENCES users(id),
    parent_path TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('PENDING','SUCCEEDED','FAILED','UNKNOWN')),
    upload_url TEXT,
    upload_headers_json TEXT,
    expires_at TEXT,
    provider_file_id TEXT,
    provider_upload_id TEXT,
    prepare_key TEXT,
    prepare_hash TEXT,
    complete_key TEXT,
    complete_hash TEXT,
    error_json TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    prepared_at TEXT,
    complete_started_at TEXT,
    finished_at TEXT,
    updated_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_storage_upload_account ON storage_upload_requests(account_id,created_at DESC);
  CREATE UNIQUE INDEX IF NOT EXISTS uq_storage_upload_prepare_key ON storage_upload_requests(account_id,requester_user_id,prepare_key) WHERE prepare_key IS NOT NULL;
  CREATE UNIQUE INDEX IF NOT EXISTS uq_storage_upload_complete_key ON storage_upload_requests(account_id,requester_user_id,complete_key) WHERE complete_key IS NOT NULL;
  CREATE UNIQUE INDEX IF NOT EXISTS uq_storage_upload_active_path ON storage_upload_requests(account_id,path) WHERE status IN ('PENDING','UNKNOWN');`)
}

function idempotencyKey(value) {
  if (value === undefined || value === null || value === '') return null
  if (typeof value !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(value)) {
    throw new ApiError(400, 'INVALID_IDEMPOTENCY_KEY', 'Idempotency-Key 格式无效')
  }
  return value
}

function requestHash(value) {
  return createHash('sha256').update(canonicalize(value)).digest('hex')
}

function parentPath(value = '') {
  if (value === '' || value === undefined || value === null) return ''
  if (typeof value !== 'string' || value.length > 1024 || /[\u0000-\u001f\u007f]/.test(value)
    || value.includes('\\') || path.posix.isAbsolute(value) || path.win32.isAbsolute(value)
    || value.normalize('NFC') !== value || path.posix.normalize(value) !== value) {
    throw new ApiError(400, 'UNSAFE_PATH', 'parentPath 必须是手动文件目录下的规范相对路径')
  }
  const segments = value.split('/')
  if (segments.some(segment => !segment || segment === '.' || segment === '..')) {
    throw new ApiError(400, 'UNSAFE_PATH', 'parentPath 包含不安全路径段')
  }
  if (segments.some(segment => PROTECTED.has(segment.toLowerCase()))) {
    throw new ApiError(403, 'UPLOAD_PATH_PROTECTED', '禁止上传至备份命名空间或 backups/tasks 目录')
  }
  return value
}

function fileName(value) {
  if (typeof value !== 'string' || !value || value.length > 255 || value === '.' || value === '..'
    || value !== value.trim() || value.normalize('NFC') !== value || /[/\\\u0000-\u001f\u007f]/.test(value)) {
    throw new ApiError(400, 'UPLOAD_NAME_INVALID', '文件名必须是规范安全的单路径段')
  }
  if (PROTECTED.has(value.toLowerCase())) throw new ApiError(403, 'UPLOAD_PATH_PROTECTED', '文件名不得冒用受保护目录')
  return value
}

function uploadInput(body = {}, backupDirectory = FIXED_BACKUP_DIRECTORY) {
  const parent = parentPath(body.parentPath)
  const name = fileName(body.name)
  if (!Number.isSafeInteger(body.sizeBytes) || body.sizeBytes <= 0 || body.sizeBytes > MANUAL_UPLOAD_MAX_BYTES) {
    throw new ApiError(400, 'UPLOAD_SIZE_INVALID', '单文件大小必须是 1..100MiB 的安全整数')
  }
  if (typeof body.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(body.sha256)) {
    throw new ApiError(400, 'UPLOAD_SHA256_INVALID', 'sha256 必须是 64 位小写 hex')
  }
  return { parentPath: parent, name, sizeBytes: body.sizeBytes, sha256: body.sha256,
    path: `${backupDirectory}/手动文件/${parent ? `${parent}/` : ''}${name}` }
}

function parseError(value) {
  if (!value) return null
  try { return JSON.parse(value) } catch { return { code: 'UPLOAD_FAILED', message: '上传失败' } }
}

function uploadDto(row) {
  const upload = {
    uploadId: row.id, status: row.status, name: row.name, path: row.path, sizeBytes: row.size_bytes,
  }
  const unexpired = row.expires_at && Date.parse(row.expires_at) > Date.now()
  if (row.status === 'PENDING' && row.upload_url && unexpired) {
    upload.uploadUrl = row.upload_url
    upload.uploadHeaders = JSON.parse(row.upload_headers_json || '{}')
    upload.expiresAt = row.expires_at
  }
  if (row.status === 'SUCCEEDED') upload.sha256 = row.sha256
  const error = parseError(row.error_json)
  if (error) upload.error = error
  return { upload }
}

function cloudUploadAccount(db, auth, accountId) {
  const account = scopedActiveAccount(db, auth, accountId)
  requireEnabledAccountProvider(db, account)
  requireAccountOwner(account, auth)
  assertCloudManualReady(db, account)
  return account
}

function uploadRow(db, account, uploadId) {
  if (typeof uploadId !== 'string' || !uploadId) throw new ApiError(400, 'UPLOAD_ID_REQUIRED', '缺少 uploadId')
  const row = db.prepare('SELECT * FROM storage_upload_requests WHERE id=? AND account_id=? AND organization_id=?')
    .get(uploadId, account.id, account.organization_id)
  if (!row || row.requester_user_id !== account.owner_user_id) throw new ApiError(404, 'UPLOAD_NOT_FOUND', '上传请求不存在')
  return row
}

function expireIfNeeded(db, row) {
  if (row.status !== 'PENDING' || row.complete_command_id || !row.provider_file_id
    || !row.expires_at || Date.parse(row.expires_at) > Date.now()) return row
  const timestamp = nowIso()
  db.prepare(`UPDATE storage_upload_requests SET status='FAILED',upload_url=NULL,upload_headers_json=NULL,error_json=?,finished_at=?,updated_at=?
    WHERE id=? AND status='PENDING' AND complete_command_id IS NULL`)
    .run(JSON.stringify({ code: 'UPLOAD_URL_EXPIRED', message: '直传地址已过期，请重新选择文件上传' }), timestamp, timestamp, row.id)
  return db.prepare('SELECT * FROM storage_upload_requests WHERE id=?').get(row.id)
}

async function waitForUpload(db, id, stage, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs
  for (;;) {
    let row = db.prepare('SELECT * FROM storage_upload_requests WHERE id=?').get(id)
    if (!row) throw new ApiError(404, 'UPLOAD_NOT_FOUND', '上传请求不存在')
    row = expireIfNeeded(db, row)
    if (TERMINAL.has(row.status) || (stage === 'PREPARE' && row.upload_url)) return uploadDto(row)
    if (Date.now() >= deadline) {
      throw new ApiError(504, stage === 'PREPARE' ? 'UPLOAD_PREPARE_TIMEOUT' : 'UPLOAD_COMPLETE_TIMEOUT',
        'Agent 尚未返回已核验结果；请使用相同幂等键续查，不得视为上传成功', { uploadId: id, status: row.status })
    }
    await delay(25)
  }
}

export async function createStorageUploadPrepare(db, auth, accountId, body, requestId, key, options = {}) {
  ensureStorageUploadSchema(db)
  const account = cloudUploadAccount(db, auth, accountId)
  const input = uploadInput(body, accountConfig(account).namePath || FIXED_BACKUP_DIRECTORY)
  const idem = idempotencyKey(key)
  const hash = requestHash(input)
  if (idem) {
    const existing = db.prepare('SELECT * FROM storage_upload_requests WHERE account_id=? AND requester_user_id=? AND prepare_key=?')
      .get(account.id, auth.user.id, idem)
    if (existing) {
      if (existing.prepare_hash !== hash) throw new ApiError(409, 'IDEMPOTENCY_CONFLICT', '相同 Idempotency-Key 不能用于不同上传')
      return waitForUpload(db, existing.id, 'PREPARE', options.timeoutMs)
    }
  }
  const duplicate = db.prepare("SELECT * FROM storage_upload_requests WHERE account_id=? AND path=? AND status IN ('PENDING','UNKNOWN','SUCCEEDED')")
    .get(account.id, input.path)
  if (duplicate) throw new ApiError(409, 'UPLOAD_PATH_CONFLICT', '目标路径已有上传记录，禁止覆盖或重复创建上传会话')
  const node = selectOnlineNode(db, auth, { permission: 'task.manage', accountId: account.id })
  requirePermission(db, auth, 'task.manage', { nodeId: node.id, accountId: account.id })
  const { config, generation } = assertCloudManualReady(db, account)
  const id = randomUUID()
  const commandId = randomUUID()
  const timestamp = nowIso()
  transaction(db, () => {
    db.prepare(`INSERT INTO commands(id,node_id,run_id,restore_job_id,type,payload_json,status,created_at)
      VALUES(?,?,NULL,NULL,'STORAGE_UPLOAD_PREPARE',?,'PENDING',?)`).run(commandId, node.id, JSON.stringify({
      uploadId: id, accountId: account.id, provider: account.provider, ...input,
      rootRef: account.root, config: { ...config, authGeneration: generation },
      accountSnapshot: snapshotForAccount(account, auth.user.id), credentialVersion: account.credential_version,
    }), timestamp)
    db.prepare(`INSERT INTO storage_upload_requests(
      id,organization_id,account_id,node_id,prepare_command_id,requester_user_id,parent_path,name,path,size_bytes,sha256,
      status,prepare_key,prepare_hash,created_at,updated_at
    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,'PENDING',?,?,?,?)`).run(id, account.organization_id, account.id, node.id, commandId,
      auth.user.id, input.parentPath, input.name, input.path, input.sizeBytes, input.sha256, idem, hash, timestamp, timestamp)
    audit(db, auth, '准备手动文件直传', account.id, requestId, '已受理', { uploadId: id, commandId, path: input.path, sizeBytes: input.sizeBytes })
  })
  return waitForUpload(db, id, 'PREPARE', options.timeoutMs)
}

export async function completeStorageUpload(db, auth, accountId, uploadId, body, requestId, key, options = {}) {
  ensureStorageUploadSchema(db)
  const account = cloudUploadAccount(db, auth, accountId)
  let row = uploadRow(db, account, uploadId)
  if (body?.sha256 !== row.sha256) throw new ApiError(409, 'UPLOAD_HASH_MISMATCH', '完成摘要必须与 prepare 的 SHA-256 完全一致')
  const idem = idempotencyKey(key)
  const hash = requestHash({ uploadId, sha256: body.sha256 })
  if (idem) {
    const other = db.prepare('SELECT id FROM storage_upload_requests WHERE account_id=? AND requester_user_id=? AND complete_key=?')
      .get(account.id, auth.user.id, idem)
    if (other && other.id !== row.id) throw new ApiError(409, 'IDEMPOTENCY_CONFLICT', '相同 Idempotency-Key 不能用于不同上传')
    if (other && row.complete_hash !== hash) throw new ApiError(409, 'IDEMPOTENCY_CONFLICT', '相同 Idempotency-Key 的请求内容已变化')
  }
  if (TERMINAL.has(row.status)) return uploadDto(row)
  if (row.complete_command_id) return waitForUpload(db, row.id, 'COMPLETE', options.timeoutMs)
  row = expireIfNeeded(db, row)
  if (row.status !== 'PENDING' || !row.upload_url || !row.provider_file_id || !row.provider_upload_id) {
    throw new ApiError(409, 'UPLOAD_NOT_PREPARED', '直传会话尚未就绪或已经失效')
  }
  const prepareCommand = db.prepare('SELECT * FROM commands WHERE id=? AND type=\'STORAGE_UPLOAD_PREPARE\'').get(row.prepare_command_id)
  const preparePayload = prepareCommand ? JSON.parse(prepareCommand.payload_json) : null
  const generation = accountAuthGeneration(account)
  const config = accountConfig(account)
  if (!preparePayload || preparePayload.uploadId !== row.id || preparePayload.accountId !== account.id
    || preparePayload.rootRef !== account.root || preparePayload.config?.authGeneration !== generation
    || preparePayload.path !== row.path || preparePayload.sha256 !== row.sha256) {
    throw new ApiError(409, 'UPLOAD_COORDINATES_CHANGED', '当前账号、固定根、授权代次或上传坐标已变化')
  }
  const node = selectOnlineNode(db, auth, { permission: 'task.manage', nodeId: row.node_id, accountId: account.id })
  requirePermission(db, auth, 'task.manage', { nodeId: node.id, accountId: account.id })
  const commandId = randomUUID()
  const timestamp = nowIso()
  transaction(db, () => {
    db.prepare(`INSERT INTO commands(id,node_id,run_id,restore_job_id,type,payload_json,status,created_at)
      VALUES(?,?,NULL,NULL,'STORAGE_UPLOAD_COMPLETE',?,'PENDING',?)`).run(commandId, node.id, JSON.stringify({
      uploadId: row.id, accountId: account.id, provider: account.provider, parentPath: row.parent_path,
      name: row.name, path: row.path, sizeBytes: row.size_bytes, sha256: row.sha256,
      providerFileId: row.provider_file_id, providerUploadId: row.provider_upload_id,
      rootRef: account.root, config: { ...config, authGeneration: generation },
      accountSnapshot: snapshotForAccount(account, auth.user.id), credentialVersion: account.credential_version,
    }), timestamp)
    db.prepare('UPDATE storage_upload_requests SET complete_command_id=?,complete_key=?,complete_hash=?,complete_started_at=NULL,updated_at=? WHERE id=?')
      .run(commandId, idem, hash, timestamp, row.id)
    audit(db, auth, '完成手动文件直传', account.id, requestId, '已受理', { uploadId: row.id, commandId, path: row.path })
  })
  return waitForUpload(db, row.id, 'COMPLETE', options.timeoutMs)
}

function ackProviderId(value, label) {
  if (typeof value !== 'string' || !value || value.length > 512 || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new ApiError(409, 'UPLOAD_ACK_INVALID', `${label} 无效`)
  }
  return value
}

function safeDirectUrl(value) {
  if (typeof value !== 'string' || !value || value.length > 16384 || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new ApiError(409, 'UPLOAD_ACK_INVALID', '直传 URL 无效')
  }
  let parsed
  try { parsed = new URL(value) } catch { throw new ApiError(409, 'UPLOAD_ACK_INVALID', '直传 URL 无效') }
  if (parsed.protocol !== 'https:' || !parsed.hostname || parsed.username || parsed.password || parsed.hash) {
    throw new ApiError(409, 'UPLOAD_ACK_INVALID', '直传 URL 必须是无 userinfo/fragment 的 HTTPS 地址')
  }
  return value
}

function validateUploadAck(db, row, command, payload, preparing) {
  const commandPayload = JSON.parse(command.payload_json || '{}')
  const account = db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(row.account_id)
  if (!account || account.deleted_at) throw new ApiError(409, 'UPLOAD_ACK_ORPHAN', '上传账号已不存在')
  const { generation } = assertCloudManualReady(db, account)
  const common = payload.uploadId === row.id && payload.accountId === row.account_id && payload.provider === account.provider
    && payload.parentPath === row.parent_path && payload.name === row.name && payload.path === row.path
    && payload.sizeBytes === row.size_bytes && payload.sha256 === row.sha256
    && payload.rootRef === commandPayload.rootRef && payload.authGeneration === commandPayload.config?.authGeneration
    && payload.namePath === commandPayload.config?.namePath
  if (!common || commandPayload.uploadId !== row.id || commandPayload.accountId !== row.account_id
    || commandPayload.parentPath !== row.parent_path || commandPayload.name !== row.name || commandPayload.path !== row.path
    || commandPayload.sizeBytes !== row.size_bytes || commandPayload.sha256 !== row.sha256
    || (commandPayload.config?.dedicatedRootRef !== undefined
      && commandPayload.config.dedicatedRootRef !== commandPayload.rootRef)
    || (commandPayload.config?.namePath !== undefined
      && commandPayload.config.namePath !== payload.namePath)
    || commandPayload.rootRef !== account.root
    || generation !== commandPayload.config?.authGeneration || (preparing && row.prepare_command_id !== command.id)
    || (!preparing && row.complete_command_id !== command.id)) {
    throw new ApiError(409, 'UPLOAD_ACK_MISMATCH', '上传 ACK 账号、路径、摘要、固定根或授权代次不匹配')
  }
  return { commandPayload }
}

function failUploadAck(db, row, body, payload, timestamp) {
  const status = body.status === 'UNKNOWN' ? 'UNKNOWN' : 'FAILED'
  const error = status === 'UNKNOWN'
    ? { code: 'UPLOAD_UNKNOWN', message: '上传结果未知，禁止自动重放或报告成功' }
    : safeOperationError(payload.error, 'UPLOAD_FAILED')
  db.prepare(`UPDATE storage_upload_requests SET status=?,upload_url=NULL,upload_headers_json=NULL,error_json=?,finished_at=?,updated_at=? WHERE id=?`)
    .run(status, JSON.stringify(error), timestamp, timestamp, row.id)
}

export function updateStorageUploadForAck(db, command, body) {
  ensureStorageUploadSchema(db)
  const preparing = command.type === 'STORAGE_UPLOAD_PREPARE'
  const column = preparing ? 'prepare_command_id' : 'complete_command_id'
  const row = db.prepare(`SELECT * FROM storage_upload_requests WHERE ${column}=?`).get(command.id)
  if (!row) throw new ApiError(409, 'UPLOAD_ACK_ORPHAN', '上传 ACK 没有对应请求')
  const timestamp = nowIso()
  if (body.status === 'ACCEPTED') {
    db.prepare(`UPDATE storage_upload_requests SET ${preparing ? 'started_at' : 'complete_started_at'}=COALESCE(${preparing ? 'started_at' : 'complete_started_at'},?),updated_at=? WHERE id=?`)
      .run(timestamp, timestamp, row.id)
    return
  }
  const payload = body.payload || {}
  validateUploadAck(db, row, command, payload, preparing)
  if (body.status === 'FAILED' || body.status === 'UNKNOWN') return failUploadAck(db, row, body, payload, timestamp)
  if (body.status !== 'COMPLETED') throw new ApiError(409, 'UPLOAD_ACK_INVALID', '上传 ACK 状态无效')
  if (preparing) {
    const uploadUrl = safeDirectUrl(payload.uploadUrl)
    const expiresMs = Date.parse(payload.expiresAt || '')
    if (!Number.isFinite(expiresMs) || expiresMs <= Date.now()
      || payload.uploadHeaders?.['Content-Type'] !== 'application/octet-stream'
      || Object.keys(payload.uploadHeaders || {}).length !== 1) {
      throw new ApiError(409, 'UPLOAD_ACK_INVALID', '直传 URL 有效期或浏览器上传头无效')
    }
    const providerFileId = ackProviderId(payload.providerFileId, 'providerFileId')
    const providerUploadId = ackProviderId(payload.providerUploadId, 'providerUploadId')
    db.prepare(`UPDATE storage_upload_requests SET status='PENDING',upload_url=?,upload_headers_json=?,expires_at=?,provider_file_id=?,provider_upload_id=?,
      prepared_at=?,error_json=NULL,updated_at=? WHERE id=?`).run(uploadUrl, JSON.stringify({ 'Content-Type': 'application/octet-stream' }),
      payload.expiresAt, providerFileId, providerUploadId, timestamp, timestamp, row.id)
    return
  }
  if (payload.remoteVerified !== true || payload.providerFileId !== row.provider_file_id) {
    throw new ApiError(409, 'UPLOAD_ACK_INVALID', '完成 ACK 缺少同一远端文件的强核验证据')
  }
  db.prepare(`UPDATE storage_upload_requests SET status='SUCCEEDED',upload_url=NULL,upload_headers_json=NULL,error_json=NULL,finished_at=?,updated_at=? WHERE id=?`)
    .run(timestamp, timestamp, row.id)
}
