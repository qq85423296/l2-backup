import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { ApiError } from '../lib/errors.js'
import { nowIso, transaction } from '../db.js'
import { audit } from '../policy.js'
import { requirePermission } from './access-control.js'
import { scopedActiveAccount } from './user-resources.js'
import {
  accountAuthGeneration, accountConfig, assertCloudManualReady, requireAccountOwner,
  requireEnabledAccountProvider, safeOperationError, selectOnlineNode, singleAccountNode, snapshotForAccount,
} from './storage-common.js'

const MAX_TEXT_BYTES = 2 * 1024 * 1024
const MAX_IMAGE_BYTES = 3 * 1024 * 1024
const MAX_DATA_URI_BYTES = 3 * 1024 * 1024

function normalizePreviewPath(value) {
  if (typeof value !== 'string' || !value || value.length > 1024 || value.includes('\0')
    || value.includes('\\') || path.posix.isAbsolute(value) || path.win32.isAbsolute(value) || /[\r\n]/.test(value)) {
    throw new ApiError(400, 'UNSAFE_PATH', '预览路径必须是非空安全相对文件路径')
  }
  const segments = value.split('/')
  if (segments.some(segment => !segment || segment === '.' || segment === '..')) {
    throw new ApiError(400, 'UNSAFE_PATH', '预览路径包含不安全路径段')
  }
  return path.posix.normalize(value)
}

function previewDto(row, provider) {
  return {
    preview: {
      previewId: row.id,
      accountId: row.account_id,
      provider,
      path: row.path,
      status: row.status,
      result: row.result_json ? JSON.parse(row.result_json) : null,
      error: row.error_json ? JSON.parse(row.error_json) : null,
      createdAt: row.created_at,
      startedAt: row.started_at || null,
      finishedAt: row.finished_at || null,
    },
  }
}

function previewAccount(db, auth, accountId) {
  const account = scopedActiveAccount(db, auth, accountId)
  requireEnabledAccountProvider(db, account)
  if (account.provider !== 'local-fs') requireAccountOwner(account, auth)
  return account
}

export function createStoragePreview(db, auth, accountId, body, requestId) {
  const account = previewAccount(db, auth, accountId)
  const pathValue = normalizePreviewPath(body?.path)
  const node = account.provider === 'local-fs'
    ? singleAccountNode(db, auth, account)
    : selectOnlineNode(db, auth, { permission: 'version.read', accountId: account.id, requiredProvider: account.provider, providerStatus: '可用' })
  requirePermission(db, auth, 'version.read', { nodeId: node.id })
  requirePermission(db, auth, 'version.read', { accountId: account.id })
  const config = accountConfig(account)
  const authGeneration = accountAuthGeneration(account)
  const id = randomUUID()
  const commandId = randomUUID()
  const timestamp = nowIso()
  return transaction(db, () => {
    db.prepare(`INSERT INTO commands(id,node_id,run_id,restore_job_id,type,payload_json,status,created_at)
      VALUES(?,?,NULL,NULL,'STORAGE_PREVIEW',?,'PENDING',?)`).run(commandId, node.id, JSON.stringify({
      previewId: id, accountId: account.id, provider: account.provider, path: pathValue,
      rootRef: account.root, config: { ...config, authGeneration }, accountSnapshot: snapshotForAccount(account, auth.user.id),
      credentialVersion: account.credential_version,
    }), timestamp)
    db.prepare(`INSERT INTO storage_preview_requests(
      id,organization_id,account_id,node_id,command_id,requester_user_id,path,status,created_at
    ) VALUES(?,?,?,?,?,?,?,'PENDING',?)`).run(id, account.organization_id, account.id, node.id, commandId,
      auth.user.id, pathValue, timestamp)
    audit(db, auth, '预览存储文件', account.id, requestId, '已受理', { previewId: id, commandId, path: pathValue })
    return { ...previewDto(db.prepare('SELECT * FROM storage_preview_requests WHERE id=?').get(id), account.provider), commandId }
  })
}

export function getStoragePreview(db, auth, accountId, previewId) {
  const account = previewAccount(db, auth, accountId)
  const row = db.prepare('SELECT * FROM storage_preview_requests WHERE id=? AND account_id=? AND organization_id=?')
    .get(previewId, account.id, account.organization_id)
  if (!row) throw new ApiError(404, 'PREVIEW_NOT_FOUND', '文件预览请求不存在')
  requirePermission(db, auth, 'version.read', { nodeId: row.node_id })
  requirePermission(db, auth, 'version.read', { accountId: account.id })
  return previewDto(row, account.provider)
}

function validatePreviewAck(db, row, command, payload) {
  const account = db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(row.account_id)
  if (!account) throw new ApiError(409, 'PREVIEW_ACK_ORPHAN', '文件预览账号已不存在')
  requireEnabledAccountProvider(db, account)
  if (account.provider !== 'local-fs') assertCloudManualReady(db, account)
  const commandPayload = JSON.parse(command.payload_json || '{}')
  const expectedGeneration = commandPayload.config?.authGeneration
  const generationMatches = expectedGeneration === undefined || expectedGeneration === 0
    ? payload.authGeneration === undefined || payload.authGeneration === expectedGeneration
    : payload.authGeneration === expectedGeneration
  const expectedNamePath = commandPayload.config?.namePath
  const namePathMatches = expectedNamePath === undefined || expectedNamePath === null
    ? payload.namePath === undefined || payload.namePath === null
    : payload.namePath === expectedNamePath
  const currentGenerationMatches = account.provider === 'local-fs'
    || (accountAuthGeneration(account) === expectedGeneration
      && account.root === commandPayload.rootRef)
  if (payload.previewId !== row.id || payload.accountId !== row.account_id || payload.path !== row.path
    || commandPayload.previewId !== row.id || commandPayload.accountId !== row.account_id || commandPayload.path !== row.path
    || payload.rootRef !== commandPayload.rootRef || payload.provider !== commandPayload.provider
    || commandPayload.provider !== account.provider || !generationMatches || !currentGenerationMatches || !namePathMatches) {
    throw new ApiError(409, 'PREVIEW_ACK_MISMATCH', '文件预览 ACK 坐标、Provider、目录身份或授权代次不匹配')
  }
  return { commandPayload }
}

function previewName(value, fallback) {
  const name = value === undefined ? fallback : value
  if (typeof name !== 'string' || !name || name.length > 255 || name === '.' || name === '..'
    || name.includes('/') || name.includes('\\') || /[\u0000-\u001f\u007f]/.test(name)) {
    throw new ApiError(409, 'PREVIEW_ACK_INVALID', '预览文件名无效')
  }
  return name
}

function previewDataUri(value, kind) {
  if (value === undefined || value === null) return null
  if (kind !== 'image' || typeof value !== 'string' || Buffer.byteLength(value) > MAX_DATA_URI_BYTES) {
    throw new ApiError(409, 'PREVIEW_ACK_INVALID', '图片预览必须是大小受限的受支持 data URI')
  }
  const match = /^data:image\/(png|jpeg|gif|webp);base64,([A-Za-z0-9+/]+={0,2})$/.exec(value)
  if (!match || match[2].length % 4 !== 0) throw new ApiError(409, 'PREVIEW_ACK_INVALID', '图片预览 data URI 格式无效')
  const bytes = Buffer.from(match[2], 'base64')
  if (!bytes.length || bytes.length > MAX_IMAGE_BYTES) throw new ApiError(409, 'PREVIEW_ACK_INVALID', '图片预览内容为空或超过 3 MiB')
  return value
}

function previewResult(payload, row) {
  const kind = payload.kind === undefined ? 'binary' : payload.kind
  if (!['text', 'image', 'binary'].includes(kind)) throw new ApiError(409, 'PREVIEW_ACK_INVALID', '预览 kind 无效')
  const result = { name: previewName(payload.name, path.posix.basename(row.path)), kind }
  if (payload.sizeBytes !== undefined && payload.sizeBytes !== null) {
    if (!Number.isSafeInteger(payload.sizeBytes) || payload.sizeBytes < 0) throw new ApiError(409, 'PREVIEW_ACK_INVALID', '预览文件大小无效')
    result.sizeBytes = payload.sizeBytes
  }
  if (payload.sha256 !== undefined && payload.sha256 !== null) {
    if (typeof payload.sha256 !== 'string' || !/^(?:sha256:)?[0-9a-f]{64}$/.test(payload.sha256)) {
      throw new ApiError(409, 'PREVIEW_ACK_INVALID', '预览 SHA-256 无效')
    }
    result.sha256 = payload.sha256
  }
  if (payload.mimeType !== undefined && payload.mimeType !== null) {
    if (typeof payload.mimeType !== 'string' || payload.mimeType.length > 255
      || !/^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]*\/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]*(?:\s*;[^\r\n]{0,128})?$/.test(payload.mimeType)) {
      throw new ApiError(409, 'PREVIEW_ACK_INVALID', '预览 MIME 类型无效')
    }
    result.mimeType = payload.mimeType
  }
  if (payload.text !== undefined && payload.text !== null) {
    if (kind !== 'text' || typeof payload.text !== 'string' || Buffer.byteLength(payload.text) > MAX_TEXT_BYTES) {
      throw new ApiError(409, 'PREVIEW_ACK_INVALID', '文本预览必须是最大 2 MiB 的文本')
    }
    result.text = payload.text
  }
  const dataUri = previewDataUri(payload.dataUri, kind)
  if (dataUri) result.dataUri = dataUri
  return result
}

export function updateStoragePreviewForAck(db, command, body) {
  const row = db.prepare('SELECT * FROM storage_preview_requests WHERE command_id=?').get(command.id)
  if (!row) throw new ApiError(409, 'PREVIEW_ACK_ORPHAN', '文件预览 ACK 没有对应请求')
  const timestamp = nowIso()
  if (body.status === 'ACCEPTED') {
    db.prepare('UPDATE storage_preview_requests SET started_at=COALESCE(started_at,?) WHERE id=?').run(timestamp, row.id)
    return
  }
  const payload = body.payload || {}
  validatePreviewAck(db, row, command, payload)
  if (body.status === 'UNKNOWN') {
    db.prepare("UPDATE storage_preview_requests SET status='UNKNOWN',error_json=?,finished_at=? WHERE id=?")
      .run(JSON.stringify({ code: 'PREVIEW_UNKNOWN', message: '文件预览结果未知，请核查后重试' }), timestamp, row.id)
    return
  }
  if (body.status === 'FAILED') {
    db.prepare("UPDATE storage_preview_requests SET status='FAILED',error_json=?,finished_at=? WHERE id=?")
      .run(JSON.stringify(safeOperationError(payload.error, 'PREVIEW_FAILED')), timestamp, row.id)
    return
  }
  if (body.status !== 'COMPLETED') throw new ApiError(409, 'PREVIEW_ACK_INVALID', '文件预览 ACK 状态无效')
  const result = previewResult(payload, row)
  db.prepare("UPDATE storage_preview_requests SET status='SUCCEEDED',result_json=?,error_json=NULL,finished_at=? WHERE id=?")
    .run(JSON.stringify(result), timestamp, row.id)
}
