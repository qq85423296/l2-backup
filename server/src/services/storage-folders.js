import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { ApiError } from '../lib/errors.js'
import { nowIso, transaction } from '../db.js'
import { audit } from '../policy.js'
import { requirePermission } from './access-control.js'
import { scopedActiveAccount } from './user-resources.js'
import {
  accountAuthGeneration, accountConfig, assertCloudManualReady, FIXED_BACKUP_DIRECTORY, requireAccountOwner,
  requireEnabledAccountProvider, safeOperationError, selectOnlineNode, snapshotForAccount,
} from './storage-common.js'

function normalizeParent(value = '') {
  if (value === '' || value === undefined || value === null) return ''
  if (typeof value !== 'string' || value.length > 1024 || value.includes('\0') || value.includes('\\')
    || path.posix.isAbsolute(value) || path.win32.isAbsolute(value) || /[\r\n]/.test(value)) {
    throw new ApiError(400, 'UNSAFE_PATH', '父目录必须是固定备份根内的安全相对路径')
  }
  const segments = value.split('/')
  if (segments.some(segment => !segment || segment === '.' || segment === '..')) throw new ApiError(400, 'UNSAFE_PATH', '父目录包含不安全路径段')
  return path.posix.normalize(value)
}

function folderName(value) {
  if (typeof value !== 'string' || !value || value.length > 255 || value === '.' || value === '..'
    || /[/\\\u0000-\u001f\u007f]/.test(value)) throw new ApiError(400, 'FOLDER_NAME_INVALID', '目录名称必须是单个安全路径段')
  return value
}

function folderDto(row) {
  return {
    folder: {
      folderId: row.id,
      parentPath: row.parent_path,
      name: row.name,
      path: row.path || null,
      status: row.status,
      error: row.error_json ? JSON.parse(row.error_json) : null,
      createdAt: row.created_at,
      startedAt: row.started_at || null,
      finishedAt: row.finished_at || null,
    },
  }
}

function cloudAccount(db, auth, accountId) {
  const account = scopedActiveAccount(db, auth, accountId)
  requireEnabledAccountProvider(db, account)
  requireAccountOwner(account, auth)
  assertCloudManualReady(db, account)
  return account
}

const PROTECTED_FOLDER_ROOT = FIXED_BACKUP_DIRECTORY.split('/').filter(Boolean).pop()

function mutateStorageFolder(db, auth, accountId, body, requestId, operation) {
  const account = cloudAccount(db, auth, accountId)
  const parentPath = normalizeParent(body?.parentPath)
  const name = folderName(body?.name)
  const node = selectOnlineNode(db, auth, { permission: 'task.manage', accountId: account.id })
  requirePermission(db, auth, 'task.manage', { accountId: account.id })
  const config = accountConfig(account)
  const authGeneration = accountAuthGeneration(account)
  const expectedPath = parentPath ? `${parentPath}/${name}` : name
  if (operation === 'DELETE' && PROTECTED_FOLDER_ROOT
    && (expectedPath === PROTECTED_FOLDER_ROOT || expectedPath.startsWith(`${PROTECTED_FOLDER_ROOT}/`))) {
    throw new ApiError(403, 'FOLDER_DELETE_PROTECTED', '固定备份命名空间及其子目录禁止直接删除')
  }
  const id = randomUUID()
  const commandId = randomUUID()
  const timestamp = nowIso()
  return transaction(db, () => {
    db.prepare(`INSERT INTO commands(id,node_id,run_id,restore_job_id,type,payload_json,status,created_at)
      VALUES(?,?,NULL,NULL,'STORAGE_FOLDER_CREATE',?,'PENDING',?)`).run(commandId, node.id, JSON.stringify({
      folderId: id, accountId: account.id, provider: account.provider, parentPath, name, path: expectedPath,
      ...(operation === 'DELETE' ? { operation: 'DELETE' } : {}),
      rootRef: account.root, config: { ...config, authGeneration }, accountSnapshot: snapshotForAccount(account, auth.user.id),
      credentialVersion: account.credential_version, locateBeforeCreate: true, allowRename: false,
    }), timestamp)
    db.prepare(`INSERT INTO storage_folder_requests(id,organization_id,account_id,node_id,command_id,parent_path,name,status,created_at)
      VALUES(?,?,?,?,?,?,?,'PENDING',?)`).run(id, account.organization_id, account.id, node.id, commandId, parentPath, name, timestamp)
    audit(db, auth, operation === 'DELETE' ? '删除云盘空目录' : '创建云盘目录', account.id, requestId, '已受理', { folderId: id, commandId, path: expectedPath })
    return { ...folderDto(db.prepare('SELECT * FROM storage_folder_requests WHERE id=?').get(id)), commandId }
  })
}

export function createStorageFolder(db, auth, accountId, body, requestId) {
  return mutateStorageFolder(db, auth, accountId, body, requestId, 'CREATE')
}

export function deleteStorageFolder(db, auth, accountId, body, requestId) {
  return mutateStorageFolder(db, auth, accountId, body, requestId, 'DELETE')
}

export function getStorageFolder(db, auth, accountId, folderId) {
  const account = cloudAccount(db, auth, accountId)
  const row = db.prepare('SELECT * FROM storage_folder_requests WHERE id=? AND account_id=? AND organization_id=?')
    .get(folderId, account.id, account.organization_id)
  if (!row) throw new ApiError(404, 'FOLDER_NOT_FOUND', '云盘目录请求不存在')
  requirePermission(db, auth, 'task.manage', { nodeId: row.node_id, accountId: account.id })
  return folderDto(row)
}

export function updateStorageFolderForAck(db, command, body) {
  const row = db.prepare('SELECT * FROM storage_folder_requests WHERE command_id=?').get(command.id)
  if (!row) throw new ApiError(409, 'FOLDER_ACK_ORPHAN', '云盘目录 ACK 没有对应请求')
  const timestamp = nowIso()
  if (body.status === 'ACCEPTED') {
    db.prepare('UPDATE storage_folder_requests SET started_at=COALESCE(started_at,?) WHERE id=?').run(timestamp, row.id)
    return
  }
  const payload = body.payload || {}
  const commandPayload = JSON.parse(command.payload_json || '{}')
  const deleting = commandPayload.operation === 'DELETE'
  const account = db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(row.account_id)
  if (!account || account.deleted_at) throw new ApiError(409, 'FOLDER_ACK_ORPHAN', '云盘目录账号已不存在')
  const expectedGeneration = commandPayload.config?.authGeneration
  if (payload.folderId !== row.id || payload.accountId !== row.account_id || payload.provider !== account.provider
    || payload.parentPath !== row.parent_path || payload.name !== row.name || payload.rootRef !== commandPayload.rootRef
    || payload.authGeneration !== expectedGeneration || accountAuthGeneration(account) !== expectedGeneration
    || payload.namePath !== commandPayload.config?.namePath || commandPayload.folderId !== row.id
    || commandPayload.accountId !== row.account_id || commandPayload.path !== (row.parent_path ? `${row.parent_path}/${row.name}` : row.name)
    || (commandPayload.operation !== undefined && !['CREATE', 'DELETE'].includes(commandPayload.operation))) {
    throw new ApiError(409, 'FOLDER_ACK_MISMATCH', '云盘目录 ACK 坐标、固定根或授权代次不匹配')
  }
  if (body.status === 'UNKNOWN') {
    db.prepare("UPDATE storage_folder_requests SET status='UNKNOWN',error_json=?,finished_at=? WHERE id=?")
      .run(JSON.stringify({
        code: 'FOLDER_UNKNOWN',
        message: deleting ? '云盘目录删除结果未知，请先核查再重试' : '云盘目录创建结果未知，请先查重再重试',
      }), timestamp, row.id)
    return
  }
  if (body.status === 'FAILED') {
    db.prepare("UPDATE storage_folder_requests SET status='FAILED',error_json=?,finished_at=? WHERE id=?")
      .run(JSON.stringify(safeOperationError(payload.error, deleting ? 'FOLDER_DELETE_FAILED' : 'FOLDER_CREATE_FAILED')), timestamp, row.id)
    return
  }
  if (body.status !== 'COMPLETED') throw new ApiError(409, 'FOLDER_ACK_INVALID', '云盘目录 ACK 状态无效')
  if (deleting) {
    if (payload.deletedPath !== commandPayload.path || typeof payload.deleted !== 'boolean') {
      throw new ApiError(409, 'FOLDER_ACK_INVALID', '目录删除必须返回原请求路径和明确的 deleted 布尔结果')
    }
  } else if (payload.renamed === true || (payload.created !== true && payload.existed !== true)
    || payload.createdPath !== commandPayload.path) {
    throw new ApiError(409, 'FOLDER_ACK_INVALID', '目录创建必须先定位且返回固定根内的原请求路径，禁止静默改名')
  }
  db.prepare("UPDATE storage_folder_requests SET status='SUCCEEDED',path=?,error_json=NULL,finished_at=? WHERE id=?")
    .run(commandPayload.path, timestamp, row.id)
}
