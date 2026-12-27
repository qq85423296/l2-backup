import { randomUUID } from 'node:crypto'
import { ApiError } from '../lib/errors.js'
import { nowIso, transaction } from '../db.js'
import { audit, scopedVersion } from '../policy.js'
import { requirePermission } from './access-control.js'
import { scopedActiveAccount } from './user-resources.js'
import {
  accountAuthGeneration, accountConfig, assertCloudManualReady, assertCurrentAccountMatchesSnapshot,
  requireEnabledAccountProvider, safeOperationError, selectOnlineNode, selectSystemOnlineNode, versionOperationCoordinates,
} from './storage-common.js'

const ACTIVE_RESTORE_SQL = `SELECT 1 AS ok FROM restore_jobs WHERE version_id=? AND finished_at IS NULL
  AND status NOT IN ('已完成','恢复失败','复核未通过','SUCCEEDED','FAILED','CANCELLED') LIMIT 1`

function deletionDto(row) {
  return {
    deletionId: row.id,
    versionId: row.version_id,
    runId: row.run_id,
    taskId: row.task_id,
    accountId: row.account_id,
    nodeId: row.node_id,
    requesterUserId: row.requester_user_id || null,
    reason: row.reason,
    status: row.status,
    error: row.error_json ? JSON.parse(row.error_json) : null,
    createdAt: row.created_at,
    startedAt: row.started_at || null,
    finishedAt: row.finished_at || null,
    deletedAt: row.deleted_at || null,
  }
}

function deletionRecord(db, deletionId) {
  return db.prepare(`SELECT r.*,v.run_id,v.task_id,v.deleted_at FROM backup_delete_requests r
    JOIN backup_sets v ON v.id=r.version_id WHERE r.id=?`).get(deletionId)
}

function activeRestore(db, versionId) {
  return Boolean(db.prepare(ACTIVE_RESTORE_SQL).get(versionId))
}

export function activeDeletion(db, versionId) {
  return db.prepare(`SELECT r.id FROM backup_delete_requests r JOIN commands c ON c.id=r.command_id
    WHERE r.version_id=? AND r.status='PENDING' AND c.status IN ('PENDING','DELIVERED','ACCEPTED')`).get(versionId)
}

function assertDeletable(db, version) {
  if (version.deleted_at) throw new ApiError(409, 'VERSION_DELETED', '备份版本已经删除')
  if (version.locked) throw new ApiError(409, 'VERSION_LOCKED', '锁定版本不能删除，请先解除锁定')
  if (activeRestore(db, version.id)) throw new ApiError(409, 'RESTORE_ACTIVE', '版本仍有进行中的恢复任务，不能删除')
  if (activeDeletion(db, version.id)) throw new ApiError(409, 'DELETE_IN_PROGRESS', '版本已有进行中的删除命令')
}

function legacyDeletionCoordinates(db, account, version, coordinates) {
  if (coordinates.packageNaming || version.provider === 'local-fs') return coordinates
  const task = db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(version.task_id)
  const node = db.prepare('SELECT * FROM nodes WHERE id=?').get(version.node_id)
  if (!task || !node || task.node_id !== version.node_id || task.target_account_id !== version.target_account_id) {
    throw new ApiError(409, 'COORDINATES_REQUIRED', '旧 ZIP 缺少不可变命名，且当前任务/节点/账号身份不一致；请人工核查历史坐标')
  }
  const naming = { nodeName: node.name, accountName: account.name, taskName: task.name }
  const taskSnapshot = coordinates.taskSnapshot || {}
  const accountSnapshot = coordinates.accountSnapshot || {}
  const historical = {
    nodeName: coordinates.nodeName ?? taskSnapshot.nodeName,
    accountName: coordinates.accountName ?? taskSnapshot.accountName ?? taskSnapshot.storageAccountName
      ?? taskSnapshot.account?.accountName ?? taskSnapshot.account?.storageAccountName
      ?? accountSnapshot.accountName ?? accountSnapshot.storageAccountName
      ?? accountSnapshot.account?.accountName ?? accountSnapshot.account?.storageAccountName,
    taskName: coordinates.taskName ?? taskSnapshot.taskName ?? taskSnapshot.name,
  }
  for (const key of ['nodeName', 'accountName', 'taskName']) {
    if (historical[key] !== undefined && historical[key] !== naming[key]) {
      throw new ApiError(409, 'COORDINATES_REQUIRED',
        `旧 ZIP 的 ${key} 已从“${historical[key]}”变更为“${naming[key]}”，无法证明当前候选目录属于该历史版本；请恢复创建时名称或提供不可变 packageNaming 后重试`)
    }
  }
  return {
    ...coordinates,
    nodeName: naming.nodeName,
    accountName: naming.accountName,
    taskName: naming.taskName,
    packageNaming: naming,
    legacyPackageNamingUnverified: true,
    legacyPackageIdentity: {
      runId: version.run_id,
      versionId: version.id,
      taskId: version.task_id,
      nodeId: version.node_id,
      ...naming,
    },
  }
}

function deletionOperationCoordinates(db, account, version) {
  return legacyDeletionCoordinates(db, account, version, versionOperationCoordinates(db, version))
}

function selectDeletionNode(db, organizationId, preferredNodeId, pluginId = null) {
  const rows = db.prepare('SELECT * FROM nodes WHERE organization_id=? AND enabled=1 AND deleted_at IS NULL ORDER BY CASE WHEN id=? THEN 0 ELSE 1 END,last_heartbeat DESC,id')
    .all(organizationId, preferredNodeId)
    .filter(node => !pluginId || (node.provider_type === pluginId && node.provider_status === '可用'))
  const online = rows.find(candidate => Number.isFinite(Date.parse(candidate.last_heartbeat || ''))
    && Date.now() - Date.parse(candidate.last_heartbeat || '') < 120000)
  const node = online || rows[0]
  if (!node) throw new ApiError(409, 'NODE_ONLINE_REQUIRED', '清理需要保留一个加载相同插件且可接收删除命令的 Agent 节点')
  return node
}

export function enqueueBackupVersionDeletion(db, account, version, requesterUserId, reason, { parentRequestId = null, nodeId = null, allowOffline = false } = {}) {
  if (account.provider !== version.provider) throw new ApiError(409, 'ACCOUNT_SNAPSHOT_MISMATCH', '版本 Provider 与当前账号不一致')
  const coordinates = deletionOperationCoordinates(db, account, version)
  assertCurrentAccountMatchesSnapshot(account, coordinates)
  const external = account.provider !== 'local-fs'
  const executorNodeId = nodeId || (external
    ? (allowOffline
      ? selectDeletionNode(db, account.organization_id, version.node_id, account.provider)
      : selectSystemOnlineNode(db, account.organization_id, version.node_id)).id
    : version.node_id)
  const deletionId = randomUUID()
  const commandId = randomUUID()
  const timestamp = nowIso()
  db.prepare(`INSERT INTO commands(id,node_id,run_id,restore_job_id,type,payload_json,status,created_at)
    VALUES(?,?,NULL,NULL,'BACKUP_DELETE',?,'PENDING',?)`).run(commandId, executorNodeId, JSON.stringify({
    deletionId,
    versionId: version.id,
    runId: version.run_id,
    taskId: version.task_id,
    accountId: account.id,
    targetAccountId: account.id,
    provider: account.provider,
    rootRef: coordinates.rootRef,
    subdirectory: coordinates.subdirectory,
    taskName: coordinates.taskName,
    ...(coordinates.nodeName ? { nodeName: coordinates.nodeName } : {}),
    ...(coordinates.accountName ? { accountName: coordinates.accountName } : {}),
    ...(coordinates.packageNaming ? { packageNaming: coordinates.packageNaming } : {}),
    ...(coordinates.legacyPackageNamingUnverified === true ? {
      legacyPackageNamingUnverified: true,
      legacyPackageIdentity: coordinates.legacyPackageIdentity,
      createdAt: version.created_at,
    } : {}),
    task: coordinates.taskSnapshot,
    taskSnapshot: coordinates.taskSnapshot,
    versionSnapshot: coordinates.versionSnapshot,
    config: coordinates.config,
    authGeneration: coordinates.config.authGeneration,
    namePath: coordinates.config.namePath,
    accountSnapshot: coordinates.accountSnapshot,
    credentialVersion: account.credential_version,
    reason,
  }), timestamp)
  db.prepare(`INSERT INTO backup_delete_requests(
    id,organization_id,account_id,node_id,command_id,version_id,requester_user_id,parent_request_id,reason,status,created_at
  ) VALUES(?,?,?,?,?,?,?,?,?,'PENDING',?)`).run(deletionId, account.organization_id, account.id, executorNodeId,
    commandId, version.id, requesterUserId, parentRequestId, reason, timestamp)
  return { deletionId, commandId }
}

export function deleteBackupVersion(db, auth, versionId, requestId) {
  const version = scopedVersion(db, auth, versionId)
  const account = scopedActiveAccount(db, auth, version.target_account_id)
  requirePermission(db, auth, 'task.manage', { nodeId: version.node_id })
  requirePermission(db, auth, 'task.manage', { accountId: account.id })
  requireEnabledAccountProvider(db, account)
  if (account.provider !== 'local-fs') assertCloudManualReady(db, account)
  const node = account.provider === 'local-fs'
    ? { id: version.node_id }
    : selectOnlineNode(db, auth, { permission: 'task.manage', accountId: account.id })
  return transaction(db, () => {
    const current = db.prepare('SELECT * FROM backup_sets WHERE id=?').get(version.id)
    assertDeletable(db, current)
    const { deletionId, commandId } = enqueueBackupVersionDeletion(db, account, current, auth.user.id, 'manual', { nodeId: node.id })
    audit(db, auth, '删除备份版本', current.id, requestId, '已受理', { deletionId, commandId, provider: account.provider })
    return { deletion: deletionDto(deletionRecord(db, deletionId)), commandId }
  })
}

export function getBackupDeletion(db, auth, deletionId) {
  const row = deletionRecord(db, deletionId)
  if (!row) throw new ApiError(404, 'DELETE_NOT_FOUND', '备份删除请求不存在')
  const account = scopedActiveAccount(db, auth, row.account_id)
  requirePermission(db, auth, 'version.read', { nodeId: row.node_id })
  requirePermission(db, auth, 'version.read', { accountId: account.id })
  return { deletion: deletionDto(row) }
}

function validLegacyDeletionCommand(commandPayload, coordinates, version) {
  const legacy = commandPayload.legacyPackageNamingUnverified === true
  if (!legacy) {
    return commandPayload.legacyPackageNamingUnverified === undefined && commandPayload.legacyPackageIdentity === undefined
  }
  if (coordinates.packageNaming || version.provider === 'local-fs') return false
  const identity = commandPayload.legacyPackageIdentity
  const naming = commandPayload.packageNaming
  if (!identity || !naming || typeof identity !== 'object' || typeof naming !== 'object') return false
  return identity.runId === version.run_id && identity.versionId === version.id
    && identity.taskId === version.task_id && identity.nodeId === version.node_id
    && commandPayload.createdAt === version.created_at
    && ['nodeName', 'accountName', 'taskName'].every(key => typeof identity[key] === 'string'
      && identity[key].length > 0 && identity[key] === naming[key])
}

function validateBackupDeleteAck(db, row, command, payload) {
  const version = db.prepare('SELECT * FROM backup_sets WHERE id=?').get(row.version_id)
  const account = db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(row.account_id)
  if (!version || !account) throw new ApiError(409, 'BACKUP_DELETE_ACK_ORPHAN', '备份删除版本或账号已不存在')
  requireEnabledAccountProvider(db, account)
  const coordinates = versionOperationCoordinates(db, version)
  const commandPayload = JSON.parse(command.payload_json || '{}')
  const expectedGeneration = commandPayload.config?.authGeneration
  const generationMatches = expectedGeneration === undefined || expectedGeneration === 0
    ? payload.authGeneration === undefined || payload.authGeneration === expectedGeneration
    : payload.authGeneration === expectedGeneration
  const expectedNamePath = commandPayload.config?.namePath
  const namePathMatches = expectedNamePath === undefined || expectedNamePath === null
    ? payload.namePath === undefined || payload.namePath === null
    : payload.namePath === expectedNamePath
  const currentAccountMatches = account.root === commandPayload.rootRef && (account.provider === 'local-fs'
    || (assertCloudManualReady(db, account) && accountAuthGeneration(account) === expectedGeneration
      && accountConfig(account).namePath === commandPayload.config?.namePath))
  if (command.run_id !== null || command.node_id !== row.node_id
    || payload.deletionId !== row.id || payload.versionId !== row.version_id || payload.runId !== version.run_id
    || payload.accountId !== row.account_id || payload.provider !== account.provider
    || commandPayload.deletionId !== row.id || commandPayload.versionId !== row.version_id
    || commandPayload.runId !== version.run_id || commandPayload.taskId !== version.task_id
    || commandPayload.accountId !== row.account_id || commandPayload.provider !== account.provider
    || commandPayload.subdirectory !== coordinates.subdirectory || commandPayload.rootRef !== coordinates.rootRef
    || (commandPayload.taskName !== undefined && commandPayload.taskName !== coordinates.taskName)
    || (commandPayload.packageNaming?.taskName !== undefined && commandPayload.packageNaming.taskName !== coordinates.taskName)
    || (commandPayload.packageNaming?.subdirectory !== undefined && commandPayload.packageNaming.subdirectory !== coordinates.subdirectory)
    || version.target_account_id !== account.id || version.provider !== account.provider
    || !validLegacyDeletionCommand(commandPayload, coordinates, version)
    || payload.rootRef !== commandPayload.rootRef || (payload.taskId !== undefined && payload.taskId !== version.task_id)
    || (payload.taskName !== undefined && payload.taskName !== coordinates.taskName)
    || (payload.subdirectory !== undefined && payload.subdirectory !== coordinates.subdirectory)
    || !generationMatches || !currentAccountMatches || !namePathMatches) {
    throw new ApiError(409, 'BACKUP_DELETE_ACK_MISMATCH', '备份删除 ACK 业务坐标、Provider、目录身份或授权代次不匹配')
  }
  return { version, account, commandPayload }
}

export function updateBackupDeleteForAck(db, command, body) {
  const row = db.prepare('SELECT * FROM backup_delete_requests WHERE command_id=?').get(command.id)
  if (!row) throw new ApiError(409, 'BACKUP_DELETE_ACK_ORPHAN', '备份删除 ACK 没有对应请求')
  const timestamp = nowIso()
  if (body.status === 'ACCEPTED') {
    db.prepare('UPDATE backup_delete_requests SET started_at=COALESCE(started_at,?) WHERE id=?').run(timestamp, row.id)
    return
  }
  const payload = body.payload || {}
  const { version } = validateBackupDeleteAck(db, row, command, payload)
  if (body.status === 'UNKNOWN') {
    db.prepare("UPDATE backup_delete_requests SET status='UNKNOWN',error_json=?,finished_at=? WHERE id=?")
      .run(JSON.stringify({ code: 'BACKUP_DELETE_UNKNOWN', message: '备份删除结果未知，版本保留且需人工核查' }), timestamp, row.id)
    return
  }
  if (body.status === 'FAILED') {
    db.prepare("UPDATE backup_delete_requests SET status='FAILED',error_json=?,finished_at=? WHERE id=?")
      .run(JSON.stringify(safeOperationError(payload.error, 'BACKUP_DELETE_FAILED')), timestamp, row.id)
    return
  }
  if (body.status !== 'COMPLETED' || payload.remoteDeleted !== true) {
    throw new ApiError(409, 'BACKUP_DELETE_ACK_INVALID', '删除完成 ACK 必须明确返回 remoteDeleted=true')
  }
  db.prepare('UPDATE backup_sets SET deleted_at=COALESCE(deleted_at,?) WHERE id=?').run(timestamp, version.id)
  db.prepare(`UPDATE backup_runs SET status='CANCELLED',stage='版本已删除',
    message='云端版本目录及中心版本已删除',finished_at=COALESCE(finished_at,?) WHERE id=?`).run(timestamp, version.run_id)
  db.prepare("UPDATE backup_delete_requests SET status='SUCCEEDED',error_json=NULL,finished_at=? WHERE id=?")
    .run(timestamp, row.id)
}

function taskRetention(task) {
  let retention
  try { retention = JSON.parse(task.retention_json || '{}') } catch { throw new ApiError(409, 'INVALID_RETENTION', '任务保留策略无法解析') }
  if (!Number.isInteger(retention.keepLast) || retention.keepLast < 1 || retention.keepLast > 10000
    || !Number.isInteger(retention.minDays) || retention.minDays < 0 || retention.minDays > 36500
    || typeof retention.protectLatest !== 'boolean') throw new ApiError(409, 'INVALID_RETENTION', '任务保留策略无效')
  return retention
}

export function enqueueTaskRetentionCleanup(db, taskId, _requestId, options = {}) {
  const task = db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(taskId)
  if (!task || task.deleted_at) return 0
  const retention = taskRetention(task)
  const versions = db.prepare(`SELECT * FROM backup_sets WHERE task_id=? AND deleted_at IS NULL
    ORDER BY created_at DESC,id DESC`).all(task.id)
  // 未决删除（在途 PENDING 或结果 UNKNOWN）一次查询取全：这些批次可能实际
  // 已被云端删除，既不重复自动发删除命令，也不得计入可用保留份数——否则
  // 会把本应受 keepLast 保护的有效版本挤出窗口而额外误删。
  const unresolvedIds = new Set(db.prepare(`SELECT DISTINCT r.version_id FROM backup_delete_requests r
    JOIN backup_sets v ON v.id=r.version_id WHERE v.task_id=? AND r.status IN ('PENDING','UNKNOWN')`)
    .all(task.id).map(row => row.version_id))
  // 保留名额只在“有效可用”版本序列上计数：无效时间与未决删除不占名额。
  // 锁定（完好）、在途下载、明确失败（FAILED，确定还在）仍按既有份数规则占名额。
  const usable = []
  for (const version of versions) {
    const createdAt = Date.parse(version.created_at)
    if (!Number.isFinite(createdAt) || unresolvedIds.has(version.id)) continue
    usable.push({ version, createdAt })
  }
  const cutoff = Date.now() - retention.minDays * 86400000
  let enqueued = 0
  for (const [index, { version, createdAt }] of usable.entries()) {
    if (index < retention.keepLast || createdAt >= cutoff || (retention.protectLatest && index === 0)) continue
    if (version.id === options.protectVersionId || version.locked || activeRestore(db, version.id)) continue
    const account = db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(version.target_account_id)
    if (!account || account.deleted_at) continue
    enqueueBackupVersionDeletion(db, account, version, null, 'retention')
    enqueued += 1
  }
  return enqueued
}
