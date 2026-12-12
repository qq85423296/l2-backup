import { randomUUID } from 'node:crypto'
import { ApiError } from '../lib/errors.js'
import { nowIso, transaction } from '../db.js'
import { audit, scopedNode, scopedTask } from '../policy.js'
import { requirePermission } from './access-control.js'
import { scopedActiveAccount } from './user-resources.js'
import { requireEnabledAccountProvider } from './storage-common.js'
import { enqueueBackupVersionDeletion } from './backup-delete.js'

const RESOURCE_TYPES = new Set(['task', 'account', 'node'])
const RESOURCE_LABELS = { task: '备份任务', account: '存储账号', node: '节点' }
const AUDIT_ACTIONS = { task: '删除备份任务', account: '删除存储账号', node: '删除节点' }
const NODE_FRESH_HEARTBEAT_MS = 5 * 60 * 1000

function validateCoordinates(resourceType, resourceId) {
  if (!RESOURCE_TYPES.has(resourceType)) throw new ApiError(400, 'RESOURCE_TYPE_INVALID', '资源类型必须是 task、account 或 node')
  if (typeof resourceId !== 'string' || !resourceId.trim()) throw new ApiError(400, 'RESOURCE_ID_REQUIRED', '必须指定要删除的资源 ID')
}

function loadScopedResource(db, auth, resourceType, resourceId) {
  if (resourceType === 'task') return scopedTask(db, auth, resourceId)
  if (resourceType === 'account') return scopedActiveAccount(db, auth, resourceId)
  return scopedNode(db, auth, resourceId)
}

function deletionMode(row) {
  const deleteContents = row.delete_contents === undefined ? row.resource_type !== 'node' : Boolean(row.delete_contents)
  return {
    deleteContents,
    ...(row.resource_type === 'node' ? { deleteCloudFiles: deleteContents, uninstall: row.uninstall_agent !== 0 } : {}),
    preserveVersions: (row.resource_type === 'task' || row.resource_type === 'node') && !deleteContents,
  }
}

function parsedJson(value, fallback) {
  try { return value ? JSON.parse(value) : fallback } catch { return fallback }
}

function deletionStatus(row, node = null) {
  if (row.status === 'SUCCEEDED') return '已完成'
  if (row.status === 'CANCELLED') return '已取消'
  if (row.status === 'FAILED') return row.resource_type === 'node' && parsedJson(row.steps_json, {}).phase === '卸载' ? '卸载失败' : '删除失败'
  if (row.status === 'UNKNOWN') return '结果未知'
  if (row.resource_type === 'node' && row.uninstall_agent !== 0) {
    const online = node?.last_heartbeat && Date.now() - Date.parse(node.last_heartbeat) < 120000
    if (!online && !row.command_id) return '等待节点上线卸载'
    if (!online && parsedJson(row.steps_json, {}).uninstall !== '已受理') return '等待节点上线卸载'
  }
  return '删除中'
}

function deletionDto(row, node = null) {
  let error = null
  if (row.error_json) {
    try { error = JSON.parse(row.error_json) } catch {
      error = { code: 'RESOURCE_DELETE_ERROR_INVALID', message: '资源删除错误记录无法解析' }
    }
  }
  return {
    deletionId: row.id,
    resourceType: row.resource_type,
    resourceId: row.resource_id,
    requesterUserId: row.requester_user_id || null,
    ...deletionMode(row),
    status: deletionStatus(row, node),
    statusCode: row.status,
    steps: parsedJson(row.steps_json, {}),
    error,
    createdAt: row.created_at,
    startedAt: row.started_at || null,
    finishedAt: row.finished_at || null,
  }
}

function deletionSummary(row) {
  return {
    deletionId: row.id,
    resourceType: row.resource_type,
    resourceId: row.resource_id,
    ...deletionMode(row),
    status: deletionStatus(row),
    statusCode: row.status,
  }
}

function placeholders(values) {
  return values.map(() => '?').join(',')
}

function collectAssociations(db, resourceType, resourceId) {
  const versionColumn = resourceType === 'task' ? 'task_id' : resourceType === 'account' ? 'target_account_id' : 'node_id'
  const taskColumn = resourceType === 'account' ? 'target_account_id' : 'node_id'
  const versions = db.prepare(`SELECT * FROM backup_sets WHERE ${versionColumn}=? AND deleted_at IS NULL ORDER BY created_at,id`).all(resourceId)
  const directTasks = resourceType === 'task'
    ? db.prepare('SELECT id FROM backup_tasks WHERE id=?').all(resourceId)
    : db.prepare(`SELECT id FROM backup_tasks WHERE ${taskColumn}=? ORDER BY id`).all(resourceId)
  const taskIds = new Set(directTasks.map(row => row.id))
  for (const version of versions) taskIds.add(version.task_id)
  return { versions, taskIds: [...taskIds].sort() }
}

function assertNoActiveRuns(db, resourceType, resourceId, taskIds) {
  const clauses = []
  const parameters = []
  if (taskIds.length) {
    clauses.push(`task_id IN (${placeholders(taskIds)})`)
    parameters.push(...taskIds)
  }
  if (resourceType === 'account') {
    clauses.push('target_account_id=?')
    parameters.push(resourceId)
  } else if (resourceType === 'node') {
    clauses.push('node_id=?')
    parameters.push(resourceId)
  }
  if (!clauses.length) return
  const active = db.prepare(`SELECT id,status FROM backup_runs
    WHERE status NOT IN ('SUCCEEDED','FAILED','CANCELLED') AND (${clauses.join(' OR ')}) LIMIT 1`).get(...parameters)
  if (active) throw new ApiError(409, 'RUN_ACTIVE', '资源仍有活动或结果未知的运行，请等待终态后再删除', { runId: active.id, runStatus: active.status })
}

function assertPreflight(db, resourceType, resourceId, associations, { deleteContents }) {
  assertNoActiveRuns(db, resourceType, resourceId, associations.taskIds)
  const locked = deleteContents && associations.versions.find(version => version.locked)
  if (locked) throw new ApiError(409, 'VERSION_LOCKED', '关联备份版本已锁定，请先解除锁定', { versionId: locked.id })
  if (!associations.versions.length) return
  const versionIds = associations.versions.map(version => version.id)
  const marks = placeholders(versionIds)
  const restore = db.prepare(`SELECT id FROM restore_jobs WHERE version_id IN (${marks}) AND finished_at IS NULL
    AND status NOT IN ('已完成','恢复失败','复核未通过','SUCCEEDED','FAILED','CANCELLED') LIMIT 1`).get(...versionIds)
  if (restore) throw new ApiError(409, 'RESTORE_ACTIVE', '关联版本仍有进行中的恢复任务，不能删除', { restoreId: restore.id })
  const child = db.prepare(`SELECT r.id FROM backup_delete_requests r JOIN commands c ON c.id=r.command_id
    WHERE r.version_id IN (${marks}) AND r.status='PENDING' AND c.status IN ('PENDING','DELIVERED','ACCEPTED') LIMIT 1`).get(...versionIds)
  if (child) throw new ApiError(409, 'DELETE_IN_PROGRESS', '关联版本已有进行中的删除命令', { versionDeletionId: child.id })
}

function assertNodeOffline(node) {
  const heartbeat = Date.parse(node.last_heartbeat || '')
  if (node.enabled && Number.isFinite(heartbeat) && Date.now() - heartbeat < NODE_FRESH_HEARTBEAT_MS) {
    throw new ApiError(409, 'NODE_ONLINE', '节点仍在在线上报，请先在源服务器停止 Agent，再删除节点')
  }
}

function taskIdsForParent(db, parent, versions) {
  let rows
  if (parent.resource_type === 'task') rows = [{ id: parent.resource_id }]
  else {
    const column = parent.resource_type === 'account' ? 'target_account_id' : 'node_id'
    rows = db.prepare(`SELECT id FROM backup_tasks WHERE ${column}=?`).all(parent.resource_id)
  }
  const taskIds = new Set(rows.map(row => row.id))
  for (const version of versions) taskIds.add(version.task_id)
  return [...taskIds].sort()
}

function versionsForParent(db, parent) {
  const column = parent.resource_type === 'task' ? 'task_id' : parent.resource_type === 'account' ? 'target_account_id' : 'node_id'
  return db.prepare(`SELECT DISTINCT v.id,v.task_id,v.deleted_at FROM backup_sets v
    WHERE v.${column}=? OR v.id IN (SELECT version_id FROM backup_delete_requests WHERE parent_request_id=?)
    ORDER BY v.id`).all(parent.resource_id, parent.id)
}

function finalizeTasks(db, taskIds, timestamp) {
  if (!taskIds.length) return
  const marks = placeholders(taskIds)
  const publishedNodeIds = db.prepare(`SELECT DISTINCT node_id FROM backup_tasks
    WHERE id IN (${marks}) AND deleted_at IS NULL ORDER BY node_id`).all(...taskIds).map(row => row.node_id)
  db.prepare(`UPDATE backup_tasks SET deleted_at=COALESCE(deleted_at,?),enabled=0,next_run=NULL,planned_next_run=NULL,
    apply_requested=0,updated_at=? WHERE id IN (${marks})`).run(timestamp, timestamp, ...taskIds)
  for (const nodeId of publishedNodeIds) {
    db.prepare('UPDATE nodes SET config_version=config_version+1,updated_at=? WHERE id=?').run(timestamp, nodeId)
  }
}

function finalizeResource(db, parent, taskIds, timestamp) {
  finalizeTasks(db, taskIds, timestamp)
  if (parent.resource_type === 'account') {
    db.prepare(`UPDATE storage_accounts SET deleted_at=COALESCE(deleted_at,?),credential_ciphertext=NULL,
      credential_updated_at=NULL,credential_version=0,updated_at=? WHERE id=?`).run(timestamp, timestamp, parent.resource_id)
  } else if (parent.resource_type === 'node') {
    db.prepare('UPDATE nodes SET deleted_at=COALESCE(deleted_at,?),enabled=0,updated_at=? WHERE id=?')
      .run(timestamp, timestamp, parent.resource_id)
  }
}

function succeedParent(db, parent, versions, timestamp = nowIso()) {
  finalizeResource(db, parent, taskIdsForParent(db, parent, versions), timestamp)
  db.prepare(`UPDATE resource_delete_requests SET status='SUCCEEDED',error_json=NULL,
    started_at=COALESCE(started_at,?),finished_at=? WHERE id=? AND status='PENDING'`).run(timestamp, timestamp, parent.id)
}

function childFailureError(child) {
  if (child.error_json) return child.error_json
  return JSON.stringify(child.status === 'UNKNOWN'
    ? { code: 'BACKUP_DELETE_UNKNOWN', message: '关联备份版本删除结果未知，资源保留且需人工核查' }
    : { code: 'BACKUP_DELETE_FAILED', message: '关联备份版本删除失败，资源保留' })
}

function finalizeParentForChildren(db, parent) {
  if (parent.status !== 'PENDING') return false
  if (parent.resource_type === 'node') return advanceNodeDeletion(db, parent)
  const children = db.prepare(`SELECT id,status,error_json FROM backup_delete_requests
    WHERE parent_request_id=? ORDER BY created_at,id`).all(parent.id)
  const failed = children.find(child => child.status === 'FAILED')
  const unknown = children.find(child => child.status === 'UNKNOWN')
  const failure = failed || unknown
  const timestamp = nowIso()
  if (failure) {
    db.prepare(`UPDATE resource_delete_requests SET status=?,error_json=?,started_at=COALESCE(started_at,?),finished_at=?
      WHERE id=? AND status='PENDING'`).run(failure.status, childFailureError(failure), timestamp, timestamp, parent.id)
    return false
  }
  const versions = versionsForParent(db, parent)
  const workRemains = !children.length || children.some(child => child.status !== 'SUCCEEDED')
    || !versions.length || versions.some(version => !version.deleted_at)
  if (workRemains) {
    db.prepare("UPDATE resource_delete_requests SET started_at=COALESCE(started_at,?) WHERE id=? AND status='PENDING'")
      .run(timestamp, parent.id)
    return false
  }
  succeedParent(db, parent, versions, timestamp)
  return true
}

export function normalizeNodeDeletionOptions(body = {}) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new ApiError(400, 'NODE_DELETE_BODY_INVALID', '节点删除请求体必须是 JSON 对象')
  const deleteCloudFiles = body.deleteCloudFiles ?? body.deleteContents ?? false
  const uninstall = body.uninstall ?? true
  if (typeof deleteCloudFiles !== 'boolean' || typeof uninstall !== 'boolean') {
    throw new ApiError(400, 'NODE_DELETE_OPTIONS_INVALID', 'deleteCloudFiles 与 uninstall 必须是布尔值')
  }
  return { deleteCloudFiles, uninstall }
}

function finishNodeDeletion(db, parent, timestamp = nowIso()) {
  const versions = versionsForParent(db, parent)
  finalizeResource(db, parent, taskIdsForParent(db, parent, versions), timestamp)
  db.prepare("UPDATE nodes SET agent_token_hash=NULL,status='已删除',updated_at=? WHERE id=?").run(timestamp, parent.resource_id)
  db.prepare('UPDATE enrollment_tokens SET expires_at=? WHERE node_id=? AND used_at IS NULL').run(timestamp, parent.resource_id)
  db.prepare(`UPDATE resource_delete_requests SET status='SUCCEEDED',error_json=NULL,started_at=COALESCE(started_at,?),finished_at=?,updated_at=?,
    steps_json=json_set(steps_json,'$.phase','完成','$.uninstall','已完成') WHERE id=?`).run(timestamp, timestamp, timestamp, parent.id)
}

function nodeParentFailure(db, parent, status, error, phase = '清理云端文件') {
  const timestamp = nowIso()
  const steps = { ...parsedJson(parent.steps_json, {}), phase }
  db.prepare(`UPDATE resource_delete_requests SET status=?,error_json=?,steps_json=?,finished_at=?,updated_at=? WHERE id=? AND status='PENDING'`)
    .run(status, JSON.stringify(error), JSON.stringify(steps), timestamp, timestamp, parent.id)
  if (phase === '卸载') db.prepare("UPDATE nodes SET status='卸载失败',updated_at=? WHERE id=?").run(timestamp, parent.resource_id)
}

function advanceNodeDeletion(db, parent) {
  if (!parent || parent.resource_type !== 'node' || parent.status !== 'PENDING') return false
  const timestamp = nowIso()
  const node = db.prepare('SELECT * FROM nodes WHERE id=?').get(parent.resource_id)
  if (!node || node.deleted_at) return false
  const online = node.last_heartbeat && Date.now() - Date.parse(node.last_heartbeat) < 120000
  const activeRun = db.prepare(`SELECT id FROM backup_runs WHERE node_id=? AND status NOT IN ('SUCCEEDED','FAILED','CANCELLED') LIMIT 1`).get(node.id)
  if (activeRun && !online) {
    // 离线 Agent 无法回执取消结果。中心可以停止调度并结束删除，但必须明确
    // 远端执行结果未知，不能把离线进程伪报为已停止或已卸载。
    db.prepare(`UPDATE backup_runs SET cancel_requested=1,status='CANCELLED',stage='中心已取消，远端结果未知',finished_at=?,message=?
      WHERE node_id=? AND status NOT IN ('SUCCEEDED','FAILED','CANCELLED')`)
      .run(timestamp, '节点离线，中心已停止调度并取消运行记录；远端执行结果未知', node.id)
    db.prepare(`UPDATE commands SET status='CANCELLED',completed_at=?,message='节点离线，中心取消运行记录；远端执行结果未知'
      WHERE node_id=? AND type='BACKUP_RUN' AND status NOT IN ('CANCELLED','COMPLETED','FAILED')`).run(timestamp, node.id)
  }
  if (activeRun && online) {
    db.prepare("UPDATE resource_delete_requests SET steps_json=json_set(steps_json,'$.phase','等待在途任务','$.uninstall','等待在途任务'),updated_at=? WHERE id=?")
      .run(timestamp, parent.id)
    return false
  }
  if (parent.delete_contents) {
    let children = db.prepare('SELECT * FROM backup_delete_requests WHERE parent_request_id=? ORDER BY created_at,id').all(parent.id)
    if (!children.length) {
      const versions = db.prepare('SELECT * FROM backup_sets WHERE node_id=? AND deleted_at IS NULL ORDER BY created_at,id').all(node.id)
      for (const version of versions) {
        const account = db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(version.target_account_id)
        if (!account || account.deleted_at) throw new ApiError(409, 'BACKUP_DELETE_ACCOUNT_ORPHAN', '关联备份账号不可用，无法确认云端清理', { versionId: version.id })
        enqueueBackupVersionDeletion(db, account, version, parent.requester_user_id, 'resource', { parentRequestId: parent.id, allowOffline: true })
      }
      children = db.prepare('SELECT * FROM backup_delete_requests WHERE parent_request_id=? ORDER BY created_at,id').all(parent.id)
    }
    const failed = children.find(child => ['FAILED', 'UNKNOWN'].includes(child.status))
    if (failed) {
      nodeParentFailure(db, parent, failed.status, parsedJson(failed.error_json, { code: 'BACKUP_DELETE_FAILED', message: '云端备份删除失败，可重试' }))
      return false
    }
    const versions = versionsForParent(db, parent)
    if (children.some(child => child.status !== 'SUCCEEDED') || versions.some(version => !version.deleted_at)) {
      db.prepare("UPDATE resource_delete_requests SET steps_json=json_set(steps_json,'$.phase','清理云端文件','$.cloud','清理中'),updated_at=? WHERE id=?").run(timestamp, parent.id)
      return false
    }
  }
  finalizeTasks(db, taskIdsForParent(db, parent, versionsForParent(db, parent)), timestamp)
  if (!parent.uninstall_agent || !node.agent_token_hash) {
    finishNodeDeletion(db, parent, timestamp)
    return true
  }
  let command = parent.command_id ? db.prepare('SELECT * FROM commands WHERE id=? AND node_id=?').get(parent.command_id, node.id) : null
  if (!command) {
    const commandId = randomUUID()
    db.prepare(`INSERT INTO commands(id,node_id,run_id,restore_job_id,type,payload_json,status,created_at)
      VALUES(?,?,NULL,NULL,'UNINSTALL',?,'PENDING',?)`).run(commandId, node.id, JSON.stringify({
      deletionId: parent.id, nodeId: node.id, uninstall: true, preserveCloudFiles: !parent.delete_contents,
    }), timestamp)
    db.prepare(`UPDATE resource_delete_requests SET command_id=?,started_at=COALESCE(started_at,?),updated_at=?,
      steps_json=json_set(steps_json,'$.phase','卸载','$.uninstall','已发送') WHERE id=?`).run(commandId, timestamp, timestamp, parent.id)
    command = db.prepare('SELECT * FROM commands WHERE id=?').get(commandId)
  }
  if (command.status === 'COMPLETED') {
    finishNodeDeletion(db, parent, timestamp)
    return true
  }
  if (['FAILED', 'UNKNOWN'].includes(command.status)) {
    nodeParentFailure(db, parent, command.status, { code: 'UNINSTALL_UNKNOWN', message: command.message || '卸载结果未知，请核查本机回执' }, '卸载')
    return false
  }
  const phase = command.status === 'ACCEPTED' ? '已受理' : online ? '已发送' : '等待节点上线卸载'
  db.prepare("UPDATE resource_delete_requests SET steps_json=json_set(steps_json,'$.phase','卸载','$.uninstall',?),updated_at=? WHERE id=?")
    .run(phase, timestamp, parent.id)
  return false
}

function requestNodeDeletionWithinTransaction(db, auth, resourceId, requestId, options) {
  const { deleteCloudFiles, uninstall } = normalizeNodeDeletionOptions(options)
  const node = scopedNode(db, auth, resourceId)
  if (node.deleted_at) throw new ApiError(409, 'NODE_DELETED', '节点已经删除')
  requirePermission(db, auth, 'node.approve', { nodeId: node.id })
  const duplicate = db.prepare(`SELECT id FROM resource_delete_requests
    WHERE organization_id=? AND resource_type='node' AND resource_id=? AND status='PENDING' LIMIT 1`).get(auth.user.organizationId, resourceId)
  if (duplicate) throw new ApiError(409, 'RESOURCE_DELETE_IN_PROGRESS', '该节点已有进行中的删除请求', { deletionId: duplicate.id })
  const associations = collectAssociations(db, 'node', resourceId)
  if (deleteCloudFiles) {
    const accountIds = [...new Set(associations.versions.map(version => version.target_account_id))]
    for (const accountId of accountIds) requirePermission(db, auth, 'task.manage', { accountId })
    const locked = associations.versions.find(version => version.locked)
    if (locked) throw new ApiError(409, 'VERSION_LOCKED', '关联备份批次已锁定，请先解除锁定', { versionId: locked.id })
    const versionIds = associations.versions.map(version => version.id)
    if (versionIds.length) {
      const restore = db.prepare(`SELECT id FROM restore_jobs WHERE version_id IN (${placeholders(versionIds)}) AND finished_at IS NULL
        AND status NOT IN ('已完成','恢复失败','复核未通过','失败','已取消','SUCCEEDED','FAILED','CANCELLED') LIMIT 1`).get(...versionIds)
      if (restore) throw new ApiError(409, 'RESTORE_ACTIVE', '关联批次仍有进行中的恢复下载，请等待完成或取消', { restoreId: restore.id })
    }
  }
  const deletionId = randomUUID()
  const timestamp = nowIso()
  const online = node.last_heartbeat && Date.now() - Date.parse(node.last_heartbeat) < 120000
  const steps = { phase: deleteCloudFiles ? '清理云端文件' : uninstall ? '卸载' : '完成', cloud: deleteCloudFiles ? '等待清理' : '保留云端文件', uninstall: uninstall ? (online ? '已发送' : '等待节点上线卸载') : '不卸载' }
  db.prepare(`INSERT INTO resource_delete_requests(
    id,organization_id,resource_type,resource_id,requester_user_id,status,delete_contents,uninstall_agent,steps_json,created_at,updated_at
  ) VALUES(?,?,'node',?,?,'PENDING',?,?,?,?,?)`).run(deletionId, auth.user.organizationId, resourceId, auth.user.id,
    deleteCloudFiles ? 1 : 0, uninstall ? 1 : 0, JSON.stringify(steps), timestamp, timestamp)
  const taskIds = associations.taskIds
  if (taskIds.length) {
    const marks = placeholders(taskIds)
    db.prepare(`UPDATE backup_tasks SET enabled=0,next_run=NULL,planned_next_run=NULL,last_result='删除中',last_tone='warning',updated_at=?
      WHERE id IN (${marks})`).run(timestamp, ...taskIds)
  }
  // 运行记录可能来自已经移除的旧任务，不能仅按当前关联任务数决定是否取消。
  db.prepare(`UPDATE backup_runs SET cancel_requested=1,message='节点删除中，已请求停止后续执行' WHERE node_id=?
    AND status NOT IN ('SUCCEEDED','FAILED','CANCELLED')`).run(resourceId)
  db.prepare(`UPDATE commands SET status='CANCELLED',completed_at=?,message='节点删除，取消尚未交付的备份' WHERE node_id=? AND type='BACKUP_RUN' AND status='PENDING'`)
    .run(timestamp, resourceId)
  db.prepare(`UPDATE backup_runs SET status='CANCELLED',stage='节点删除',finished_at=?,message='节点删除，排队备份已取消'
    WHERE node_id=? AND status='QUEUED' AND NOT EXISTS(SELECT 1 FROM commands c WHERE c.run_id=backup_runs.id AND c.status NOT IN ('CANCELLED','COMPLETED','FAILED'))`)
    .run(timestamp, resourceId)
  if (!deleteCloudFiles) finalizeTasks(db, taskIds, timestamp)
  db.prepare("UPDATE nodes SET status='删除中',updated_at=? WHERE id=?").run(timestamp, resourceId)
  let parent = db.prepare('SELECT * FROM resource_delete_requests WHERE id=?').get(deletionId)
  advanceNodeDeletion(db, parent)
  parent = db.prepare('SELECT * FROM resource_delete_requests WHERE id=?').get(deletionId)
  audit(db, auth, '删除节点', resourceId, requestId, parent.status === 'SUCCEEDED' ? '已完成' : '已受理', {
    deletionId, taskCount: taskIds.length, taskIds, versionCount: associations.versions.length, deleteCloudFiles, uninstall,
  })
  return { deletion: deletionSummary(parent) }
}

export function updateNodeUninstallForAck(db, command, body) {
  const payload = body.payload || {}
  const commandPayload = parsedJson(command.payload_json, {})
  const parent = db.prepare("SELECT * FROM resource_delete_requests WHERE id=? AND resource_type='node'").get(commandPayload.deletionId)
  if (!parent || parent.command_id !== command.id || commandPayload.nodeId !== command.node_id) {
    throw new ApiError(409, 'UNINSTALL_ACK_MISMATCH', '卸载 ACK 与节点删除命令不匹配')
  }
  const timestamp = nowIso()
  if (body.status === 'ACCEPTED') {
    const progress = payload.progress && typeof payload.progress === 'object' ? payload.progress : {}
    db.prepare("UPDATE resource_delete_requests SET steps_json=?,started_at=COALESCE(started_at,?),updated_at=? WHERE id=? AND status='PENDING'")
      .run(JSON.stringify({ ...parsedJson(parent.steps_json, {}), phase: '卸载', uninstall: '已受理', progress: { phase: String(progress.phase || '准备卸载').slice(0, 100), detail: String(progress.detail || '').slice(0, 1000) } }), timestamp, timestamp, parent.id)
    return
  }
  if (body.status === 'COMPLETED') {
    if (payload.uninstall !== true || payload.deletionId !== parent.id
      || !payload.receipt || typeof payload.receipt !== 'object' || payload.receipt.dataDirPreserved !== true
      || typeof payload.receipt.receiptPath !== 'string' || !payload.receipt.receiptPath) {
      throw new ApiError(409, 'UNINSTALL_ACK_INVALID', '卸载完成 ACK 必须包含保留用户数据的可信回执')
    }
    finishNodeDeletion(db, parent, timestamp)
    return
  }
  const error = payload.error && typeof payload.error === 'object' ? payload.error : {}
  nodeParentFailure(db, parent, body.status, {
    code: String(error.code || (body.status === 'UNKNOWN' ? 'UNINSTALL_UNKNOWN' : 'UNINSTALL_FAILED')).slice(0, 100),
    message: String(error.message || body.message || '节点卸载失败').slice(0, 2000),
    remediation: String(error.remediation || '请在源服务器按安装形态执行本机卸载命令').slice(0, 4000),
  }, '卸载')
}

export function retryResourceDeletion(db, auth, deletionId, requestId) {
  return transaction(db, () => {
    const row = db.prepare('SELECT * FROM resource_delete_requests WHERE id=? AND organization_id=?').get(deletionId, auth.user.organizationId)
    if (!row) throw new ApiError(404, 'RESOURCE_DELETE_NOT_FOUND', '资源删除请求不存在')
    loadScopedResource(db, auth, row.resource_type, row.resource_id)
    if (row.status === 'SUCCEEDED') return { deletion: deletionDto(row) }
    if (row.resource_type !== 'node') throw new ApiError(409, 'RESOURCE_RETRY_UNSUPPORTED', '该资源请重新发起删除')
    db.prepare("UPDATE resource_delete_requests SET status='PENDING',error_json=NULL,command_id=NULL,finished_at=NULL,updated_at=? WHERE id=?").run(nowIso(), row.id)
    db.prepare("UPDATE nodes SET status='删除中',updated_at=? WHERE id=?").run(nowIso(), row.resource_id)
    const parent = db.prepare('SELECT * FROM resource_delete_requests WHERE id=?').get(row.id)
    advanceNodeDeletion(db, parent)
    audit(db, auth, '重试节点删除', row.resource_id, requestId, '已受理', { deletionId })
    return { deletion: deletionDto(db.prepare('SELECT * FROM resource_delete_requests WHERE id=?').get(row.id)) }
  })
}

export function cancelResourceDeletion(db, auth, deletionId, requestId) {
  return transaction(db, () => {
    const row = db.prepare('SELECT * FROM resource_delete_requests WHERE id=? AND organization_id=?').get(deletionId, auth.user.organizationId)
    if (!row) throw new ApiError(404, 'RESOURCE_DELETE_NOT_FOUND', '资源删除请求不存在')
    if (row.resource_type !== 'node') throw new ApiError(409, 'RESOURCE_CANCEL_UNSUPPORTED', '该资源请重新发起删除')
    const node = loadScopedResource(db, auth, row.resource_type, row.resource_id)
    requirePermission(db, auth, 'node.approve', { nodeId: node.id })
    if (row.status !== 'PENDING') return { deletion: deletionDto(row, node) }
    const timestamp = nowIso()
    db.prepare(`UPDATE resource_delete_requests SET status='CANCELLED',error_json=?,steps_json=?,finished_at=?,updated_at=? WHERE id=? AND status='PENDING'`)
      .run(JSON.stringify({ code: 'DELETION_CANCELLED', message: '用户取消删除请求；节点与远端数据未继续删除' }),
        JSON.stringify({ phase: '已取消', cloud: '已取消', uninstall: '已取消' }), timestamp, timestamp, row.id)
    db.prepare(`UPDATE commands SET status='CANCELLED',completed_at=?,message='用户取消节点删除请求；未执行卸载' WHERE id=? AND status='PENDING'`)
      .run(timestamp, row.command_id || '')
    db.prepare('UPDATE nodes SET status=?,updated_at=? WHERE id=?')
      .run(node.last_heartbeat && Date.now() - Date.parse(node.last_heartbeat) < 120000 ? '在线' : '离线', timestamp, node.id)
    audit(db, auth, '取消节点删除', row.resource_id, requestId, '已取消', { deletionId })
    return { deletion: deletionDto(db.prepare('SELECT * FROM resource_delete_requests WHERE id=?').get(row.id), node) }
  })
}

export function normalizeTaskDeletionOptions(body = {}) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new ApiError(400, 'TASK_DELETE_BODY_INVALID', '任务删除请求体必须是 JSON 对象')
  }
  if (body.deleteContents !== undefined && typeof body.deleteContents !== 'boolean') {
    throw new ApiError(400, 'DELETE_CONTENTS_INVALID', 'deleteContents 必须是布尔值')
  }
  return { deleteContents: body.deleteContents === true }
}

export function requestResourceDeletionWithinTransaction(db, auth, resourceType, resourceId, requestId, options = {}) {
  validateCoordinates(resourceType, resourceId)
  if (resourceType === 'node') return requestNodeDeletionWithinTransaction(db, auth, resourceId, requestId, options)
  const { deleteContents } = normalizeTaskDeletionOptions(options)
  const preserveVersions = resourceType === 'task' && !deleteContents
  const resource = loadScopedResource(db, auth, resourceType, resourceId)
    if (resource.deleted_at) {
      throw new ApiError(409, `${resourceType.toUpperCase()}_DELETED`, `${RESOURCE_LABELS[resourceType]}已经删除`)
    }
    if (resourceType === 'node') {
      if (auth.user.role === 'viewer') requirePermission(db, auth, 'node.approve', { nodeId: resource.id })
      assertNodeOffline(resource)
    } else {
      if (resourceType === 'task') requirePermission(db, auth, 'task.manage', { nodeId: resource.node_id })
      requirePermission(db, auth, 'task.manage', { accountId: resourceType === 'task' ? resource.target_account_id : resource.id })
      if (resourceType === 'account') requireEnabledAccountProvider(db, resource)
    }
    const duplicate = db.prepare(`SELECT id FROM resource_delete_requests
      WHERE organization_id=? AND resource_type=? AND resource_id=? AND status='PENDING' LIMIT 1`)
      .get(auth.user.organizationId, resourceType, resourceId)
    if (duplicate) throw new ApiError(409, 'RESOURCE_DELETE_IN_PROGRESS', '该资源已有进行中的联动删除请求', { deletionId: duplicate.id })

    const associations = collectAssociations(db, resourceType, resourceId)
    assertPreflight(db, resourceType, resourceId, associations, { deleteContents })
    const deletionId = randomUUID()
    const timestamp = nowIso()
    db.prepare(`INSERT INTO resource_delete_requests(
      id,organization_id,resource_type,resource_id,requester_user_id,status,delete_contents,created_at
    ) VALUES(?,?,?,?,?,'PENDING',?,?)`).run(deletionId, auth.user.organizationId, resourceType, resourceId, auth.user.id,
      deleteContents ? 1 : 0, timestamp)

    if (preserveVersions || !associations.versions.length) {
      succeedParent(db, { id: deletionId, resource_type: resourceType, resource_id: resourceId }, [], timestamp)
    } else {
      for (const version of associations.versions) {
        const account = db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(version.target_account_id)
        if (!account) throw new ApiError(409, 'BACKUP_DELETE_ACCOUNT_ORPHAN', '关联备份版本的存储账号已不存在', { versionId: version.id })
        enqueueBackupVersionDeletion(db, account, version, auth.user.id, 'resource', { parentRequestId: deletionId })
      }
    }
    audit(db, auth, AUDIT_ACTIONS[resourceType], resourceId, requestId,
      preserveVersions ? '已删除（保留版本）' : associations.versions.length ? '已受理' : '已删除', {
        deletionId, resourceType, versionCount: associations.versions.length, deleteContents, preserveVersions,
      })
    const row = db.prepare('SELECT * FROM resource_delete_requests WHERE id=?').get(deletionId)
    return { deletion: deletionSummary(row) }
}

export function requestResourceDeletion(db, auth, resourceType, resourceId, requestId, options = {}) {
  return transaction(db, () => requestResourceDeletionWithinTransaction(db, auth, resourceType, resourceId, requestId, options))
}

export function getResourceDeletion(db, auth, deletionId) {
  if (typeof deletionId !== 'string' || !deletionId.trim()) throw new ApiError(400, 'RESOURCE_DELETION_ID_REQUIRED', '必须指定资源删除请求 ID')
  const row = db.prepare('SELECT * FROM resource_delete_requests WHERE id=? AND organization_id=?')
    .get(deletionId, auth.user.organizationId)
  if (!row) throw new ApiError(404, 'RESOURCE_DELETE_NOT_FOUND', '资源删除请求不存在')
  loadScopedResource(db, auth, row.resource_type, row.resource_id)
  const node = row.resource_type === 'node' ? db.prepare('SELECT * FROM nodes WHERE id=?').get(row.resource_id) : null
  return { deletion: deletionDto(row, node) }
}

export function resumeNodeDeletions(db, nodeId) {
  const parents = db.prepare("SELECT * FROM resource_delete_requests WHERE resource_type='node' AND resource_id=? AND status='PENDING' ORDER BY created_at,id").all(nodeId)
  for (const parent of parents) advanceNodeDeletion(db, parent)
}

export function finalizeResourceDeletionForVersionAck(db, versionId) {
  if (typeof versionId !== 'string' || !versionId) return
  const parents = db.prepare(`SELECT DISTINCT p.* FROM resource_delete_requests p
    JOIN backup_delete_requests r ON r.parent_request_id=p.id WHERE r.version_id=? ORDER BY p.created_at,p.id`).all(versionId)
  for (const parent of parents) finalizeParentForChildren(db, parent)
}
