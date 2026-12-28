import { randomUUID } from 'node:crypto'
import { ApiError } from './lib/errors.js'
import { nowIso } from './db.js'
import { auditEventHash } from './services/audit-chain.js'
import { userCanAccessGatewayLocalNode } from './services/gateway-access.js'

export function requireAdmin(auth) {
  if (auth.user.role !== 'admin') throw new ApiError(403, 'ADMIN_REQUIRED', '需要管理员权限')
}

export function requireWrite(auth) {
  if (!['admin', 'user'].includes(auth.user.role)) throw new ApiError(403, 'ROLE_INVALID', '账号类型无效')
}

function ownedByUser(row, auth) {
  return Boolean(row) && (auth.user.role === 'admin' || (auth.user.role === 'user' && row.owner_user_id === auth.user.id))
}

export function canAccessNode(db, auth, nodeId) {
  const node = db.prepare('SELECT id,owner_user_id FROM nodes WHERE id=? AND organization_id=?').get(nodeId, auth.user.organizationId)
  return ownedByUser(node, auth)
    || (Boolean(node) && auth.user.role === 'user'
      && userCanAccessGatewayLocalNode(db, auth.user.id, node.id))
}

export function scopedNode(db, auth, nodeId) {
  const node = db.prepare('SELECT * FROM nodes WHERE id=? AND organization_id=?').get(nodeId, auth.user.organizationId)
  const gatewayAccess = Boolean(node) && auth.user.role === 'user'
    && userCanAccessGatewayLocalNode(db, auth.user.id, node.id)
  if (!ownedByUser(node, auth) && !gatewayAccess) throw new ApiError(404, 'NODE_NOT_FOUND', '节点不存在或不属于当前用户')
  return node
}

export function canAccessAccount(db, auth, accountId) {
  const account = db.prepare('SELECT id,owner_user_id FROM storage_accounts WHERE id=? AND organization_id=?').get(accountId, auth.user.organizationId)
  return ownedByUser(account, auth)
}

function taskOwner(db, auth, taskId) {
  const task = db.prepare('SELECT * FROM backup_tasks WHERE id=? AND organization_id=?').get(taskId, auth.user.organizationId)
  if (!task) return null
  if (ownedByUser(task, auth)) return task
  return null
}

export function scopedTask(db, auth, taskId) {
  const task = taskOwner(db, auth, taskId)
  if (!task) throw new ApiError(404, 'TASK_NOT_FOUND', '任务不存在或不属于当前用户')
  return task
}

export function scopedRun(db, auth, runId) {
  const run = db.prepare('SELECT * FROM backup_runs WHERE id=? AND organization_id=?').get(runId, auth.user.organizationId)
  if (!run || !taskOwner(db, auth, run.task_id)) throw new ApiError(404, 'RUN_NOT_FOUND', '运行不存在或不属于当前用户')
  return run
}

export function scopedVersion(db, auth, versionId) {
  const version = db.prepare('SELECT * FROM backup_sets WHERE id=?').get(versionId)
  const task = version && db.prepare('SELECT organization_id FROM backup_tasks WHERE id=?').get(version.task_id)
  if (!version || task?.organization_id !== auth.user.organizationId || !taskOwner(db, auth, version.task_id)) {
    throw new ApiError(404, 'VERSION_NOT_FOUND', '备份批次不存在或不属于当前用户')
  }
  return version
}

export function scopedRestore(db, auth, restoreId) {
  const restore = db.prepare(`SELECT r.*,v.target_account_id FROM restore_jobs r
    JOIN backup_sets v ON v.id=r.version_id WHERE r.id=? AND r.organization_id=?`).get(restoreId, auth.user.organizationId)
  if (!restore || !taskOwner(db, auth, restore.task_id)) throw new ApiError(404, 'RESTORE_NOT_FOUND', '恢复任务不存在或不属于当前用户')
  return restore
}

export function scopedAccount(db, auth, accountId) {
  const account = db.prepare('SELECT * FROM storage_accounts WHERE id=? AND organization_id=?').get(accountId, auth.user.organizationId)
  if (!ownedByUser(account, auth)) throw new ApiError(404, 'ACCOUNT_NOT_FOUND', '账号不存在或不属于当前用户')
  if (account.status === 'revoked') throw new ApiError(409, 'ACCOUNT_REVOKED', '存储账号已被中心吊销，不能继续创建或使用任务')
  return account
}

export function audit(db, auth, action, resource, requestId, result = '成功', details = {}) {
  const id = randomUUID()
  const createdAt = nowIso()
  const organizationId = auth?.user?.organizationId || auth?.organization_id || null
  const previous = db.prepare('SELECT event_hash FROM audit_logs ORDER BY created_at DESC,id DESC LIMIT 1').get()?.event_hash || null
  const detailsJson = JSON.stringify({ actorDisplay: auth?.user?.name || auth?.user?.email || null, ...details })
  const eventHash = auditEventHash({
    id, actor_id: auth?.user?.id || auth?.user_id || null, organization_id: organizationId,
    action, resource, result, request_id: requestId, details_json: detailsJson, previous_hash: previous, created_at: createdAt,
  })
  db.prepare(`INSERT INTO audit_logs(id,actor_id,organization_id,action,resource,result,request_id,details_json,previous_hash,event_hash,created_at)
    VALUES(?,?,?,?,?,?,?,?,?,?,?)`)
    .run(id, auth?.user?.id || auth?.user_id || null, organizationId, action, resource, result, requestId, detailsJson, previous, eventHash, createdAt)
  db.prepare("INSERT INTO meta(key,value) VALUES('audit_chain_head',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(eventHash)
}
