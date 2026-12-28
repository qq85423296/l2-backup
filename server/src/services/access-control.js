import { ApiError } from '../lib/errors.js'
import { userCanAccessGatewayLocalNode } from './gateway-access.js'

export const PERMISSIONS = Object.freeze({
  'user.manage': '用户管理', 'node.approve': '节点管理', 'storage.bind': '存储管理',
  'task.manage': '任务管理', 'run.now': '立即执行', 'run.cancel': '取消运行',
  'policy.publish': '策略发布', 'version.read': '批次查看', 'restore.create': '下载恢复',
  'restore.report': '恢复报告', 'audit.read': '审计查看', 'audit.export': '审计导出',
  'run.read': '运行查看', 'result.read': '结果查看', 'system.backup': '中心备份',
})

const ADMIN_ONLY = new Set(['user.manage', 'policy.publish', 'audit.read', 'audit.export', 'system.backup'])

/** The v20 schema is the sole authority. Legacy role/group tables are migration inputs only. */
export function ensureAccessControl(db) {
  const legacy = db.prepare("SELECT 1 AS ok FROM users WHERE role NOT IN ('admin','user') LIMIT 1").get()
  if (legacy) throw new ApiError(409, 'ROLE_MIGRATION_REQUIRED', '用户角色尚未完成两类账号迁移')
}

function owned(db, table, id, userId, organizationId) {
  if (!id) return true
  const allowed = new Set(['nodes', 'storage_accounts', 'backup_tasks'])
  if (!allowed.has(table)) throw new Error('invalid ownership table')
  return Boolean(db.prepare(`SELECT 1 AS ok FROM ${table} WHERE id=? AND organization_id=? AND owner_user_id=?`).get(id, organizationId, userId))
}

export function hasPermission(db, auth, code, { nodeId = null, accountId = null, taskId = null } = {}) {
  const role = auth?.user?.role
  if (role === 'admin') return true
  if (role !== 'user' || ADMIN_ONLY.has(code)) return false
  const organizationId = auth.user.organizationId
  const nodeOwned = owned(db, 'nodes', nodeId, auth.user.id, organizationId)
    || Boolean(nodeId && userCanAccessGatewayLocalNode(db, auth.user.id, nodeId))
  return nodeOwned
    && owned(db, 'storage_accounts', accountId, auth.user.id, organizationId)
    && owned(db, 'backup_tasks', taskId, auth.user.id, organizationId)
}

export function requirePermission(db, auth, code, scope = {}) {
  if (!hasPermission(db, auth, code, scope)) {
    throw new ApiError(403, 'PERMISSION_DENIED', `缺少权限或资源归属：${PERMISSIONS[code] || code}`)
  }
}

export function isPlatformAdmin(_db, auth) {
  return auth?.user?.role === 'admin'
}
