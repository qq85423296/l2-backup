import { randomUUID } from 'node:crypto'
import path from 'node:path'
import { ApiError } from '../lib/errors.js'
import { hashPassword, randomToken, sha256 } from '../lib/crypto.js'
import { nowIso, transaction } from '../db.js'
import { publicUser, revokeUserSessions } from '../auth.js'
import { audit } from '../policy.js'
import { assertUniquePackageName, packageName } from './resource-names.js'

const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/

function validateEmail(email) {
  const normalized = String(email || '').trim().toLowerCase()
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized) || normalized.length > 320) throw new ApiError(400, 'EMAIL_INVALID', '邮箱格式无效')
  return normalized
}

function validateRole(role) {
  if (!['admin', 'user'].includes(role)) throw new ApiError(400, 'ROLE_INVALID', '账号类型仅支持 admin 或 user')
  return role
}

function rejectLegacyAccessBody(body) {
  if (['roleIds', 'groupIds', 'nodeIds', 'accountIds'].some(key => body[key] !== undefined)) {
    throw new ApiError(400, 'LEGACY_ACCESS_REMOVED', '角色、用户组和资源授权接口已移除；请通过资源归属管理')
  }
}

function withLogin(db, user) {
  const dto = publicUser(db, user)
  return { ...dto, isAdmin: user.role === 'admin', lastLoginAt: db.prepare('SELECT MAX(last_active) AS value FROM sessions WHERE user_id=?').get(user.id).value || null }
}

export function listUsers(db, auth) {
  const users = db.prepare('SELECT * FROM users WHERE organization_id=? ORDER BY created_at').all(auth.user.organizationId)
  return { items: users.map(user => withLogin(db, user)), nextCursor: null, hasMore: false }
}

export async function createUser(db, auth, body, requestId) {
  rejectLegacyAccessBody(body)
  const email = validateEmail(body.email)
  const role = validateRole(body.role)
  if (db.prepare('SELECT 1 AS ok FROM users WHERE email=?').get(email)) throw new ApiError(409, 'EMAIL_EXISTS', '邮箱已存在')
  const passwordHash = await hashPassword(body.password)
  const id = randomUUID()
  const timestamp = nowIso()
  return transaction(db, () => {
    db.prepare(`INSERT INTO users(id,organization_id,email,name,role,password_hash,totp_secret,created_at,updated_at)
      VALUES(?,?,?,?,?,?,?,?,?)`).run(id, auth.user.organizationId, email, String(body.name || email.split('@')[0]).trim().slice(0, 200), role, passwordHash, '', timestamp, timestamp)
    audit(db, auth, '创建用户', id, requestId, '成功', { role })
    return { user: withLogin(db, db.prepare('SELECT * FROM users WHERE id=?').get(id)) }
  })
}

export async function updateUser(db, auth, userId, body, requestId) {
  rejectLegacyAccessBody(body)
  const target = db.prepare('SELECT * FROM users WHERE id=? AND organization_id=?').get(userId, auth.user.organizationId)
  if (!target) throw new ApiError(404, 'USER_NOT_FOUND', '用户不存在')
  const requestedRole = body.isAdmin === undefined ? body.role : (body.isAdmin === true ? 'admin' : body.isAdmin === false ? 'user' : target.role)
  const role = requestedRole === undefined ? target.role : validateRole(requestedRole)
  const status = body.enabled === false || body.status === 'disabled' ? 'disabled' : body.enabled === true || body.status === 'active' ? 'active' : target.status
  if (target.id === auth.user.id && status !== 'active') throw new ApiError(409, 'SELF_LOCKOUT_FORBIDDEN', '不能禁用当前登录用户')
  if (target.id === auth.user.id && role !== target.role) throw new ApiError(409, 'SELF_ESCALATION_FORBIDDEN', '不能修改自己的管理员标志')
  const passwordHash = body.password === undefined ? target.password_hash : await hashPassword(body.password)
  return transaction(db, () => {
    if (target.role === 'admin' && (role !== 'admin' || status !== 'active')) {
      const admins = db.prepare("SELECT COUNT(*) AS count FROM users WHERE organization_id=? AND role='admin' AND status='active'").get(auth.user.organizationId).count
      if (admins <= 1) throw new ApiError(409, 'LAST_ADMIN_REQUIRED', '必须保留至少一名可登录管理员')
    }
    const securityChanged = role !== target.role || status !== target.status || body.password !== undefined
    db.prepare('UPDATE users SET name=?,role=?,status=?,password_hash=?,updated_at=? WHERE id=?')
      .run(String(body.name ?? target.name).trim().slice(0, 200), role, status, passwordHash, nowIso(), target.id)
    if (securityChanged) revokeUserSessions(db, target.id)
    audit(db, auth, '更新用户', target.id, requestId, '成功', { before: { role: target.role, status: target.status }, after: { role, status } })
    return { user: withLogin(db, db.prepare('SELECT * FROM users WHERE id=?').get(target.id)), sessionsRevoked: securityChanged }
  })
}

export function deleteUser(db, auth, userId, requestId) {
  return transaction(db, () => {
    const target = db.prepare('SELECT * FROM users WHERE id=? AND organization_id=?').get(userId, auth.user.organizationId)
    if (!target) throw new ApiError(404, 'USER_NOT_FOUND', '用户不存在')
    if (target.id === auth.user.id) throw new ApiError(409, 'SELF_DELETE_FORBIDDEN', '不能删除当前登录用户')
    if (target.role === 'admin') {
      const admins = db.prepare("SELECT COUNT(*) AS count FROM users WHERE organization_id=? AND role='admin' AND status='active'").get(auth.user.organizationId).count
      if (admins <= 1) throw new ApiError(409, 'LAST_ADMIN_REQUIRED', '必须保留至少一名可登录管理员')
    }
    db.prepare('DELETE FROM users WHERE id=?').run(target.id)
    revokeUserSessions(db, target.id)
    audit(db, auth, '移除用户', target.id, requestId)
    return { deleted: true, id: target.id }
  })
}

export function revokeAllUserSessions(db, auth, userId, requestId) {
  return transaction(db, () => {
    const target = db.prepare('SELECT * FROM users WHERE id=? AND organization_id=?').get(userId, auth.user.organizationId)
    if (!target) throw new ApiError(404, 'USER_NOT_FOUND', '用户不存在')
    revokeUserSessions(db, target.id)
    audit(db, auth, '撤销用户全部会话', target.id, requestId)
    return { id: target.id, revoked: true }
  })
}

export function createNode(db, auth, body, requestId) {
  const id = body.id || randomUUID()
  if (!SAFE_ID.test(id)) throw new ApiError(400, 'NODE_ID_INVALID', '节点 ID 格式无效')
  const name = packageName(body.name, '节点名称')
  if (!Array.isArray(body.sourceRoots) || !body.sourceRoots.length || body.sourceRoots.some(root => typeof root !== 'string' || !path.posix.isAbsolute(root) || root.includes('\0'))) {
    throw new ApiError(400, 'SOURCE_ROOTS_INVALID', 'sourceRoots 必须是绝对路径数组')
  }
  if (db.prepare('SELECT 1 AS ok FROM nodes WHERE id=?').get(id)) throw new ApiError(409, 'NODE_EXISTS', '节点 ID 已存在')
  const token = randomToken()
  const timestamp = nowIso()
  return transaction(db, () => {
    assertUniquePackageName(db, { table: 'nodes', organizationId: auth.user.organizationId, name })
    const approval = body.approval === 'manual' ? 'manual' : 'pre'
    db.prepare(`INSERT INTO nodes(id,organization_id,name,host,host_note,source_roots,status,approval,owner_user_id,created_at,updated_at)
      VALUES(?,?,?,?,?,?,?,?,?,?,?)`)
      .run(id, auth.user.organizationId, name, String(body.host || '').slice(0, 300), String(body.hostNote || '').slice(0, 300),
        JSON.stringify(body.sourceRoots.map(root => path.posix.normalize(root))), approval === 'manual' ? '待审批' : '待注册', approval, auth.user.id, timestamp, timestamp)
    db.prepare('INSERT INTO enrollment_tokens(id,node_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)')
      .run(randomUUID(), id, sha256(token), new Date(Date.now() + 15 * 60 * 1000).toISOString(), timestamp)
    audit(db, auth, '创建节点', id, requestId)
    return { node: nodeDto(db, db.prepare('SELECT * FROM nodes WHERE id=?').get(id)), enrollmentToken: token, expiresInSeconds: 900 }
  })
}

export function updateNode(db, auth, nodeId, body, requestId) {
  if (!body || typeof body !== 'object' || Array.isArray(body) || (body.name === undefined && body.host === undefined && body.hostNote === undefined)) {
    throw new ApiError(400, 'NODE_PATCH_INVALID', '至少提供 name 或 host（主机备注）')
  }
  return transaction(db, () => {
    const node = db.prepare('SELECT * FROM nodes WHERE id=? AND organization_id=? AND owner_user_id=?').get(nodeId, auth.user.organizationId, auth.user.id)
    const current = auth.user.role === 'admin'
      ? db.prepare('SELECT * FROM nodes WHERE id=? AND organization_id=?').get(nodeId, auth.user.organizationId) : node
    if (!current || current.deleted_at) throw new ApiError(404, 'NODE_NOT_FOUND', '节点不存在、已删除或不属于当前用户')
    const name = body.name === undefined ? current.name : packageName(body.name, '节点名称')
    const noteValue = body.hostNote !== undefined ? body.hostNote : body.host
    if (noteValue !== undefined && (typeof noteValue !== 'string' || noteValue.length > 300 || /[\0\r\n]/.test(noteValue))) {
      throw new ApiError(400, 'HOST_NOTE_INVALID', '主机备注必须是最多 300 字符的单行文本')
    }
    assertUniquePackageName(db, { table: 'nodes', organizationId: auth.user.organizationId, name, excludeId: current.id })
    db.prepare('UPDATE nodes SET name=?,host_note=?,updated_at=? WHERE id=?')
      .run(name, noteValue === undefined ? current.host_note : noteValue.trim(), nowIso(), current.id)
    audit(db, auth, '编辑节点', current.id, requestId, '成功', { before: { name: current.name, hostNote: current.host_note }, after: { name, hostNote: noteValue ?? current.host_note } })
    return { node: nodeDto(db, db.prepare('SELECT * FROM nodes WHERE id=?').get(current.id)) }
  })
}

export function rotateEnrollmentToken(db, auth, nodeId, requestId) {
  return transaction(db, () => {
    const node = db.prepare('SELECT * FROM nodes WHERE id=? AND organization_id=?').get(nodeId, auth.user.organizationId)
    if (!node || node.deleted_at || (auth.user.role !== 'admin' && node.owner_user_id !== auth.user.id)) throw new ApiError(404, 'NODE_NOT_FOUND', '节点不存在或不属于当前用户')
    db.prepare('UPDATE enrollment_tokens SET expires_at=? WHERE node_id=? AND used_at IS NULL').run(nowIso(), node.id)
    const token = randomToken()
    db.prepare('INSERT INTO enrollment_tokens(id,node_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)')
      .run(randomUUID(), node.id, sha256(token), new Date(Date.now() + 15 * 60 * 1000).toISOString(), nowIso())
    audit(db, auth, '轮换节点注册令牌', node.id, requestId)
    return { nodeId: node.id, enrollmentToken: token, expiresInSeconds: 900 }
  })
}

function parsedMetrics(node) {
  if (!node.metrics_json) return null
  try { return JSON.parse(node.metrics_json) } catch { return null }
}

export function nodeDto(db, node) {
  const deletion = db.prepare(`SELECT * FROM resource_delete_requests WHERE resource_type='node' AND resource_id=?
    AND status IN ('PENDING','FAILED','UNKNOWN') ORDER BY created_at DESC LIMIT 1`).get(node.id)
  const online = node.last_heartbeat && Date.now() - Date.parse(node.last_heartbeat) < 120000
  const metrics = parsedMetrics(node)
  const associatedTasks = db.prepare('SELECT name FROM backup_tasks WHERE node_id=? AND deleted_at IS NULL ORDER BY name').all(node.id).map(row => row.name)
  const deletionText = deletion?.status === 'FAILED' ? '卸载失败' : deletion?.status === 'UNKNOWN' ? '结果未知'
    : deletion && !online ? '等待节点上线卸载' : deletion ? '删除中' : null
  const status = deletion?.status === 'FAILED' ? '卸载失败' : deletion ? '删除中'
    : !node.enabled ? '连接失败' : (!node.agent_token_hash || node.status === '待注册' || node.status === '待审批') ? '待安装'
      : online ? '在线' : ['连接失败', '卸载失败'].includes(node.status) ? node.status : '离线'
  return {
    id: node.id, name: node.name, host: node.host || '未上报', hostNote: node.host_note || '', enabled: Boolean(node.enabled), status,
    tone: status === '在线' ? 'success' : ['连接失败', '卸载失败'].includes(status) ? 'danger' : 'warning',
    ownerUserId: node.owner_user_id || null, associatedTaskCount: associatedTasks.length, associatedTaskNames: associatedTasks,
    sourceRoots: JSON.parse(node.source_roots), roots: JSON.parse(node.source_roots),
    configVersion: `v${node.config_version}`, appliedVersion: `v${node.applied_version}`,
    version: node.agent_version ? `Agent ${node.agent_version}` : '未上报', protocol: node.protocol,
    lastHeartbeat: node.last_heartbeat || '尚未收报', lastSuccess: node.last_success || '尚无成功批次',
    metrics, downloadRoot: node.download_root || null, deletion: deletionText,
    deletionId: deletion?.id || null, deletionStatusCode: deletion?.status || null,
    cpu: metrics?.cpu?.usagePercent == null ? '未上报' : `${metrics.cpu.usagePercent}%`,
    memory: metrics?.memory?.usedBytes == null ? '未上报' : `${metrics.memory.usedBytes} / ${metrics.memory.totalBytes} 字节`,
    diagnosis: online ? '中心已收到 Agent 心跳；采样时间与中心收报时间分别记录。' : '中心没有新鲜心跳；请检查中心地址、TLS 和 Agent 服务运行状态。',
  }
}
