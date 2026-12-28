import http from 'node:http'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { ApiError } from '../lib/errors.js'
import { nowIso, transaction } from '../db.js'
import { randomToken } from '../lib/crypto.js'
import { publicUser } from '../auth.js'
import {
  activeGatewayGrants, ensureGatewaySchema, gatewayLocalNodeId, taskCoveredByGrants,
} from './gateway-access.js'

const SAFE_UID = /^[1-9][0-9]{0,15}$/
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/
const MAX_API_RESPONSE_BYTES = 2 * 1024 * 1024
const lastSyncByUser = new Map()

export function resetGatewaySyncCacheForTest() {
  lastSyncByUser.clear()
}

function gatewayIdentityError(code, message) {
  return new ApiError(401, code, message)
}

function rawHeaderValue(req, name) {
  const value = req.headers[name]
  if (Array.isArray(value)) throw gatewayIdentityError('GATEWAY_IDENTITY_INVALID', '网关身份头不能重复')
  return typeof value === 'string' ? value : ''
}

function headerValue(req, name) {
  return rawHeaderValue(req, name).trim()
}

function decodeHeaderUtf8(raw) {
  if (!raw) return ''
  let hasHighByte = false
  for (let index = 0; index < raw.length; index += 1) {
    const code = raw.charCodeAt(index)
    if (code > 0xff) return raw.trim()
    if (code >= 0x80) hasHighByte = true
  }
  if (!hasHighByte) return raw.trim()
  const bytes = Buffer.from(raw, 'latin1')
  const decoded = bytes.toString('utf8')
  if (!Buffer.from(decoded, 'utf8').equals(bytes)) {
    throw gatewayIdentityError('GATEWAY_IDENTITY_INVALID', '网关用户名称无效')
  }
  return decoded.trim()
}

export function parseGatewayIdentity(req, config) {
  const uid = headerValue(req, config.gatewayUidHeader)
  const username = decodeHeaderUtf8(rawHeaderValue(req, config.gatewayUsernameHeader))
  const admin = headerValue(req, config.gatewayAdminHeader).toLowerCase()
  if (!uid || !SAFE_UID.test(uid)) throw gatewayIdentityError('GATEWAY_IDENTITY_REQUIRED', '缺少有效的网关用户身份')
  if (!username || username.length > 200 || CONTROL.test(username)) {
    throw gatewayIdentityError('GATEWAY_IDENTITY_INVALID', '网关用户名称无效')
  }
  if (!['true', 'false'].includes(admin)) throw gatewayIdentityError('GATEWAY_IDENTITY_INVALID', '网关管理员身份无效')
  return { gateway: config.gatewaySource, uid, username, isAdmin: admin === 'true' }
}

export function assertGatewayTransport(req, config) {
  if (!config.gatewayMode) return
  if (req.socket?.remoteAddress) {
    throw new ApiError(403, 'GATEWAY_TRANSPORT_REQUIRED', '网关模式只接受声明的 Unix 套接字请求')
  }
}

function safeGatewayName(username, uid) {
  const clean = String(username || '用户').replace(/[\u0000-\u001f\u007f/\\]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 80) || '用户'
  return `${clean}的本机备份`.slice(0, 190)
}

function ensureGatewayAccount(db, config, user, organizationId, timestamp) {
  const existing = db.prepare('SELECT account_id FROM gateway_local_storage WHERE user_id=?').get(user.id)
  if (existing) return existing.account_id
  const nodeId = gatewayLocalNodeId(db)
  if (!nodeId) throw new ApiError(500, 'GATEWAY_LOCAL_NODE_MISSING', '网关模式缺少本机节点')
  const accountId = randomUUID()
  const root = path.posix.join(config.repositoryRoot, 'users', user.id)
  let name = safeGatewayName(user.name, 0)
  if (db.prepare('SELECT 1 AS ok FROM storage_accounts WHERE organization_id=? AND name=?').get(organizationId, name)) {
    name = safeGatewayName(user.name, 0).slice(0, 160) + `-${user.id.slice(0, 8)}`
  }
  db.prepare(`INSERT INTO storage_accounts(id,organization_id,name,provider,status,root,config_json,owner_user_id,created_at,updated_at)
    VALUES(?,?,?,'local-fs','active',?,?,?,?,?)`).run(accountId, organizationId, name, root,
    JSON.stringify({ gatewayManaged: true, authMethod: '本机授权目录', root }), user.id, timestamp, timestamp)
  db.prepare('INSERT INTO storage_account_nodes(account_id,node_id) VALUES(?,?)').run(accountId, nodeId)
  db.prepare('INSERT INTO gateway_local_storage(user_id,account_id,created_at) VALUES(?,?,?)').run(user.id, accountId, timestamp)
  return accountId
}

function ensureGatewayUser(db, config, identity, timestamp) {
  return transaction(db, () => {
    let mapping = db.prepare(`SELECT * FROM gateway_identities WHERE gateway=? AND external_uid=?`)
      .get(identity.gateway, identity.uid)
    let user
    if (mapping) {
      user = db.prepare('SELECT * FROM users WHERE id=?').get(mapping.user_id)
      if (!user) throw new ApiError(401, 'GATEWAY_IDENTITY_ORPHAN', '网关身份映射已失效，请联系管理员')
    } else {
      const organization = db.prepare('SELECT id FROM organizations ORDER BY created_at LIMIT 1').get()
      if (!organization) throw new ApiError(500, 'ORGANIZATION_MISSING', '组织尚未初始化')
      const email = `gateway-${identity.uid}@gateway.local`
      user = db.prepare('SELECT * FROM users WHERE email=?').get(email)
      if (!user) {
        const id = randomUUID()
        const role = identity.isAdmin ? 'admin' : 'user'
        db.prepare(`INSERT INTO users(id,organization_id,email,name,role,status,password_hash,totp_secret,created_at,updated_at)
          VALUES(?,?,?,?,?,'active','!gateway-auth-only','',?,?)`)
          .run(id, organization.id, email, identity.username, role, timestamp, timestamp)
        user = db.prepare('SELECT * FROM users WHERE id=?').get(id)
      } else {
        db.prepare("UPDATE users SET organization_id=?,name=?,role=?,updated_at=? WHERE id=?")
          .run(organization.id, identity.username, identity.isAdmin ? 'admin' : 'user', timestamp, user.id)
        user = db.prepare('SELECT * FROM users WHERE id=?').get(user.id)
      }
      db.prepare(`INSERT INTO gateway_identities(gateway,external_uid,user_id,username,csrf_token,created_at,updated_at,last_seen_at)
        VALUES(?,?,?,?,?,?,?,?)`).run(identity.gateway, identity.uid, user.id, identity.username,
        randomToken(), timestamp, timestamp, timestamp)
      mapping = db.prepare('SELECT * FROM gateway_identities WHERE gateway=? AND external_uid=?')
        .get(identity.gateway, identity.uid)
    }
    if (user.status !== 'active') throw new ApiError(403, 'ACCOUNT_DISABLED', '账号已停用')
    const role = identity.isAdmin ? 'admin' : 'user'
    let csrfToken = mapping?.csrf_token || ''
    if (!csrfToken) {
      csrfToken = randomToken()
      db.prepare('UPDATE gateway_identities SET csrf_token=?,updated_at=? WHERE gateway=? AND external_uid=?')
        .run(csrfToken, timestamp, identity.gateway, identity.uid)
    }
    if (user.role !== role || user.name !== identity.username) {
      db.prepare('UPDATE users SET role=?,name=?,updated_at=? WHERE id=?')
        .run(role, identity.username, timestamp, user.id)
    }
    db.prepare('UPDATE gateway_identities SET username=?,last_seen_at=?,updated_at=? WHERE gateway=? AND external_uid=?')
      .run(identity.username, timestamp, timestamp, identity.gateway, identity.uid)
    ensureGatewayAccount(db, config, user, user.organization_id, timestamp)
    return { userId: user.id, csrfToken }
  })
}

export function authenticateGateway(db, req, config) {
  ensureGatewaySchema(db)
  const identity = parseGatewayIdentity(req, config)
  const timestamp = nowIso()
  const { userId, csrfToken } = ensureGatewayUser(db, config, identity, timestamp)
  const user = db.prepare('SELECT * FROM users WHERE id=?').get(userId)
  return {
    session: { id: `gateway:${identity.uid}`, user_id: userId, csrf_token: csrfToken, gateway: true },
    user: publicUser(db, user, config),
    rawUser: user,
    csrfToken,
    gateway: identity,
  }
}

function validateGrantPath(value) {
  if (typeof value !== 'string' || !value || value.length > 1024 || value.includes('\0') || value.includes('\\')
    || CONTROL.test(value) || !path.posix.isAbsolute(value)) return null
  const normalized = path.posix.normalize(value)
  if (normalized !== value || normalized === '/' || normalized.split('/').some(segment => segment === '.' || segment === '..')) return null
  return normalized
}

function gatewayApiRequest(config, body) {
  const token = process.env.L2_GATEWAY_API_TOKEN
  if (!token) throw new ApiError(503, 'GATEWAY_API_UNAVAILABLE', '网关目录授权服务尚未就绪')
  if (!config.gatewayApiSocket) throw new ApiError(503, 'GATEWAY_API_UNAVAILABLE', '网关目录授权服务尚未配置')
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(body)
    let settled = false
    const finish = (error, value) => {
      if (settled) return
      settled = true
      if (error) reject(error)
      else resolve(value)
    }
    const request = http.request({
      socketPath: config.gatewayApiSocket,
      path: '/api/v1/trimapp',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(payload),
        Authorization: `Bearer ${token}`,
      },
    }, response => {
      const chunks = []
      let size = 0
      response.on('data', chunk => {
        size += chunk.length
        if (size > MAX_API_RESPONSE_BYTES) {
          response.destroy()
          finish(new ApiError(502, 'GATEWAY_API_INVALID', '网关目录授权响应过大'))
          return
        }
        chunks.push(chunk)
      })
      response.on('error', () => finish(new ApiError(503, 'GATEWAY_API_UNAVAILABLE', '网关目录授权服务不可用')))
      response.on('end', () => {
        if (settled) return
        let envelope
        try {
          envelope = JSON.parse(Buffer.concat(chunks).toString('utf8'))
        } catch {
          finish(new ApiError(502, 'GATEWAY_API_INVALID', '网关目录授权服务返回了无效响应'))
          return
        }
        if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
          finish(new ApiError(502, 'GATEWAY_API_INVALID', '网关目录授权服务返回了无效响应'))
          return
        }
        if (envelope.code !== 0) {
          finish(new ApiError(403, 'GATEWAY_DIRECTORY_ACCESS_DENIED', '无法读取网关目录授权，请重新授权目录'))
          return
        }
        finish(null, envelope.data)
      })
    })
    request.setTimeout(config.gatewayApiTimeoutMs, () => {
      request.destroy()
      finish(new ApiError(503, 'GATEWAY_API_TIMEOUT', '网关目录授权服务响应超时'))
    })
    request.on('error', () => finish(new ApiError(503, 'GATEWAY_API_UNAVAILABLE', '网关目录授权服务不可用')))
    request.end(payload)
  })
}

function pauseUnauthorizedGatewayTasks(db, userId, grants, timestamp) {
  const nodeId = gatewayLocalNodeId(db)
  if (!nodeId) return []
  const tasks = db.prepare(`SELECT * FROM backup_tasks WHERE node_id=? AND owner_user_id=? AND deleted_at IS NULL`)
    .all(nodeId, userId)
  const paused = []
  for (const task of tasks) {
    let sourcePaths = []
    try { sourcePaths = JSON.parse(task.source_paths || '[]') } catch { /* treat malformed task as unauthorized */ }
    if (taskCoveredByGrants(sourcePaths, grants)) continue
    paused.push(task.id)
    db.prepare(`UPDATE backup_tasks SET enabled=0,next_run=NULL,planned_next_run=NULL,
      last_result='目录授权已撤销，任务已暂停',last_tone='danger',updated_at=? WHERE id=?`).run(timestamp, task.id)
    const runs = db.prepare(`SELECT * FROM backup_runs WHERE task_id=? AND status IN ('QUEUED','RUNNING','UNKNOWN')`).all(task.id)
    for (const run of runs) {
      if (run.status === 'QUEUED') {
        const cancelled = db.prepare("UPDATE commands SET status='CANCELLED',completed_at=? WHERE run_id=? AND status='PENDING'")
          .run(timestamp, run.id)
        if (cancelled.changes) {
          db.prepare(`UPDATE backup_runs SET status='CANCELLED',stage='中心取消排队',finished_at=?,cancel_requested=1,
            message='目录授权已撤销，中心已取消尚未交付的命令' WHERE id=?`).run(timestamp, run.id)
        } else {
          db.prepare(`UPDATE backup_runs SET cancel_requested=1,message='目录授权已撤销，等待 Agent 对账' WHERE id=?`).run(run.id)
        }
      } else {
        db.prepare(`UPDATE backup_runs SET cancel_requested=1,message='目录授权已撤销，已请求停止后续读写，等待节点终态' WHERE id=?`)
          .run(run.id)
      }
    }
  }
  return paused
}

export async function refreshGatewayUserGrants(db, config, auth, { force = false } = {}) {
  ensureGatewaySchema(db)
  const identity = auth?.gateway
  if (!identity?.uid) throw new ApiError(400, 'GATEWAY_IDENTITY_REQUIRED', '当前请求没有网关身份')
  const nowMs = Date.now()
  const previous = lastSyncByUser.get(auth.user.id)
  if (!force && previous && nowMs - previous < 1500) {
    return directoryStatus(db, auth)
  }
  const folders = await gatewayApiRequest(config, {
    reqId: randomUUID(),
    req: config.gatewayFoldersRequest,
    appName: config.gatewayAppName,
    data: { uid: Number(identity.uid) },
  })
  const rawPaths = Array.isArray(folders?.paths) ? folders.paths : null
  if (!rawPaths) throw new ApiError(502, 'GATEWAY_API_INVALID', '网关目录授权列表格式无效')
  const paths = [...new Set(rawPaths.map(validateGrantPath).filter(Boolean))]
  let acl = []
  if (paths.length) {
    const aclData = await gatewayApiRequest(config, {
      reqId: randomUUID(),
      req: config.gatewayAclRequest,
      appName: config.gatewayAppName,
      data: { uid: Number(identity.uid), path: paths },
    })
    acl = Array.isArray(aclData) ? aclData : (aclData && typeof aclData === 'object' ? [aclData] : [])
  }
  const aclByPath = new Map()
  for (const item of acl) {
    if (!item || typeof item !== 'object' || typeof item.path !== 'string') continue
    const normalized = validateGrantPath(item.path)
    if (!normalized) continue
    aclByPath.set(normalized, {
      readable: item.readable === true,
      writable: item.writable === true,
      deletable: item.deletable === true,
    })
  }
  const readablePaths = paths.filter(item => aclByPath.get(item)?.readable === true)
  const timestamp = nowIso()
  let revoked = 0
  let pausedTaskIds = []
  transaction(db, () => {
    const existing = db.prepare('SELECT * FROM gateway_directory_grants WHERE user_id=?').all(auth.user.id)
    const existingByPath = new Map(existing.map(row => [row.path, row]))
    const activeSet = new Set(readablePaths)
    for (const row of existing) {
      if (!activeSet.has(row.path) && row.active === 1) {
        revoked += 1
        db.prepare('UPDATE gateway_directory_grants SET active=0,revoked_at=?,last_seen_at=? WHERE id=?').run(timestamp, timestamp, row.id)
      }
    }
    for (const grantPath of paths) {
      const permissions = aclByPath.get(grantPath) || { readable: false, writable: false, deletable: false }
      const active = permissions.readable ? 1 : 0
      const previousRow = existingByPath.get(grantPath)
      if (previousRow) {
        db.prepare(`UPDATE gateway_directory_grants SET readable=?,writable=?,deletable=?,active=?,
          last_seen_at=?,revoked_at=CASE WHEN ?=1 THEN NULL ELSE COALESCE(revoked_at,?) END WHERE id=?`)
          .run(permissions.readable ? 1 : 0, permissions.writable ? 1 : 0, permissions.deletable ? 1 : 0, active,
            timestamp, active, timestamp, previousRow.id)
      } else {
        db.prepare(`INSERT INTO gateway_directory_grants(id,organization_id,user_id,gateway,external_uid,path,
          readable,writable,deletable,active,first_seen_at,last_seen_at,revoked_at)
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(randomUUID(), auth.user.organizationId, auth.user.id,
          identity.gateway, identity.uid, grantPath, permissions.readable ? 1 : 0, permissions.writable ? 1 : 0,
          permissions.deletable ? 1 : 0, active, timestamp, timestamp, active ? null : timestamp)
      }
    }
    pausedTaskIds = pauseUnauthorizedGatewayTasks(db, auth.user.id, readablePaths, timestamp)
  })
  lastSyncByUser.set(auth.user.id, nowMs)
  return {
    items: activeGatewayGrants(db, auth.user.id).map(row => ({
      path: row.path, readable: Boolean(row.readable), writable: Boolean(row.writable), deletable: Boolean(row.deletable),
    })),
    revoked,
    pausedTaskIds,
    syncedAt: timestamp,
    ...directoryStatus(db, auth),
  }
}

function directoryStatus(db, auth) {
  const localNodeId = gatewayLocalNodeId(db)
  const storage = db.prepare('SELECT account_id FROM gateway_local_storage WHERE user_id=?').get(auth.user.id)
  return {
    localNodeId: localNodeId && activeGatewayGrants(db, auth.user.id).length ? localNodeId : null,
    storageAccountId: storage?.account_id || null,
  }
}

export async function refreshAllGatewayUsers(db, config) {
  ensureGatewaySchema(db)
  const identities = db.prepare(`SELECT i.external_uid,i.user_id,u.organization_id
    FROM gateway_identities i JOIN users u ON u.id=i.user_id WHERE u.status='active'`).all()
  const results = []
  for (const row of identities) {
    try {
      const auth = {
        user: { id: row.user_id, organizationId: row.organization_id },
        gateway: { gateway: config.gatewaySource, uid: row.external_uid },
      }
      const result = await refreshGatewayUserGrants(db, config, auth, { force: true })
      results.push({ userId: row.user_id, revoked: result.revoked, paused: result.pausedTaskIds.length })
    } catch (error) {
      results.push({ userId: row.user_id, failed: error?.code || 'GATEWAY_SYNC_FAILED' })
    }
  }
  return results
}
