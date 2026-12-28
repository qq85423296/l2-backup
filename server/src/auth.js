import { randomUUID } from 'node:crypto'
import { hashPassword, randomToken, sha256, safeEqual, verifyPassword } from './lib/crypto.js'
import { ApiError } from './lib/errors.js'
import { nowIso, transaction } from './db.js'
import { gatewayLocalNodeId, hasActiveGatewayGrant } from './services/gateway-access.js'

export async function login(db, body, config = {}, req) {
  const email = String(body.email || '').trim().toLowerCase()
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email)
  const dummy = 'scrypt$32768$8$1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
  const valid = await verifyPassword(String(body.password || ''), user?.password_hash || dummy)
  if (!user || !valid || user.status !== 'active') throw new ApiError(401, 'INVALID_CREDENTIALS', '邮箱或密码无效')
  const token = randomToken()
  const csrfToken = randomToken()
  const sessionId = randomUUID()
  const timestamp = nowIso()
  const expires = new Date(Date.now() + config.sessionTtlMs).toISOString()
  db.prepare(`INSERT INTO sessions(id,user_id,token_hash,csrf_token,device,ip,expires_at,last_active,created_at)
    VALUES(?,?,?,?,?,?,?,?,?)`).run(sessionId, user.id, sha256(token), csrfToken,
    String(req.headers['user-agent'] || '').slice(0, 300), req.socket.remoteAddress || '', expires, timestamp, timestamp)
  return { token, sessionId, data: { user: publicUser(db, user, config), csrfToken } }
}

export function authenticate(db, req, config) {
  const cookies = parseRequestCookies(req)
  const token = cookies.control_session
  if (!token) throw new ApiError(401, 'AUTH_REQUIRED', '需要登录')
  const session = db.prepare(`SELECT s.*,u.organization_id,u.email,u.name,u.role,u.status,u.created_at AS user_created_at,u.updated_at AS user_updated_at
    FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?`).get(sha256(token))
  if (!session || session.revoked_at || session.expires_at <= nowIso() || session.status !== 'active') {
    throw new ApiError(401, 'AUTH_REQUIRED', '会话无效或已过期')
  }
  db.prepare('UPDATE sessions SET last_active=? WHERE id=?').run(nowIso(), session.id)
  const user = db.prepare('SELECT * FROM users WHERE id=?').get(session.user_id)
  return { session, user: publicUser(db, user, config), rawUser: user, csrfToken: session.csrf_token }
}

export function requireCsrf(auth, req) {
  const supplied = String(req.headers['x-csrf-token'] || '')
  if (!supplied || !safeEqual(supplied, auth.csrfToken)) throw new ApiError(403, 'CSRF_INVALID', 'X-CSRF-Token 无效')
}

export function publicUser(db, user, config = {}) {
  const nodeIds = user.role === 'admin'
    ? db.prepare(`SELECT id FROM nodes WHERE organization_id=? AND deleted_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM meta WHERE key='internal_node_id' AND value=nodes.id) ORDER BY name`).all(user.organization_id).map(row => row.id)
    : db.prepare(`SELECT id FROM nodes WHERE owner_user_id=? AND organization_id=? AND deleted_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM meta WHERE key='internal_node_id' AND value=nodes.id) ORDER BY name`).all(user.id, user.organization_id).map(row => row.id)
  const gatewayNodeId = gatewayLocalNodeId(db)
  if (gatewayNodeId && hasActiveGatewayGrant(db, user.id) && !nodeIds.includes(gatewayNodeId)) {
    nodeIds.push(gatewayNodeId)
  }
  return {
    id: user.id, email: user.email, name: user.name, role: user.role, isAdmin: user.role === 'admin', status: user.status,
    organizationId: user.organization_id, nodeIds,
    createdAt: user.created_at, updatedAt: user.updated_at,
  }
}

export function logout(db, auth) {
  db.prepare('UPDATE sessions SET revoked_at=? WHERE id=? AND revoked_at IS NULL').run(nowIso(), auth.session.id)
}

export function revokeUserSessions(db, userId) {
  const timestamp = nowIso()
  db.prepare('UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL').run(timestamp, userId)
  // Password/role/security changes must also invalidate any login ticket
  // that was issued before the change but not yet consumed.
  db.prepare('UPDATE login_tickets SET used_at=? WHERE user_id=? AND used_at IS NULL').run(timestamp, userId)
}

export async function setPassword(user, password) {
  user.password_hash = await hashPassword(password)
}

function parseRequestCookies(req) {
  const result = {}
  for (const part of String(req.headers.cookie || '').split(';')) {
    const index = part.indexOf('=')
    if (index > 0) result[part.slice(0, index).trim()] = decodeURIComponent(part.slice(index + 1).trim())
  }
  return result
}

export function checkRateLimit(db, key, limit, windowMs) {
  const now = Date.now()
  transaction(db, () => {
    const existing = db.prepare('SELECT * FROM rate_limits WHERE key=?').get(key)
    if (!existing || now - existing.window_started >= windowMs) {
      db.prepare('INSERT INTO rate_limits(key,window_started,count) VALUES(?,?,1) ON CONFLICT(key) DO UPDATE SET window_started=excluded.window_started,count=1')
        .run(key, now)
      return
    }
    if (existing.count >= limit) throw new ApiError(429, 'RATE_LIMITED', '请求过于频繁，请稍后重试', { retryAfterSeconds: Math.ceil((existing.window_started + windowMs - now) / 1000) })
    db.prepare('UPDATE rate_limits SET count=count+1 WHERE key=?').run(key)
  })
}
