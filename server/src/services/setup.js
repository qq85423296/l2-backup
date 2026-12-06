import fs from 'node:fs'
import { hashPassword, randomToken, safeEqual } from '../lib/crypto.js'
import { ApiError } from '../lib/errors.js'
import { nowIso, transaction } from '../db.js'
import { revokeUserSessions } from '../auth.js'

function setupRequired(db, config) {
  if (config.setupMode !== true) return false
  return db.prepare("SELECT value FROM meta WHERE key='setup_required'").get()?.value === '1'
}

function normalizedEmail(value) {
  const email = String(value || '').trim().toLowerCase()
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 320) {
    throw new ApiError(400, 'EMAIL_INVALID', '邮箱格式无效')
  }
  return email
}

function validatedName(value) {
  if (typeof value !== 'string' || !value.trim() || value.trim().length > 200) {
    throw new ApiError(400, 'NAME_INVALID', '名称长度必须为 1 到 200 个字符')
  }
  return value.trim()
}

function databaseReady(db) {
  return db.prepare('PRAGMA integrity_check').get()?.integrity_check === 'ok'
}

function storageReady(config) {
  return Boolean(config.repositoryRoot && fs.existsSync(config.repositoryRoot))
}

function agentReady(db) {
  return db.prepare('SELECT last_heartbeat FROM nodes WHERE enabled=1 AND deleted_at IS NULL ORDER BY created_at,id').all()
    .some(node => {
      const heartbeat = Date.parse(node.last_heartbeat || '')
      return Number.isFinite(heartbeat) && Date.now() - heartbeat >= 0 && Date.now() - heartbeat < 120000
    })
}

function providersReady(db) {
  return Boolean(db.prepare("SELECT 1 AS ready FROM provider_definitions WHERE driver='local-fs' AND enabled=1").get())
}

export function createSetupService(db, config) {
  let setupToken = null

  function status() {
    const needsSetup = setupRequired(db, config)
    if (needsSetup && !setupToken) setupToken = randomToken()
    return {
      needsSetup,
      ...(needsSetup ? { setupToken } : {}),
      checks: {
        database: databaseReady(db),
        storage: storageReady(config),
        agent: agentReady(db),
        providers: providersReady(db),
      },
    }
  }

  async function complete(payload) {
    if (!setupRequired(db, config)) throw new ApiError(404, 'NOT_FOUND', '资源不存在')
    const body = payload && typeof payload === 'object' && !Array.isArray(payload) ? payload : {}
    const suppliedToken = typeof body.setupToken === 'string' ? body.setupToken : ''
    if (!setupToken || !safeEqual(suppliedToken, setupToken)) {
      throw new ApiError(403, 'SETUP_TOKEN_INVALID', '初始化令牌无效，请刷新页面后重试')
    }
    const email = normalizedEmail(body.email)
    const name = validatedName(body.name)
    if (body.password !== body.passwordConfirm) {
      throw new ApiError(400, 'PASSWORD_CONFIRM_MISMATCH', '两次输入的密码不一致')
    }
    let passwordHash
    try {
      passwordHash = await hashPassword(body.password)
    } catch (error) {
      if (error?.code === 'WEAK_PASSWORD') throw new ApiError(400, 'WEAK_PASSWORD', error.message)
      throw error
    }

    transaction(db, () => {
      if (!setupRequired(db, config) || !setupToken || !safeEqual(suppliedToken, setupToken)) {
        throw new ApiError(404, 'NOT_FOUND', '资源不存在')
      }
      const admin = db.prepare("SELECT * FROM users WHERE role='admin' ORDER BY created_at,id LIMIT 1").get()
      if (!admin) throw new ApiError(409, 'SETUP_ADMIN_MISSING', '初始化管理员不存在')
      db.prepare('UPDATE users SET email=?,name=?,password_hash=?,totp_secret=?,updated_at=? WHERE id=?')
        .run(email, name, passwordHash, '', nowIso(), admin.id)
      revokeUserSessions(db, admin.id)
      db.prepare("DELETE FROM meta WHERE key='setup_required'").run()
    })
    setupToken = null
    return { completed: true, loginUrl: '/login' }
  }

  return { status, complete }
}
