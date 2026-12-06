import { revokeUserSessions } from '../auth.js'
import { nowIso, transaction } from '../db.js'
import { ApiError } from '../lib/errors.js'
import { hashPassword, verifyPassword } from '../lib/crypto.js'

function userIdFor(auth) {
  return typeof auth === 'string' ? auth : auth?.user?.id || auth?.rawUser?.id
}

async function requireCurrentPassword(db, auth, body) {
  const userId = userIdFor(auth)
  const user = userId
    ? db.prepare('SELECT * FROM users WHERE id=?').get(userId)
    : null
  if (!user || user.status !== 'active') throw new ApiError(401, 'AUTH_REQUIRED', '会话无效或已过期')
  const passwordValid = await verifyPassword(String(body?.currentPassword || ''), user.password_hash)
  if (!passwordValid) throw new ApiError(403, 'STEP_UP_INVALID', '当前密码无效')
  return user
}

export async function changeOwnPassword(db, auth, body = {}) {
  const user = await requireCurrentPassword(db, auth, body)
  if (await verifyPassword(String(body.newPassword || ''), user.password_hash)) {
    throw new ApiError(400, 'PASSWORD_UNCHANGED', '新密码不能与当前密码相同')
  }
  // hashPassword applies the existing scrypt parameters and password policy.
  let passwordHash
  try {
    passwordHash = await hashPassword(body.newPassword)
  } catch (error) {
    if (error?.code === 'WEAK_PASSWORD') throw new ApiError(400, 'WEAK_PASSWORD', error.message)
    throw error
  }
  return transaction(db, () => {
    const changed = db.prepare('UPDATE users SET password_hash=?,updated_at=? WHERE id=? AND password_hash=?')
      .run(passwordHash, nowIso(), user.id, user.password_hash)
    if (changed.changes !== 1) throw new ApiError(409, 'SECURITY_STATE_CHANGED', '账户安全状态已变化，请重新登录后重试')
    revokeUserSessions(db, user.id)
    return { changed: true, requiresLogin: true }
  })
}
