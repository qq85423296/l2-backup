import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import { createUser, login, request, startTestServer } from './helpers.js'
import { verifyPassword } from '../src/lib/crypto.js'
import { changeOwnPassword } from '../src/services/user-security.js'

let server
let admin
let sequence = 0

before(async () => {
  server = await startTestServer()
  admin = await login(server)
  assert.equal(admin.status, 200)
})

after(async () => { await server.cleanup() })

async function newUser() {
  sequence += 1
  return createUser(server, admin, {
    email: `self-security-${sequence}@example.test`,
    role: 'viewer',
    password: 'original-user-password-123456',
  })
}

function authFor(user) {
  return { user: { id: user.id } }
}

function factors(user, overrides = {}) {
  return { currentPassword: user.password, ...overrides }
}

async function freshLogin(user, password = user.password) {
  server.db.prepare('DELETE FROM rate_limits').run()
  return login(server, { email: user.email, password })
}

function activeSessions(userId) {
  return server.db.prepare('SELECT COUNT(*) AS count FROM sessions WHERE user_id=? AND revoked_at IS NULL').get(userId).count
}

async function assertStepUpRejected(operation) {
  await assert.rejects(Promise.resolve().then(operation), error => {
    assert.equal(error.status, 403)
    assert.equal(error.code, 'STEP_UP_INVALID')
    assert.doesNotMatch(error.message, /original-user-password/)
    return true
  })
}

test('改密使用 scrypt，只校验当前密码并原子撤销所有 sessions', async () => {
  const user = await newUser()
  const first = await freshLogin(user)
  const second = await freshLogin(user)
  assert.equal(first.status, 200)
  assert.equal(second.status, 200)
  const before = server.db.prepare('SELECT password_hash FROM users WHERE id=?').get(user.id)
  const newPassword = 'replacement-user-password-987654'
  const result = await changeOwnPassword(server.db, authFor(user), factors(user, { newPassword }))

  assert.deepEqual(result, { changed: true, requiresLogin: true })
  const after = server.db.prepare('SELECT password_hash,totp_secret FROM users WHERE id=?').get(user.id)
  assert.match(after.password_hash, /^scrypt\$32768\$8\$1\$/)
  assert.notEqual(after.password_hash, before.password_hash)
  assert.equal(after.password_hash.includes(newPassword), false)
  assert.equal(await verifyPassword(newPassword, after.password_hash), true)
  assert.equal(await verifyPassword(user.password, after.password_hash), false)
  // 改密不写入任何二次验证秘密：totp_secret 保持空串。
  assert.equal(after.totp_secret, '')
  assert.equal(activeSessions(user.id), 0)
  assert.equal((await freshLogin(user)).status, 401)
  const changedLogin = await freshLogin(user, newPassword)
  assert.equal(changedLogin.status, 200)
})

test('改密负向：错误/缺失当前密码、弱密码和原密码均不改变秘密或会话', async () => {
  const user = await newUser()
  const session = await freshLogin(user)
  const original = server.db.prepare('SELECT password_hash FROM users WHERE id=?').get(user.id)
  const attempts = [
    factors(user, { currentPassword: 'wrong-current-password', newPassword: 'new-password-123456789' }),
    factors(user, { currentPassword: '', newPassword: 'new-password-123456789' }),
    { newPassword: 'new-password-123456789' },
  ]
  for (const body of attempts) await assertStepUpRejected(() => changeOwnPassword(server.db, authFor(user), body))
  for (const newPassword of ['short', undefined]) {
    await assert.rejects(() => changeOwnPassword(server.db, authFor(user), factors(user, { newPassword })), error => {
      assert.equal(error.status, 400)
      assert.equal(error.code, 'WEAK_PASSWORD')
      return true
    })
  }
  await assert.rejects(() => changeOwnPassword(server.db, authFor(user), factors(user, { newPassword: user.password })), error => error.code === 'PASSWORD_UNCHANGED')

  assert.deepEqual(server.db.prepare('SELECT password_hash FROM users WHERE id=?').get(user.id), original)
  assert.equal(activeSessions(user.id), 1)
  assert.equal((await request(server, 'GET', '/api/v1/auth/me', { cookie: session.cookie })).status, 200)
})

test('二次验证端点已移除：MFA 与恢复码接口一律 404', async () => {
  const user = await newUser()
  const session = await freshLogin(user)
  assert.equal(session.status, 200)
  for (const route of ['/api/v1/auth/mfa', '/api/v1/auth/mfa/rotate', '/api/v1/auth/recovery-codes']) {
    const response = await request(server, 'POST', route, {
      cookie: session.cookie, csrf: session.csrf,
      body: { currentPassword: user.password, ticket: 'legacy-ticket', code: '000000' },
    })
    assert.equal(response.status, 404, route)
    assert.equal(response.body.code, 'NOT_FOUND', route)
  }
})
