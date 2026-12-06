import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createUser, login, request, startTestServer } from './helpers.js'

let server, admin
before(async () => {
  server = await startTestServer()
  admin = await login(server)
})
after(async () => { await server.cleanup() })

test('存量带 totp_secret 的用户仍能仅凭邮箱密码登录', async () => {
  const user = await createUser(server, admin, { email: 'legacy-mfa-user@example.test', role: 'operator' })
  // 模拟升级前的存量数据：users 表保留 totp_secret 列且可能仍有历史值。
  server.db.prepare('UPDATE users SET totp_secret=? WHERE id=?').run('JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP', user.id)

  const first = await request(server, 'POST', '/api/v1/auth/login', { body: { email: user.email, password: user.password } })
  assert.equal(first.status, 200, first.text)
  // 直接签发会话：不返回 ticket/mfaRequired，也不读取存量 totp_secret。
  assert.equal(Object.hasOwn(first.body.data, 'ticket'), false)
  assert.equal(Object.hasOwn(first.body.data, 'mfaRequired'), false)
  assert.equal(Object.hasOwn(first.body.data.user, 'mfaEnabled'), false)
  assert.ok(first.body.data.csrfToken)
  const cookie = first.headers.get('set-cookie')?.split(';')[0]
  assert.ok(cookie)
  const me = await request(server, 'GET', '/api/v1/auth/me', { cookie })
  assert.equal(me.status, 200, me.text)
  assert.equal(me.body.data.user.email, user.email)
  // 登录路径不再创建任何一次性登录票据。
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM login_tickets WHERE user_id=?').get(user.id).count, 0)

  // 管理员列表接口同样不暴露二次验证字段。
  const listed = await request(server, 'GET', '/api/admin/v1/users', { cookie: admin.cookie })
  const row = listed.body.data.items.find(item => item.id === user.id)
  assert.ok(row)
  assert.equal(Object.hasOwn(row, 'mfaEnabled'), false)
})

test('MFA 与恢复码端点已移除：登录、重绑定、恢复码和 mfa-reset 一律 404', async () => {
  const user = await createUser(server, admin, { email: 'removed-endpoints@example.test', role: 'viewer' })
  const session = await login(server, { email: user.email, password: user.password })
  assert.equal(session.status, 200, session.text)
  const removed = [
    ['POST', '/api/v1/auth/mfa'],
    ['POST', '/api/v1/auth/mfa/rotate'],
    ['POST', '/api/v1/auth/recovery-codes'],
    ['POST', `/api/admin/v1/users/${user.id}/mfa-reset`],
  ]
  for (const [method, route] of removed) {
    const response = await request(server, method, route, {
      cookie: admin.cookie, csrf: admin.csrf,
      body: { ticket: 'legacy-ticket', code: 'AAAA-AAAA-AAAA-AAAA', totpCode: '000000' },
    })
    assert.equal(response.status, 404, `${method} ${route}`)
    assert.equal(response.body.code, 'NOT_FOUND', `${method} ${route}`)
  }
  // 撤销会话与删除用户不再要求二次验证码。
  const revoked = await request(server, 'POST', `/api/admin/v1/users/${user.id}/revoke-sessions`, {
    cookie: admin.cookie, csrf: admin.csrf, body: {},
  })
  assert.equal(revoked.status, 200, revoked.text)
  assert.equal((await request(server, 'GET', '/api/v1/auth/me', { cookie: session.cookie })).status, 401)
  const deleted = await request(server, 'DELETE', `/api/admin/v1/users/${user.id}`, {
    cookie: admin.cookie, csrf: admin.csrf, body: {},
  })
  assert.equal(deleted.status, 200, deleted.text)
})
