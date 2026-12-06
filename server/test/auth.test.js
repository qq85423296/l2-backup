import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createUser, login, request, startTestServer, ADMIN_PASSWORD } from './helpers.js'
import { requestIp } from '../src/lib/http.js'

let server
before(async () => { server = await startTestServer() })
after(async () => { await server.cleanup() })

test('单步密码登录直接签发 opaque HttpOnly session 与 CSRF', async () => {
  const bad = await login(server, { password: '246810' })
  assert.equal(bad.status, 401)
  assert.equal(bad.body.code, 'INVALID_CREDENTIALS')
  const first = await request(server, 'POST', '/api/v1/auth/login', { body: { email: 'admin@example.test', password: ADMIN_PASSWORD } })
  assert.equal(first.status, 200, first.text)
  // 登录只校验邮箱+密码并直接签发会话：不再有 ticket、mfaRequired 或 mfaEnabled。
  assert.equal(Object.hasOwn(first.body.data, 'ticket'), false)
  assert.equal(Object.hasOwn(first.body.data, 'mfaRequired'), false)
  assert.equal(Object.hasOwn(first.body.data.user, 'mfaEnabled'), false)
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM login_tickets').get().count, 0)
  const setCookie = first.headers.get('set-cookie')
  assert.match(setCookie, /HttpOnly/)
  assert.match(setCookie, /SameSite=Strict/)
  assert.doesNotMatch(setCookie, /Secure/)
  const cookie = setCookie.split(';')[0]
  const csrf = first.body.data.csrfToken
  assert.equal(JSON.stringify(first.body.data).includes(ADMIN_PASSWORD), false)
  // 二次验证端点已移除：即使携带有效会话也返回 404。
  const removed = await request(server, 'POST', '/api/v1/auth/mfa', { cookie, csrf, body: { ticket: 'legacy', code: '000000' } })
  assert.equal(removed.status, 404)
  const me = await request(server, 'GET', '/api/v1/auth/me', { cookie })
  assert.equal(me.body.data.user.role, 'admin')
  assert.equal(me.body.data.csrfToken, csrf)
  const noCsrf = await request(server, 'POST', '/api/v1/backup-tasks', { cookie, body: {} })
  assert.equal(noCsrf.status, 403)
  assert.equal(noCsrf.body.code, 'CSRF_INVALID')
  const logout = await request(server, 'POST', '/api/v1/auth/logout', { cookie, csrf })
  assert.equal(logout.status, 200)
  assert.match(logout.headers.get('set-cookie'), /Max-Age=0/)
  assert.equal((await request(server, 'GET', '/api/v1/auth/me', { cookie })).status, 401)
})

test('ADMIN_PASSWORD_ONLY 环境变量已废弃，任何用户都只需密码登录', async () => {
  const direct = await startTestServer({ env: { ADMIN_PASSWORD_ONLY: 'true' } })
  try {
    const result = await request(direct, 'POST', '/api/v1/auth/login', { body: { email: 'admin@example.test', password: ADMIN_PASSWORD } })
    assert.equal(result.status, 200, result.text)
    assert.equal(Object.hasOwn(result.body.data, 'ticket'), false)
    assert.equal(Object.hasOwn(result.body.data, 'mfaRequired'), false)
    assert.ok(result.body.data.user)
    assert.ok(result.body.data.csrfToken)
    assert.ok(result.headers.get('set-cookie'))
    const cookie = result.headers.get('set-cookie').split(';')[0]
    const me = await request(direct, 'GET', '/api/v1/auth/me', { cookie })
    assert.equal(me.status, 200)
    assert.equal(Object.hasOwn(me.body.data.user, 'mfaEnabled'), false)
    const user = await createUser(direct, { cookie, csrf: result.body.data.csrfToken }, { email: 'password-only-other@example.test', role: 'viewer' })
    const other = await request(direct, 'POST', '/api/v1/auth/login', { body: { email: user.email, password: user.password } })
    assert.equal(other.status, 200)
    assert.equal(Object.hasOwn(other.body.data, 'ticket'), false)
    assert.equal(Object.hasOwn(other.body.data, 'mfaRequired'), false)
    assert.ok(other.headers.get('set-cookie'))
  } finally { await direct.cleanup() }
})

test('同源 Origin/Sec-Fetch-Site 负向校验', async () => {
  const admin = await login(server)
  const crossLogin = await request(server, 'POST', '/api/v1/auth/login', {
    headers: { origin: 'https://attacker.invalid' }, body: { email: 'admin@example.test', password: ADMIN_PASSWORD },
  })
  assert.equal(crossLogin.status, 403)
  assert.equal(crossLogin.body.code, 'ORIGIN_MISMATCH')
  const cross = await request(server, 'POST', '/api/v1/auth/logout', {
    cookie: admin.cookie, csrf: admin.csrf, headers: { origin: 'https://attacker.invalid' }, body: {},
  })
  assert.equal(cross.status, 403)
  const fetchSite = await request(server, 'POST', '/api/v1/auth/logout', {
    cookie: admin.cookie, csrf: admin.csrf, headers: { 'sec-fetch-site': 'cross-site' }, body: {},
  })
  assert.equal(fetchSite.status, 403)
  assert.equal(fetchSite.body.code, 'CROSS_SITE_REQUEST')
  const validOrigin = await request(server, 'POST', '/api/v1/auth/logout', {
    cookie: admin.cookie, csrf: admin.csrf, headers: { origin: server.baseUrl, 'sec-fetch-site': 'same-origin' }, body: {},
  })
  assert.equal(validOrigin.status, 200)
})

test('TRUST_PROXY 仅显式启用时信任 HTTPS 协议和首段客户端 IP', async () => {
  const spoofRequest = { headers: { 'x-forwarded-for': '203.0.113.9, 10.0.0.1' }, socket: { remoteAddress: '127.0.0.1' } }
  assert.equal(requestIp(spoofRequest, false), '127.0.0.1')
  assert.equal(requestIp(spoofRequest, true), '203.0.113.9')
  const admin = await login(server)
  const httpsSpoof = await request(server, 'POST', '/api/v1/auth/logout', {
    cookie: admin.cookie, csrf: admin.csrf,
    headers: { origin: server.baseUrl.replace('http:', 'https:'), 'x-forwarded-proto': 'https' }, body: {},
  })
  assert.equal(httpsSpoof.status, 403)
  const trusted = await startTestServer({ env: { TRUST_PROXY: 'true' } })
  try {
    const trustedAdmin = await login(trusted)
    const httpsOrigin = trusted.baseUrl.replace('http:', 'https:')
    const accepted = await request(trusted, 'POST', '/api/v1/auth/logout', {
      cookie: trustedAdmin.cookie, csrf: trustedAdmin.csrf,
      headers: { origin: httpsOrigin, 'x-forwarded-proto': 'https', 'x-forwarded-for': '203.0.113.10, 127.0.0.1' }, body: {},
    })
    assert.equal(accepted.status, 200)
  } finally { await trusted.cleanup() }
})

test('会话枚举、仅撤销同用户非当前会话，viewer 也可撤销其他会话', async () => {
  const admin = await login(server)
  const other = await login(server)
  const sessions = await request(server, 'GET', '/api/v1/auth/sessions', { cookie: admin.cookie })
  const target = sessions.body.data.items.find(item => !item.current)
  assert.ok(target)
  const current = await request(server, 'DELETE', `/api/v1/auth/sessions/${sessions.body.data.items.find(item => item.current).id}`, { cookie: admin.cookie, csrf: admin.csrf })
  assert.equal(current.status, 409)
  const revoked = await request(server, 'DELETE', `/api/v1/auth/sessions/${target.id}`, { cookie: admin.cookie, csrf: admin.csrf })
  assert.equal(revoked.status, 200)
  const foreign = await request(server, 'DELETE', `/api/v1/auth/sessions/${target.id}`, { cookie: other.cookie, csrf: other.csrf })
  assert.ok([401, 404].includes(foreign.status))

  const viewer = await createUser(server, admin, { email: 'viewer-sessions@example.test', role: 'viewer' })
  const viewerOne = await login(server, { email: viewer.email, password: viewer.password })
  const viewerTwo = await login(server, { email: viewer.email, password: viewer.password })
  const listed = await request(server, 'GET', '/api/v1/auth/sessions', { cookie: viewerOne.cookie })
  const second = listed.body.data.items.find(item => !item.current)
  const allowed = await request(server, 'DELETE', `/api/v1/auth/sessions/${second.id}`, { cookie: viewerOne.cookie, csrf: viewerOne.csrf })
  assert.equal(allowed.status, 200)
  assert.equal((await request(server, 'GET', '/api/v1/auth/me', { cookie: viewerTwo.cookie })).status, 401)
})

test('禁用、角色与 grant 变化立即撤销会话，管理响应不泄露秘密', async () => {
  const admin = await login(server)
  const user = await createUser(server, admin, { email: 'revoke-me@example.test', role: 'operator' })
  const session = await login(server, { email: user.email, password: user.password })
  const patched = await request(server, 'PATCH', `/api/admin/v1/users/${user.id}`, {
    cookie: admin.cookie, csrf: admin.csrf, body: { role: 'admin' },
  })
  assert.equal(patched.status, 200)
  assert.equal(patched.body.data.sessionsRevoked, true)
  assert.equal(JSON.stringify(patched.body).includes(user.password), false)
  assert.equal((await request(server, 'GET', '/api/v1/auth/me', { cookie: session.cookie })).status, 401)
  const again = await login(server, { email: user.email, password: user.password })
  const disabled = await request(server, 'PATCH', `/api/admin/v1/users/${user.id}`, {
    cookie: admin.cookie, csrf: admin.csrf, body: { enabled: false },
  })
  assert.equal(disabled.status, 200)
  assert.equal((await request(server, 'GET', '/api/v1/auth/me', { cookie: again.cookie })).status, 401)
  assert.equal((await login(server, { email: user.email, password: user.password })).status, 401)
  const self = await request(server, 'PATCH', `/api/admin/v1/users/${admin.body.data.user.id}`, {
    cookie: admin.cookie, csrf: admin.csrf, body: { enabled: false },
  })
  assert.equal(self.status, 409)
})

test('登录持久限流返回 429', async () => {
  let last
  for (let index = 0; index < 11; index += 1) {
    last = await request(server, 'POST', '/api/v1/auth/login', { body: { email: 'limited@example.test', password: 'wrong-password-123456' } })
  }
  assert.equal(last.status, 429)
  assert.equal(last.body.code, 'RATE_LIMITED')
})
