import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { bootstrapAccountId, createUser, login, request, startTestServer, validTask } from './helpers.js'
import { loadConfig } from '../src/config.js'

let server, admin, accountId
before(async () => {
  server = await startTestServer()
  admin = await login(server)
  accountId = await bootstrapAccountId(server)
})
after(async () => { await server.cleanup() })

test('bootstrap 使用稳定节点、独立 repository root 与真实空聚合', async () => {
  assert.equal(server.db.prepare('SELECT id FROM nodes').get().id, 'mvp-agent')
  const account = server.db.prepare('SELECT * FROM storage_accounts').get()
  assert.equal(account.root, server.repository)
  assert.notEqual(account.root, server.source)
  assert.equal(JSON.parse(account.config_json).root, server.repository)
  const ttlMinutes = (Date.parse(server.db.prepare('SELECT expires_at,created_at FROM enrollment_tokens').get().expires_at)
    - Date.parse(server.db.prepare('SELECT expires_at,created_at FROM enrollment_tokens').get().created_at)) / 60000
  assert.equal(ttlMinutes, 15)
  const response = await request(server, 'GET', '/api/v1/workspace', { cookie: admin.cookie })
  const workspace = response.body.data
  assert.equal(workspace.profile.role, 'admin')
  assert.deepEqual(workspace.tasks, [])
  assert.deepEqual(workspace.runs, [])
  assert.deepEqual(workspace.versions, [])
  assert.deepEqual(workspace.recovery, [])
  assert.deepEqual(workspace.channels, [])
  assert.equal(workspace.accounts[0].status, '授权待核查')
  assert.equal(workspace.accounts[0].tone, 'warning')
  assert.equal(Object.values(workspace.subscriptions).filter(value => typeof value === 'boolean').every(value => value === false), true)
})

test('普通用户按 owner 过滤且可写自己的任务，其他用户资源严格隔离', async () => {
  const second = await request(server, 'POST', '/api/v1/nodes', {
    cookie: admin.cookie, csrf: admin.csrf,
    body: { id: 'node-two', name: '第二节点', sourceRoots: [server.source] },
  })
  assert.equal(second.status, 201)
  const owner = await createUser(server, admin, { email: 'owner@example.test', role: 'user', nodeIds: ['mvp-agent'], accountIds: [accountId] })
  const nobody = await createUser(server, admin, { email: 'nobody@example.test', role: 'user', nodeIds: [] })
  const session = await login(server, { email: owner.email, password: owner.password })
  const empty = await login(server, { email: nobody.email, password: nobody.password })

  const created = await request(server, 'POST', '/api/v1/backup-tasks', {
    cookie: session.cookie, csrf: session.csrf, body: validTask(server, { name: '普通用户任务', targetAccountId: accountId }), key: 'owner-create-1',
  })
  assert.equal(created.status, 201, created.text)
  assert.equal(created.body.data.task.ownerUserId, owner.id)
  const denied = await request(server, 'POST', '/api/v1/backup-tasks', {
    cookie: empty.cookie, csrf: empty.csrf, body: validTask(server, { name: '越权任务', targetAccountId: accountId }),
  })
  assert.equal(denied.status, 403)
  assert.equal(denied.body.code, 'PERMISSION_DENIED')
  const outOfScope = await request(server, 'POST', '/api/v1/backup-tasks', {
    cookie: session.cookie, csrf: session.csrf, body: validTask(server, { name: '越权节点任务', targetAccountId: accountId, nodeId: 'node-two' }),
  })
  assert.equal(outOfScope.status, 403)
  assert.equal(outOfScope.body.code, 'PERMISSION_DENIED')
  const mismatch = await request(server, 'POST', '/api/v1/backup-tasks', {
    cookie: admin.cookie, csrf: admin.csrf, body: validTask(server, { name: '管理员跨节点任务', targetAccountId: accountId, nodeId: 'node-two' }),
  })
  assert.equal(mismatch.status, 201, mismatch.text)
  assert.equal(mismatch.body.data.task.nodeId, 'node-two')
  const outside = await request(server, 'POST', '/api/v1/backup-tasks', {
    cookie: session.cookie, csrf: session.csrf, body: validTask(server, { name: '越界来源任务', targetAccountId: accountId, sourcePaths: ['/etc/passwd'] }),
  })
  assert.equal(outside.status, 403)
  assert.equal(outside.body.code, 'SOURCE_OUTSIDE_GRANT')

  const nodes = await request(server, 'GET', '/api/v1/nodes', { cookie: session.cookie })
  assert.deepEqual(nodes.body.data.items.map(node => node.id), ['mvp-agent'])
  assert.equal((await request(server, 'GET', '/api/admin/v1/users', { cookie: session.cookie })).status, 403)
  const emptyWorkspace = (await request(server, 'GET', '/api/v1/workspace', { cookie: empty.cookie })).body.data
  assert.deepEqual(emptyWorkspace.nodes, [])
  assert.deepEqual(emptyWorkspace.accounts, [])
  assert.deepEqual(emptyWorkspace.tasks, [])
  assert.match(emptyWorkspace.profile.scope, /0 个节点/)
})

test('生产模式强制 Secure Cookie 配置', () => {
  assert.throws(() => loadConfig({ NODE_ENV: 'production', COOKIE_SECURE: 'false' }), /COOKIE_SECURE/)
  assert.equal(loadConfig({ NODE_ENV: 'production' }).cookieSecure, true)
  const deprecated = loadConfig({ NODE_ENV: 'production', ADMIN_PASSWORD_ONLY: 'true', ADMIN_TOTP_SECRET: 'JBSWY3DPEHPK3PXP' })
  assert.equal(deprecated.cookieSecure, true)
  assert.equal(Object.hasOwn(deprecated, 'adminPasswordOnly'), false)
  assert.equal(Object.hasOwn(deprecated, 'adminTotpSecret'), false)
  assert.equal(loadConfig({ CONTROL_DB_PATH: ':memory:' }).dbPath, ':memory:')
})
