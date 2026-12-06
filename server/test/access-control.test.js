import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { bootstrapAccountId, createUser, login, request, startTestServer, validTask } from './helpers.js'
import { hasPermission } from '../src/services/access-control.js'
import { canAccessNode } from '../src/policy.js'

let server, admin, accountId

before(async () => {
  server = await startTestServer()
  admin = await login(server)
  accountId = await bootstrapAccountId(server)
})
after(async () => { await server.cleanup() })

test('旧角色、用户组与授权矩阵管理接口全部移除', async () => {
  for (const [method, route, body] of [
    ['GET', '/api/admin/v1/access', undefined],
    ['GET', '/api/admin/v1/access-groups', undefined],
    ['POST', '/api/admin/v1/access-groups', { name: '不应创建', roleIds: ['role-backup-operator'] }],
    ['PATCH', '/api/admin/v1/access-roles/role-platform-admin', { permissions: ['user.manage'] }],
  ]) {
    const response = await request(server, method, route, { cookie: admin.cookie, csrf: admin.csrf, body })
    assert.equal(response.status, 404, `${method} ${route}: ${response.text}`)
    assert.equal(response.body.code, 'NOT_FOUND')
  }
  assert.equal(server.db.prepare("SELECT COUNT(*) AS count FROM access_groups WHERE name='不应创建'").get().count, 0)
  assert.equal(canAccessNode(server.db, { user: admin.body.data.user }, 'missing-node'), false)
  const missing = await request(server, 'DELETE', '/api/v1/nodes/missing-node', { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  assert.equal(missing.status, 404)
  assert.equal(missing.body.code, 'NODE_NOT_FOUND')
})

test('用户 API 仅接受 admin/user，并拒绝旧角色和范围字段', async () => {
  for (const body of [
    { email: 'legacy-operator@example.test', password: 'password-123', role: 'operator' },
    { email: 'legacy-viewer@example.test', password: 'password-123', role: 'viewer' },
    { email: 'legacy-role-ids@example.test', password: 'password-123', role: 'user', roleIds: ['role-backup-operator'] },
    { email: 'legacy-groups@example.test', password: 'password-123', role: 'user', groupIds: [] },
    { email: 'legacy-grants@example.test', password: 'password-123', role: 'user', nodeIds: ['mvp-agent'] },
  ]) {
    const response = await request(server, 'POST', '/api/admin/v1/users', { cookie: admin.cookie, csrf: admin.csrf, body })
    assert.equal(response.status, 400, response.text)
    assert.ok(['ROLE_INVALID', 'LEGACY_ACCESS_REMOVED'].includes(response.body.code))
  }
  const user = await createUser(server, admin, { email: 'ordinary@example.test', role: 'user', nodeIds: [], accountIds: [] })
  assert.equal(user.role, 'user')
  assert.equal(user.isAdmin, false)
  assert.equal(Object.hasOwn(user, 'mfa'), false)
  const listed = await request(server, 'GET', '/api/admin/v1/users', { cookie: admin.cookie })
  const item = listed.body.data.items.find(row => row.id === user.id)
  assert.equal(item.email, user.email)
  assert.equal(item.isAdmin, false)
  assert.equal(Object.hasOwn(item, 'lastLoginAt'), true)
})

test('普通用户按明确资源归属读写，不再具有只读角色或组继承', async () => {
  const owner = await createUser(server, admin, { email: 'owner@example.test', role: 'user', nodeIds: ['mvp-agent'], accountIds: [accountId] })
  const outsider = await createUser(server, admin, { email: 'outsider@example.test', role: 'user', nodeIds: [], accountIds: [] })
  const ownerSession = await login(server, { email: owner.email, password: owner.password })
  const outsiderSession = await login(server, { email: outsider.email, password: outsider.password })
  assert.equal(ownerSession.status, 200, ownerSession.text)
  const workspace = await request(server, 'GET', '/api/v1/workspace', { cookie: ownerSession.cookie })
  assert.deepEqual(workspace.body.data.nodes.map(node => node.id), ['mvp-agent'])
  assert.deepEqual(workspace.body.data.accounts.map(account => account.id), [accountId])
  assert.equal(workspace.body.data.profile.scope, '我的资源 · 1 个节点')
  const empty = await request(server, 'GET', '/api/v1/workspace', { cookie: outsiderSession.cookie })
  assert.deepEqual(empty.body.data.nodes, [])
  assert.deepEqual(empty.body.data.accounts, [])
  const created = await request(server, 'POST', '/api/v1/backup-tasks', {
    cookie: ownerSession.cookie, csrf: ownerSession.csrf,
    body: validTask(server, { name: '归属用户任务', targetAccountId: accountId }), key: 'owner-task-create',
  })
  assert.equal(created.status, 201, created.text)
  assert.equal(created.body.data.task.ownerUserId, owner.id)
  const taskId = created.body.data.task.id
  assert.equal(hasPermission(server.db, { user: { id: owner.id, role: 'user', organizationId: owner.organizationId } }, 'task.manage', { nodeId: 'mvp-agent', accountId }), true)
  assert.equal(hasPermission(server.db, { user: { id: outsider.id, role: 'user', organizationId: outsider.organizationId } }, 'task.manage', { nodeId: 'mvp-agent', accountId }), false)
  for (const [session, method, route, body] of [
    [outsiderSession, 'GET', `/api/v1/backup-tasks/${taskId}`, undefined],
    [outsiderSession, 'DELETE', `/api/v1/backup-tasks/${taskId}`, {}],
    [ownerSession, 'GET', '/api/admin/v1/users', undefined],
    [ownerSession, 'GET', '/api/admin/v1/audit', undefined],
  ]) {
    const response = await request(server, method, route, { cookie: session.cookie, csrf: session.csrf, body })
    assert.ok([403, 404].includes(response.status), `${method} ${route}: ${response.text}`)
  }
})

test('普通用户可创建和编辑自己的节点，但不能修改他人节点', async () => {
  const user = await createUser(server, admin, { email: 'node-owner@example.test', role: 'user', nodeIds: [], accountIds: [] })
  const session = await login(server, { email: user.email, password: user.password })
  const created = await request(server, 'POST', '/api/v1/nodes', {
    cookie: session.cookie, csrf: session.csrf, body: { id: 'owned-node', name: '我的节点', sourceRoots: [server.source] },
  })
  assert.equal(created.status, 201, created.text)
  assert.equal(created.body.data.node.ownerUserId, user.id)
  const patched = await request(server, 'PATCH', '/api/v1/nodes/owned-node', {
    cookie: session.cookie, csrf: session.csrf, body: { name: '我的节点新名称', host: '机架 A' },
  })
  assert.equal(patched.status, 200, patched.text)
  assert.equal(patched.body.data.node.name, '我的节点新名称')
  assert.equal(patched.body.data.node.hostNote, '机架 A')
  const denied = await request(server, 'PATCH', '/api/v1/nodes/mvp-agent', {
    cookie: session.cookie, csrf: session.csrf, body: { name: '不能改名' },
  })
  assert.equal(denied.status, 404)
})

test('最后管理员、自我删除、改密撤会话保持严格', async () => {
  const adminId = admin.body.data.user.id
  const selfDemote = await request(server, 'PATCH', `/api/admin/v1/users/${adminId}`, { cookie: admin.cookie, csrf: admin.csrf, body: { role: 'user' } })
  assert.equal(selfDemote.status, 409)
  assert.equal(selfDemote.body.code, 'SELF_ESCALATION_FORBIDDEN')
  const selfDelete = await request(server, 'DELETE', `/api/admin/v1/users/${adminId}`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  assert.equal(selfDelete.status, 409)
  const user = await createUser(server, admin, { email: 'security-user@example.test', role: 'user', nodeIds: [] })
  const session = await login(server, { email: user.email, password: user.password })
  const renamed = await request(server, 'PATCH', `/api/admin/v1/users/${user.id}`, { cookie: admin.cookie, csrf: admin.csrf, body: { name: '仅修改名称' } })
  assert.equal(renamed.body.data.sessionsRevoked, false)
  const changed = await request(server, 'PATCH', `/api/admin/v1/users/${user.id}`, { cookie: admin.cookie, csrf: admin.csrf, body: { password: 'rotated-password-456' } })
  assert.equal(changed.body.data.sessionsRevoked, true)
  assert.equal((await request(server, 'GET', '/api/v1/auth/me', { cookie: session.cookie })).status, 401)
  assert.equal((await login(server, { email: user.email, password: 'rotated-password-456' })).status, 200)
  const removed = await request(server, 'DELETE', `/api/admin/v1/users/${user.id}`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  assert.equal(removed.status, 200)
})
