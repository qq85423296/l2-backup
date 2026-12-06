import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { bootstrapAccountId, createUser, login, request, startTestServer } from './helpers.js'
import { createUser as createUserService } from '../src/services/admin.js'
import {
  ensureUserResourcesSchema,
  userCreateNode,
  userDiagnoseNode,
  userReauthAccount,
  userRotateEnrollment,
  userTestAccount,
} from '../src/services/user-resources.js'

let server, admin, adminAuth, accountId

function authFor(user) { return { user } }
function errorCode(error) { return `${error.status}:${error.code}` }

before(async () => {
  server = await startTestServer()
  admin = await login(server)
  assert.equal(admin.status, 200, admin.text)
  adminAuth = authFor(admin.body.data.user)
  accountId = await bootstrapAccountId(server)
})
after(async () => { await server.cleanup() })

test('schema hook is idempotent and node creation grants only the creator the new node', async () => {
  const before = server.db.prepare("SELECT COUNT(*) AS count FROM sqlite_master WHERE type='table'").get().count
  const version = server.db.prepare('PRAGMA user_version').get().user_version
  ensureUserResourcesSchema(server.db)
  ensureUserResourcesSchema(server.db)
  assert.equal(server.db.prepare("SELECT COUNT(*) AS count FROM sqlite_master WHERE type='table'").get().count, before)
  assert.equal(server.db.prepare('PRAGMA user_version').get().user_version, version)

  const operator = await createUser(server, admin, {
    email: 'user-node-admin@example.test', role: 'operator', roleIds: ['role-org-admin'], nodeIds: ['mvp-agent'], accountIds: [accountId],
  })
  const auth = authFor(operator)
  const created = userCreateNode(server.db, auth, { name: '用户预审批节点', host: '127.0.0.1', sourceRoots: [server.source] }, 'req-user-node-create')
  assert.ok(created.enrollmentToken)
  assert.equal(created.expiresInSeconds, 900)
  assert.equal(created.node.ownerUserId, operator.id)
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM user_node_grants WHERE user_id=? AND node_id=?').get(operator.id, created.node.id).count, 0)
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM access_group_members WHERE user_id=?').get(operator.id).count, 0)
  assert.equal(server.db.prepare('SELECT owner_user_id FROM nodes WHERE id=?').get(created.node.id).owner_user_id, operator.id)

  const rotated = userRotateEnrollment(server.db, auth, created.node.id, 'req-user-node-rotate')
  assert.equal(rotated.nodeId, created.node.id)
  assert.ok(rotated.enrollmentToken)
  assert.notEqual(rotated.enrollmentToken, created.enrollmentToken)
  const diagnostics = userDiagnoseNode(server.db, auth, created.node.id)
  assert.ok(diagnostics.checks.some(check => check.check === '最近心跳'))
})

test('ordinary operator can create and rotate a self-owned node without node.approve', async () => {
  const operator = await createUser(server, admin, {
    email: 'node-self-service@example.test', role: 'operator', roleIds: ['role-backup-operator'], nodeIds: [], accountIds: [],
  })
  const auth = authFor(operator)
  const created = userCreateNode(server.db, auth, { name: '操作员自有节点', sourceRoots: [server.source] }, 'req-operator-create')
  assert.equal(created.node.name, '操作员自有节点')
  assert.equal(created.node.ownerUserId, auth.user.id)
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM user_node_grants WHERE user_id=? AND node_id=?').get(auth.user.id, created.node.id).count, 0)
  const rotated = userRotateEnrollment(server.db, auth, created.node.id, 'req-operator-rotate')
  assert.ok(rotated.enrollmentToken)
})

test('normal user needs only a password and can create self-owned nodes', async () => {
  const created = await createUserService(server.db, adminAuth, {
    email: 'normal-user@example.test', name: '普通用户', role: 'user', password: 'abc123',
  }, 'req-normal-user-create')
  assert.equal(created.user.role, 'user')
  // 用户对象不再暴露二次验证字段。
  assert.equal(Object.hasOwn(created.user, 'mfaEnabled'), false)
  const auth = authFor(created.user)
  const node = userCreateNode(server.db, auth, { name: '普通用户节点', sourceRoots: [server.source] }, 'req-normal-user-node')
  assert.ok(node.enrollmentToken)
  const response = await request(server, 'POST', '/api/v1/auth/login', {
    body: { email: 'normal-user@example.test', password: 'abc123' },
  })
  assert.equal(response.status, 200, response.text)
  // 登录直接签发会话：不返回 ticket 或 mfaRequired。
  assert.equal(Object.hasOwn(response.body.data, 'ticket'), false)
  assert.equal(Object.hasOwn(response.body.data, 'mfaRequired'), false)
})

test('normal user manages only owned nodes/accounts and has no read-only role restriction', async () => {
  const owner = await createUser(server, admin, {
    email: 'user-resource-owner@example.test', role: 'user', nodeIds: ['mvp-agent'], accountIds: [accountId],
  })
  const auth = authFor(owner)
  const created = userCreateNode(server.db, auth, { name: '普通用户自管节点', sourceRoots: [server.source] }, 'req-owner-create')
  assert.equal(created.node.ownerUserId, owner.id)
  assert.ok(userRotateEnrollment(server.db, auth, created.node.id, 'req-owner-rotate').enrollmentToken)
  assert.equal(userReauthAccount(server.db, auth, accountId, { rootRef: server.repository, nodeIds: ['mvp-agent'] }, 'req-owner-reauth').mode, 'metadata-update')

  assert.ok(userDiagnoseNode(server.db, auth, 'mvp-agent').ranAt)
  const tested = userTestAccount(server.db, auth, accountId)
  assert.equal(tested.ok, true)

  const other = userCreateNode(server.db, adminAuth, { name: '普通用户范围外节点', sourceRoots: [server.source] }, 'req-owner-other-node')
  assert.throws(() => userDiagnoseNode(server.db, auth, other.node.id), error => errorCode(error) === '404:NODE_NOT_FOUND')
  assert.throws(() => userRotateEnrollment(server.db, auth, other.node.id, 'req-owner-other-rotate'), error => errorCode(error) === '404:NODE_NOT_FOUND')
})

test('account scope and caller node scope survive delegated reauth', async () => {
  const operator = await createUser(server, admin, {
    email: 'user-storage-admin@example.test', role: 'operator', roleIds: ['role-org-admin'], nodeIds: ['mvp-agent'], accountIds: [accountId],
  })
  const auth = authFor(operator)
  assert.equal(userTestAccount(server.db, auth, accountId).ok, true)

  const outsideAccount = await request(server, 'POST', '/api/admin/v1/storage-accounts', {
    cookie: admin.cookie, csrf: admin.csrf,
    body: { name: '用户范围外账号', provider: 'local-fs', rootRef: server.repository, nodeIds: ['mvp-agent'] },
  })
  assert.equal(outsideAccount.status, 201, outsideAccount.text)
  const outsideId = outsideAccount.body.data.account.id
  assert.throws(() => userTestAccount(server.db, auth, outsideId), error => errorCode(error) === '404:ACCOUNT_NOT_FOUND')
  assert.throws(() => userReauthAccount(server.db, auth, outsideId, { rootRef: server.repository }, 'req-outside-account'), error => errorCode(error) === '404:ACCOUNT_NOT_FOUND')

  const outsideNode = userCreateNode(server.db, adminAuth, { name: '存储更新范围外节点', sourceRoots: [server.source] }, 'req-outside-storage-node')
  const before = server.db.prepare('SELECT root FROM storage_accounts WHERE id=?').get(accountId).root
  assert.throws(
    () => userReauthAccount(server.db, auth, accountId, { rootRef: server.repository, nodeIds: ['mvp-agent', outsideNode.node.id] }, 'req-outside-node'),
    error => errorCode(error) === '404:NODE_NOT_FOUND',
  )
  assert.equal(server.db.prepare('SELECT root FROM storage_accounts WHERE id=?').get(accountId).root, before)
  assert.deepEqual(server.db.prepare('SELECT node_id FROM storage_account_nodes WHERE account_id=?').all(accountId).map(row => row.node_id), ['mvp-agent'])
})

test('local-fs reauth is add-only, preserves hidden bindings and cannot change owner group', async () => {
  const second = userCreateNode(server.db, adminAuth, { name: '已授权但未绑定节点', sourceRoots: [server.source] }, 'req-second-visible-node')
  const operator = await createUser(server, admin, {
    email: 'user-storage-boundary@example.test', role: 'operator', roleIds: ['role-org-admin'], nodeIds: ['mvp-agent', second.node.id], accountIds: [accountId],
  })
  const auth = authFor(operator)
  assert.throws(
    () => userReauthAccount(server.db, auth, accountId, { nodeIds: ['mvp-agent'], ownerGroup: '未授权用户组' }, 'req-expand-group'),
    error => errorCode(error) === '403:ACCOUNT_SCOPE_CHANGE_FORBIDDEN',
  )
  const originalConfig = JSON.parse(server.db.prepare('SELECT config_json FROM storage_accounts WHERE id=?').get(accountId).config_json)
  const expanded = userReauthAccount(server.db, auth, accountId, { rootRef: server.repository, nodeIds: ['mvp-agent', second.node.id] }, 'req-expand-account')
  assert.equal(expanded.mode, 'metadata-update')
  assert.deepEqual(expanded.account.nodes, ['mvp-agent', second.node.id].sort())
  const retained = userReauthAccount(server.db, auth, accountId, { rootRef: server.repository, nodeIds: ['mvp-agent'] }, 'req-add-only-retain')
  assert.deepEqual(retained.account.nodes, ['mvp-agent', second.node.id].sort(), '省略既有节点也不能删除绑定')
  assert.deepEqual(JSON.parse(server.db.prepare('SELECT config_json FROM storage_accounts WHERE id=?').get(accountId).config_json), {
    ownerGroup: originalConfig.ownerGroup || '',
    authMethod: originalConfig.authMethod || '本地路径配置',
  })

  // A shared account may have bindings outside the caller's scope. They must
  // not leak through the administrator DTO returned by a user mutation.
  server.db.prepare('INSERT OR IGNORE INTO storage_account_nodes(account_id,node_id) VALUES(?,?)').run(accountId, second.node.id)
  const otherOperator = await createUser(server, admin, {
    email: 'user-storage-redaction@example.test', role: 'operator', roleIds: ['role-org-admin'], nodeIds: ['mvp-agent'], accountIds: [accountId],
  })
  const redacted = userReauthAccount(server.db, authFor(otherOperator), accountId, { rootRef: server.repository }, 'req-redact-shared-account')
  assert.deepEqual(redacted.account.nodes, ['mvp-agent'])
  assert.deepEqual(server.db.prepare('SELECT node_id FROM storage_account_nodes WHERE account_id=? ORDER BY node_id').all(accountId).map(row => row.node_id), ['mvp-agent', second.node.id].sort())
})

test('storage test and reauth both require explicit account ownership', async () => {
  const owner = await createUser(server, admin, {
    email: 'user-storage-owner@example.test', role: 'user', nodeIds: ['mvp-agent'], accountIds: [accountId],
  })
  assert.equal(userTestAccount(server.db, authFor(owner), accountId).ok, true)
  assert.equal(userReauthAccount(server.db, authFor(owner), accountId, { nodeIds: ['mvp-agent'] }, 'req-owner-storage-allowed').mode, 'metadata-update')
  const outsider = await createUser(server, admin, {
    email: 'user-storage-outsider@example.test', role: 'user', nodeIds: ['mvp-agent'], accountIds: [],
  })
  assert.throws(() => userTestAccount(server.db, authFor(outsider), accountId), error => errorCode(error) === '404:ACCOUNT_NOT_FOUND')
  assert.throws(() => userReauthAccount(server.db, authFor(outsider), accountId, { nodeIds: ['mvp-agent'] }, 'req-outsider-storage-denied'), error => errorCode(error) === '404:ACCOUNT_NOT_FOUND')
})

test('revoked accounts reject both test and reauth before provider/filesystem work', async () => {
  const created = await request(server, 'POST', '/api/admin/v1/storage-accounts', {
    cookie: admin.cookie, csrf: admin.csrf,
    body: { name: '用户吊销检查账号', provider: 'local-fs', rootRef: server.repository, nodeIds: ['mvp-agent'] },
  })
  assert.equal(created.status, 201, created.text)
  const revokedId = created.body.data.account.id
  const operator = await createUser(server, admin, {
    email: 'user-revoked-storage@example.test', role: 'operator', roleIds: ['role-org-admin'], nodeIds: ['mvp-agent'], accountIds: [revokedId],
  })
  const revoked = await request(server, 'POST', `/api/admin/v1/storage-accounts/${revokedId}/revoke`, {
    cookie: admin.cookie, csrf: admin.csrf, body: { revokeProvider: false, acknowledged: true },
  })
  assert.equal(revoked.status, 200, revoked.text)
  assert.throws(() => userTestAccount(server.db, authFor(operator), revokedId), error => errorCode(error) === '409:ACCOUNT_REVOKED')
  assert.throws(() => userReauthAccount(server.db, authFor(operator), revokedId, { rootRef: server.repository }, 'req-revoked-reauth'), error => errorCode(error) === '409:ACCOUNT_REVOKED')
  const outsider = await createUser(server, admin, {
    email: 'user-revoked-outsider@example.test', role: 'operator', roleIds: ['role-org-admin'], nodeIds: ['mvp-agent'], accountIds: [],
  })
  assert.throws(() => userTestAccount(server.db, authFor(outsider), revokedId), error => errorCode(error) === '404:ACCOUNT_NOT_FOUND')
  assert.throws(() => userReauthAccount(server.db, authFor(outsider), revokedId, {}, 'req-revoked-outsider'), error => errorCode(error) === '404:ACCOUNT_NOT_FOUND')
})
