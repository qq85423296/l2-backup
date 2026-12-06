import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { fileURLToPath } from 'node:url'
import { startTestServer, request, createUser, cookieFrom, enrollAgent, login, ADMIN_PASSWORD, AGENT_TOKEN } from './helpers.js'
import { loadConfig } from '../src/config.js'
import { verifyPassword } from '../src/lib/crypto.js'
import { nowIso } from '../src/db.js'
import { createSetupService } from '../src/services/setup.js'

const index = fileURLToPath(new URL('../src/index.js', import.meta.url))
const VALID_PASSWORD = 'six666'

function completeBody(setupToken, overrides = {}) {
  return {
    setupToken,
    email: 'owner@example.test',
    name: '首次管理员',
    password: VALID_PASSWORD,
    passwordConfirm: VALID_PASSWORD,
    ...overrides,
  }
}

test('SETUP_MODE 配置解析且普通模式只暴露安全的已完成状态', async () => {
  assert.equal(loadConfig({ SETUP_MODE: 'true' }).setupMode, true)
  assert.equal(loadConfig({}).setupMode, false)
  assert.throws(() => loadConfig({ SETUP_MODE: 'invalid' }), /SETUP_MODE/)
  const server = await startTestServer()
  try {
    const status = await request(server, 'GET', '/api/setup/status')
    assert.equal(status.status, 200)
    assert.equal(status.body.data.needsSetup, false)
    assert.equal(Object.hasOwn(status.body.data, 'setupToken'), false)
    assert.deepEqual(status.body.data.checks, { database: true, storage: true, agent: false, providers: true })
    const complete = await request(server, 'POST', '/api/setup/complete', { body: completeBody('not-available') })
    assert.equal(complete.status, 404)
    assert.equal(complete.text.includes(VALID_PASSWORD), false)
  } finally { await server.cleanup() }
})

test('首次运行状态、校验失败、6 字符密码初始化、一次性令牌与密码直达登录', async () => {
  const server = await startTestServer({
    env: {
      SETUP_MODE: 'true',
      ADMIN_EMAIL: 'bootstrap-admin@example.test',
      ADMIN_PASSWORD,
    },
  })
  try {
    const before = server.db.prepare('SELECT * FROM users').get()
    const organization = server.db.prepare('SELECT * FROM organizations').get()
    assert.equal(server.db.prepare("SELECT value FROM meta WHERE key='setup_required'").get().value, '1')
    assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM nodes').get().count, 1)
    assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM storage_accounts').get().count, 0)
    assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM storage_account_nodes').get().count, 0)
    assert.equal(await verifyPassword(ADMIN_PASSWORD, before.password_hash), false)
    // bootstrap 从不生成或写入二次验证秘密。
    assert.equal(before.totp_secret, '')
    assert.equal(Object.hasOwn(server.bootstrapSecrets, 'generatedAdminPassword'), false)
    assert.equal(Object.hasOwn(server.bootstrapSecrets, 'generatedTotpSecret'), false)
    const defaultLogin = await request(server, 'POST', '/api/v1/auth/login', {
      body: { email: 'bootstrap-admin@example.test', password: ADMIN_PASSWORD },
    })
    assert.equal(defaultLogin.status, 401)

    const status = await request(server, 'GET', '/api/setup/status')
    assert.equal(status.status, 200, status.text)
    assert.equal(status.body.data.needsSetup, true)
    assert.ok(status.body.data.setupToken.length >= 40)
    assert.deepEqual(status.body.data.checks, { database: true, storage: true, agent: false, providers: true })
    for (const secret of [server.directory, server.source, server.repository, ADMIN_PASSWORD]) {
      assert.equal(status.text.includes(secret), false)
    }
    const repeated = await request(server, 'GET', '/api/setup/status')
    assert.equal(repeated.body.data.setupToken, status.body.data.setupToken)
    const crossStatus = await request(server, 'GET', '/api/setup/status', { headers: { origin: 'https://attacker.invalid' } })
    assert.equal(crossStatus.status, 403)

    const setupToken = status.body.data.setupToken
    const invalidToken = await request(server, 'POST', '/api/setup/complete', { body: completeBody('invalid-token') })
    assert.equal(invalidToken.status, 403)
    assert.equal(invalidToken.body.code, 'SETUP_TOKEN_INVALID')
    assert.equal(invalidToken.text.includes(VALID_PASSWORD), false)
    const mismatch = await request(server, 'POST', '/api/setup/complete', {
      body: completeBody(setupToken, { passwordConfirm: 'different-password-123456' }),
    })
    assert.equal(mismatch.status, 400)
    assert.equal(mismatch.body.code, 'PASSWORD_CONFIRM_MISMATCH')
    assert.equal(mismatch.text.includes(VALID_PASSWORD), false)
    const weak = await request(server, 'POST', '/api/setup/complete', {
      body: completeBody(setupToken, { password: 'short', passwordConfirm: 'short' }),
    })
    assert.equal(weak.status, 400)
    assert.equal(weak.body.code, 'WEAK_PASSWORD')
    assert.equal(weak.body.message, '密码长度必须为 6 到 1024 个字符')
    const crossComplete = await request(server, 'POST', '/api/setup/complete', {
      headers: { origin: 'https://attacker.invalid' }, body: completeBody(setupToken),
    })
    assert.equal(crossComplete.status, 403)

    server.db.prepare("UPDATE nodes SET status='在线',last_heartbeat=? WHERE id='mvp-agent'").run(nowIso())
    const online = await request(server, 'GET', '/api/setup/status')
    assert.equal(online.body.data.checks.agent, true)
    server.db.prepare("UPDATE nodes SET status='待注册',last_heartbeat=NULL WHERE id='mvp-agent'").run()
    const starting = await request(server, 'GET', '/api/setup/status')
    assert.equal(starting.body.data.checks.agent, false)

    const completed = await request(server, 'POST', '/api/setup/complete', {
      headers: { origin: server.baseUrl, 'sec-fetch-site': 'same-origin' },
      body: completeBody(setupToken),
    })
    assert.equal(completed.status, 200, completed.text)
    assert.deepEqual(completed.body.data, { completed: true, loginUrl: '/login' })
    assert.equal(Object.hasOwn(completed.body.data, 'totpSecret'), false)
    assert.equal(Object.hasOwn(completed.body.data, 'qrImageDataUri'), false)
    assert.equal(completed.text.includes(VALID_PASSWORD), false)
    assert.equal(completed.text.includes(setupToken), false)

    const after = server.db.prepare('SELECT * FROM users').get()
    assert.equal(after.id, before.id)
    assert.equal(after.organization_id, organization.id)
    assert.equal(after.email, 'owner@example.test')
    assert.equal(after.name, '首次管理员')
    assert.equal(after.totp_secret, '')
    assert.equal(await verifyPassword(VALID_PASSWORD, after.password_hash), true)
    assert.equal(server.db.prepare("SELECT value FROM meta WHERE key='setup_required'").get(), undefined)

    const finalStatus = await request(server, 'GET', '/api/setup/status')
    assert.equal(finalStatus.body.data.needsSetup, false)
    assert.equal(Object.hasOwn(finalStatus.body.data, 'setupToken'), false)
    const replay = await request(server, 'POST', '/api/setup/complete', { body: completeBody(setupToken) })
    assert.equal(replay.status, 404)
    assert.equal(replay.text.includes(VALID_PASSWORD), false)
    const session = await request(server, 'POST', '/api/v1/auth/login', {
      body: { email: 'owner@example.test', password: VALID_PASSWORD },
    })
    assert.equal(session.status, 200, session.text)
    // 登录直接签发会话：无 ticket/mfaRequired，用户对象也不暴露二次验证字段。
    assert.equal(Object.hasOwn(session.body.data, 'ticket'), false)
    assert.equal(Object.hasOwn(session.body.data, 'mfaRequired'), false)
    assert.equal(session.body.data.user.email, 'owner@example.test')
    assert.equal(Object.hasOwn(session.body.data.user, 'mfaEnabled'), false)
    assert.ok(session.body.data.csrfToken)
    const cookie = session.headers.get('set-cookie')?.split(';')[0]
    assert.ok(cookie)
    const me = await request(server, 'GET', '/api/v1/auth/me', { cookie })
    assert.equal(me.status, 200, me.text)
    assert.equal(Object.hasOwn(me.body.data.user, 'mfaEnabled'), false)
  } finally { await server.cleanup() }
})

test('SETUP_MODE 默认节点仅供内部 Agent 使用且首次登录没有默认资源', async () => {
  const server = await startTestServer({ env: { SETUP_MODE: 'true' } })
  try {
    const internalNodeId = server.db.prepare("SELECT value FROM meta WHERE key='internal_node_id'").get().value
    assert.equal(internalNodeId, 'mvp-agent')
    assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM nodes').get().count, 1)
    assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM storage_accounts').get().count, 0)
    assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM storage_account_nodes').get().count, 0)

    fs.rmSync(server.repository, { recursive: true })
    let status = await request(server, 'GET', '/api/setup/status')
    assert.equal(status.body.data.checks.storage, false, 'repositoryRoot 不存在时存储检查必须失败，即使没有默认账号')
    fs.mkdirSync(server.repository)
    status = await request(server, 'GET', '/api/setup/status')
    assert.equal(status.body.data.checks.storage, true)
    assert.equal(status.body.data.checks.agent, false)

    const agentToken = await enrollAgent(server, internalNodeId, AGENT_TOKEN)
    const heartbeatBody = {
      nodeId: internalNodeId, protocolVersion: '1.0', agentVersion: '1.0.0',
      provider: { type: 'local-fs', status: '可用' }, configVersion: 0, appliedVersion: 0,
    }
    const heartbeat = await request(server, 'POST', '/api/agent/v1/heartbeat', { token: agentToken, body: heartbeatBody })
    assert.equal(heartbeat.status, 200, heartbeat.text)
    status = await request(server, 'GET', '/api/setup/status')
    assert.equal(status.body.data.checks.agent, true, '内部节点心跳必须满足 agentReady')

    const completed = await request(server, 'POST', '/api/setup/complete', { body: completeBody(status.body.data.setupToken) })
    assert.equal(completed.status, 200, completed.text)
    const adminLogin = await request(server, 'POST', '/api/v1/auth/login', {
      body: { email: 'owner@example.test', password: VALID_PASSWORD },
    })
    assert.equal(adminLogin.status, 200, adminLogin.text)
    assert.deepEqual(adminLogin.body.data.user.nodeIds, [])
    const admin = { cookie: cookieFrom(adminLogin), csrf: adminLogin.body.data.csrfToken }

    const adminWorkspace = await request(server, 'GET', '/api/v1/workspace', { cookie: admin.cookie })
    assert.equal(adminWorkspace.status, 200, adminWorkspace.text)
    assert.deepEqual(adminWorkspace.body.data.nodes, [])
    assert.deepEqual(adminWorkspace.body.data.accounts, [])
    assert.deepEqual((await request(server, 'GET', '/api/v1/nodes', { cookie: admin.cookie })).body.data.items, [])
    assert.deepEqual((await request(server, 'GET', '/api/v1/storage-accounts', { cookie: admin.cookie })).body.data.items, [])
    assert.deepEqual((await request(server, 'GET', '/api/admin/v1/nodes', { cookie: admin.cookie })).body.data.items, [])
    assert.deepEqual((await request(server, 'GET', '/api/admin/v1/storage-accounts', { cookie: admin.cookie })).body.data.items, [])
    const overview = await request(server, 'GET', '/api/admin/v1/overview', { cookie: admin.cookie })
    assert.deepEqual(overview.body.data.nodeHealth, [])
    assert.equal(overview.body.data.metrics.find(metric => metric.label === '节点在线').value, '0 / 0')
    const upgrades = await request(server, 'GET', '/api/admin/v1/upgrades', { cookie: admin.cookie })
    assert.equal(upgrades.body.data.releases.some(release => release.id === `agent-${internalNodeId}`), false)

    const user = await createUser(server, admin, {
      email: 'fresh-user@example.test', role: 'viewer', nodeIds: [], accountIds: [],
    })
    assert.deepEqual(user.nodeIds, [])
    const userSession = await login(server, { email: user.email, password: user.password })
    assert.equal(userSession.status, 200, userSession.text)
    assert.deepEqual(userSession.body.data.user.nodeIds, [])
    const me = await request(server, 'GET', '/api/v1/auth/me', { cookie: userSession.cookie })
    assert.deepEqual(me.body.data.user.nodeIds, [])
    const userWorkspace = await request(server, 'GET', '/api/v1/workspace', { cookie: userSession.cookie })
    assert.deepEqual(userWorkspace.body.data.nodes, [])
    assert.deepEqual(userWorkspace.body.data.accounts, [])
    const users = await request(server, 'GET', '/api/admin/v1/users', { cookie: admin.cookie })
    assert.equal(users.body.data.items.every(item => !item.nodeIds.includes(internalNodeId)), true)
    assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM user_node_grants WHERE node_id=?').get(internalNodeId).count, 0)

    const afterSetupHeartbeat = await request(server, 'POST', '/api/agent/v1/heartbeat', { token: agentToken, body: heartbeatBody })
    assert.equal(afterSetupHeartbeat.status, 200, afterSetupHeartbeat.text)
    assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM storage_accounts').get().count, 0)
  } finally { await server.cleanup() }
})

test('初始化服务不生成 TOTP 或二维码且 Agent 未上线也可完成', async () => {
  const server = await startTestServer({ env: { SETUP_MODE: 'true' } })
  try {
    const setup = createSetupService(server.db, server.config)
    const { setupToken, checks } = setup.status()
    assert.equal(checks.agent, false)
    const result = await setup.complete(completeBody(setupToken))
    assert.deepEqual(result, { completed: true, loginUrl: '/login' })
    assert.equal(server.db.prepare("SELECT totp_secret FROM users WHERE email='owner@example.test'").get().totp_secret, '')
  } finally { await server.cleanup() }
})

test('初始化完成接口按客户端限流', async () => {
  const server = await startTestServer({ env: { SETUP_MODE: 'true' } })
  try {
    let last
    for (let count = 0; count < 11; count += 1) {
      last = await request(server, 'POST', '/api/setup/complete', { body: completeBody('invalid-token') })
    }
    assert.equal(last.status, 429)
    assert.equal(last.body.code, 'RATE_LIMITED')
    assert.equal(last.text.includes(VALID_PASSWORD), false)
  } finally { await server.cleanup() }
})

test('SETUP_MODE 启动不要求预置管理员秘密且日志不回显初始化凭据', async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'setup-index-test-'))
  const source = path.join(directory, 'source')
  const repository = path.join(directory, 'repository')
  fs.mkdirSync(source)
  fs.mkdirSync(repository)
  const child = spawn(process.execPath, [index], {
    env: {
      ...process.env,
      NODE_ENV: 'pilot',
      SETUP_MODE: 'true',
      ADMIN_PASSWORD: '',
      BOOTSTRAP_AGENT_TOKEN: '',
      CONTROL_DB_PATH: path.join(directory, 'control.db'),
      CONTROL_BACKUP_KEY: '11'.repeat(32),
      BOOTSTRAP_SOURCE_ROOTS: source,
      BOOTSTRAP_REPOSITORY_ROOT: repository,
      HOST: '127.0.0.1',
      PORT: '0',
      COOKIE_SECURE: 'false',
      SCHEDULER_INTERVAL_MS: '3600000',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let output = ''
  child.stdout.on('data', chunk => { output += chunk })
  child.stderr.on('data', chunk => { output += chunk })
  try {
    const port = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`setup server startup timed out: ${output}`)), 15000)
      const inspect = () => {
        const match = /控制面已监听 http:\/\/127\.0\.0\.1:(\d+)/.exec(output)
        if (match) {
          clearTimeout(timer)
          resolve(Number(match[1]))
        }
      }
      child.stderr.on('data', inspect)
      child.once('error', error => { clearTimeout(timer); reject(error) })
      child.once('exit', code => {
        if (!/控制面已监听/.test(output)) {
          clearTimeout(timer)
          reject(new Error(`setup server exited ${code}: ${output}`))
        }
      })
      inspect()
    })
    const server = { baseUrl: `http://127.0.0.1:${port}` }
    const status = await request(server, 'GET', '/api/setup/status')
    assert.equal(status.status, 200, status.text)
    const completed = await request(server, 'POST', '/api/setup/complete', {
      body: completeBody(status.body.data.setupToken),
    })
    assert.equal(completed.status, 200, completed.text)
    assert.equal(output.includes('缺少环境变量'), false)
    assert.equal(output.includes(status.body.data.setupToken), false)
    assert.equal(output.includes(VALID_PASSWORD), false)
    assert.equal(output.includes('generatedAdminPassword'), false)
    assert.equal(output.includes('generatedTotpSecret'), false)
  } finally {
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGTERM')
      await once(child, 'exit')
    }
    fs.rmSync(directory, { recursive: true, force: true })
  }
})
