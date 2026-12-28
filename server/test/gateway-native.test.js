import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { loadConfig } from '../src/config.js'
import { createControlPlane } from '../src/app.js'
import { assertGatewayTransport } from '../src/services/gateway.js'

function listenUnix(server, socketPath) {
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(socketPath, resolve)
  })
}

function closeServer(server) {
  if (!server?.listening) return Promise.resolve()
  return new Promise(resolve => server.close(resolve))
}

function unixRequest(socketPath, method, route, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : JSON.stringify(body)
    const request = http.request({
      socketPath,
      path: route,
      method,
      headers: {
        host: 'nas.local',
        ...headers,
        ...(payload === undefined ? {} : {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(payload),
        }),
      },
    }, response => {
      const chunks = []
      response.on('data', chunk => chunks.push(chunk))
      response.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8')
        let data = text
        try { data = text ? JSON.parse(text) : null } catch { /* retain text */ }
        resolve({ status: response.statusCode, headers: response.headers, body: data, text })
      })
    })
    request.on('error', reject)
    if (payload !== undefined) request.write(payload)
    request.end()
  })
}

function identity(uid, name, admin = false) {
  return {
    'x-gateway-user-id': String(uid),
    'x-gateway-username': name,
    'x-gateway-admin': admin ? 'true' : 'false',
  }
}

let socketSequence = 0
function abstractSocket(prefix) {
  socketSequence += 1
  return `\0${prefix}-${process.pid}-${socketSequence}`
}

test('网关模式目录授权、跨用户隔离与撤权暂停', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'l2-gateway-'))
  const sourceA = path.join(directory, 'source-a')
  const sourceB = path.join(directory, 'source-b')
  const repository = path.join(directory, 'repository')
  fs.mkdirSync(sourceA)
  fs.mkdirSync(sourceB)
  fs.mkdirSync(repository)
  const apiSocket = abstractSocket('l2-api')
  const gatewaySocket = abstractSocket('l2-gateway')
  const token = 'gateway-test-token-1234567890'
  const state = {
    token,
    folders: { 1000: [sourceA], 1001: [sourceB] },
    acl: new Map([
      [sourceA, { readable: true, writable: false, deletable: false }],
      [sourceB, { readable: true, writable: false, deletable: false }],
    ]),
  }
  const apiServer = http.createServer(async (req, res) => {
    if (req.method !== 'POST' || req.url !== '/api/v1/trimapp' || req.headers.authorization !== `Bearer ${state.token}`) {
      res.writeHead(403, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ code: 403, msg: 'denied', data: null }))
      return
    }
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'))
    if (body.appName !== 'l2-backup-test') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ reqId: body.reqId, code: 400, msg: 'app mismatch', data: null }))
      return
    }
    let data = null
    if (body.req === 'folders.list') {
      data = { paths: state.folders[body.data?.uid] ?? [] }
    } else if (body.req === 'acl.check') {
      const paths = Array.isArray(body.data?.path) ? body.data.path : [body.data?.path]
      data = paths.filter(Boolean).map(item => ({
        path: item,
        ...(state.acl.get(item) || { readable: false, writable: false, deletable: false }),
      }))
    } else {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ reqId: body.reqId, code: 404, msg: 'unknown request', data: null }))
      return
    }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ reqId: body.reqId, code: 0, msg: '', data }))
  })
  await listenUnix(apiServer, apiSocket)
  const previousToken = process.env.L2_GATEWAY_API_TOKEN
  process.env.L2_GATEWAY_API_TOKEN = token
  const config = loadConfig({
    CONTROL_DB_PATH: path.join(directory, 'control.db'),
    BOOTSTRAP_AGENT_TOKEN: 'gateway-test-bootstrap-token-1234567890',
    BOOTSTRAP_SOURCE_ROOTS: [sourceA, sourceB].join(','),
    BOOTSTRAP_REPOSITORY_ROOT: repository,
    BOOTSTRAP_NODE_ID: 'local-agent',
    SCHEDULER_INTERVAL_MS: '3600000',
    COOKIE_SECURE: 'false',
    CONTROL_BACKUP_KEY: '11'.repeat(32),
    L2_PLUGIN_DIR: path.join(directory, 'plugins'),
    L2_GATEWAY_MODE: 'true',
    L2_GATEWAY_SOCKET: gatewaySocket,
    L2_GATEWAY_PREFIX: '/app/l2-backup',
    L2_GATEWAY_API_SOCKET: apiSocket,
    L2_GATEWAY_REFRESH_INTERVAL_MS: '3600000',
    L2_GATEWAY_APP_NAME: 'l2-backup-test',
  })
  assert.equal(config.gatewayMode, true)
  assert.throws(() => assertGatewayTransport({ socket: { remoteAddress: '127.0.0.1' } }, config), /Unix 套接字/)
  const app = await createControlPlane(config)
  await listenUnix(app.server, gatewaySocket)
  t.after(async () => {
    await app.close().catch(() => {})
    await closeServer(apiServer)
    if (previousToken === undefined) delete process.env.L2_GATEWAY_API_TOKEN
    else process.env.L2_GATEWAY_API_TOKEN = previousToken
    fs.rmSync(directory, { recursive: true, force: true })
  })

  const route = '/app/l2-backup/api/v1'
  const meA = await unixRequest(gatewaySocket, 'GET', `${route}/auth/me`, { headers: identity(1000, 'alice') })
  assert.equal(meA.status, 200)
  assert.equal(meA.body.data.user.role, 'user')
  const csrfA = meA.body.data.csrfToken
  assert.ok(csrfA)

  const noCsrf = await unixRequest(gatewaySocket, 'POST', `${route}/gateway/directories`, {
    headers: identity(1000, 'alice'), body: {},
  })
  assert.equal(noCsrf.status, 403)
  assert.equal(noCsrf.body.code, 'CSRF_INVALID')

  const dirsA = await unixRequest(gatewaySocket, 'GET', `${route}/gateway/directories?refresh=1`, {
    headers: identity(1000, 'alice'),
  })
  assert.equal(dirsA.status, 200)
  assert.deepEqual(dirsA.body.data.items.map(item => item.path), [sourceA])
  assert.ok(dirsA.body.data.localNodeId)
  assert.ok(dirsA.body.data.storageAccountId)

  const workspaceA = await unixRequest(gatewaySocket, 'GET', `${route}/workspace`, { headers: identity(1000, 'alice') })
  assert.equal(workspaceA.status, 200)
  assert.deepEqual(workspaceA.body.data.nodes.map(node => node.id), [dirsA.body.data.localNodeId])
  assert.deepEqual(workspaceA.body.data.nodes[0].roots, [sourceA])
  const accountA = workspaceA.body.data.accounts.find(item => item.id === dirsA.body.data.storageAccountId)
  assert.ok(accountA)

  const meB = await unixRequest(gatewaySocket, 'GET', `${route}/auth/me`, { headers: identity(1001, 'bob') })
  const csrfB = meB.body.data.csrfToken
  const dirsB = await unixRequest(gatewaySocket, 'GET', `${route}/gateway/directories?refresh=1`, {
    headers: identity(1001, 'bob'),
  })
  assert.deepEqual(dirsB.body.data.items.map(item => item.path), [sourceB])
  const workspaceB = await unixRequest(gatewaySocket, 'GET', `${route}/workspace`, { headers: identity(1001, 'bob') })
  assert.deepEqual(workspaceB.body.data.nodes[0].roots, [sourceB])
  assert.equal(workspaceB.body.data.tasks.length, 0)
  assert.notEqual(workspaceB.body.data.accounts[0].id, accountA.id)

  const taskBodyA = {
    name: 'A 的备份任务',
    nodeId: dirsA.body.data.localNodeId,
    sourcePaths: [sourceA],
    targetAccountId: accountA.id,
    schedule: { frequency: 'daily', time: '03:00' },
    retention: { keepLast: 2, minDays: 1, protectLatest: true },
    encrypted: true,
    verification: '强核验',
    package: '目录打包 · AES-256-GCM',
  }
  const createA = await unixRequest(gatewaySocket, 'POST', `${route}/backup-tasks`, {
    headers: { ...identity(1000, 'alice'), 'x-csrf-token': csrfA, 'idempotency-key': 'task-a-1' },
    body: taskBodyA,
  })
  assert.equal(createA.status, 201)
  const taskA = createA.body.data.task
  assert.ok(taskA.id)

  const crossSource = await unixRequest(gatewaySocket, 'POST', `${route}/backup-tasks`, {
    headers: { ...identity(1000, 'alice'), 'x-csrf-token': csrfA, 'idempotency-key': 'task-a-cross' },
    body: { ...taskBodyA, name: '越权来源', sourcePaths: [sourceB] },
  })
  assert.equal(crossSource.status, 403)
  assert.equal(crossSource.body.code, 'SOURCE_OUTSIDE_GRANT')

  const crossTask = await unixRequest(gatewaySocket, 'GET', `${route}/backup-tasks/${taskA.id}`, {
    headers: identity(1001, 'bob'),
  })
  assert.equal(crossTask.status, 404)

  // 撤权后，下一次同步必须撤销授权、暂停任务并从工作区隐藏本机节点。
  state.folders[1000] = []
  const revoked = await unixRequest(gatewaySocket, 'POST', `${route}/gateway/directories`, {
    headers: { ...identity(1000, 'alice'), 'x-csrf-token': csrfA },
    body: {},
  })
  assert.equal(revoked.status, 200)
  assert.equal(revoked.body.data.revoked, 1)
  assert.ok(revoked.body.data.pausedTaskIds.includes(taskA.id))
  const workspaceAAfter = await unixRequest(gatewaySocket, 'GET', `${route}/workspace`, { headers: identity(1000, 'alice') })
  assert.equal(workspaceAAfter.body.data.nodes.length, 0)
  const paused = workspaceAAfter.body.data.tasks.find(task => task.id === taskA.id)
  assert.equal(paused.enabled, false)
  assert.match(paused.lastResult, /授权已撤销/)
  const createAfterRevoke = await unixRequest(gatewaySocket, 'POST', `${route}/backup-tasks`, {
    headers: { ...identity(1000, 'alice'), 'x-csrf-token': csrfA, 'idempotency-key': 'task-a-after-revoke' },
    body: { ...taskBodyA, name: '撤权后任务' },
  })
  assert.ok([403, 404].includes(createAfterRevoke.status))
  const runAfterRevoke = await unixRequest(gatewaySocket, 'POST', `${route}/backup-tasks/${taskA.id}/runs`, {
    headers: { ...identity(1000, 'alice'), 'x-csrf-token': csrfA, 'idempotency-key': 'run-a-after-revoke' },
    body: {},
  })
  assert.equal(runAfterRevoke.status, 403)
  assert.ok(['PERMISSION_DENIED', 'SOURCE_GRANT_REVOKED'].includes(runAfterRevoke.body.code))
  assert.equal(csrfB.length > 0, true)
})

test('网关模式拒绝邮箱密码登录和初始化写入', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'l2-gateway-mode-'))
  const gatewaySocket = abstractSocket('l2-gateway')
  const apiSocket = abstractSocket('l2-api')
  const config = loadConfig({
    CONTROL_DB_PATH: path.join(directory, 'control.db'),
    BOOTSTRAP_AGENT_TOKEN: 'gateway-test-bootstrap-token-1234567890',
    BOOTSTRAP_SOURCE_ROOTS: directory,
    BOOTSTRAP_REPOSITORY_ROOT: path.join(directory, 'repository'),
    BOOTSTRAP_NODE_ID: 'local-agent',
    SCHEDULER_INTERVAL_MS: '3600000',
    COOKIE_SECURE: 'false',
    CONTROL_BACKUP_KEY: '22'.repeat(32),
    L2_PLUGIN_DIR: path.join(directory, 'plugins'),
    L2_GATEWAY_MODE: 'true',
    L2_GATEWAY_SOCKET: gatewaySocket,
    L2_GATEWAY_API_SOCKET: apiSocket,
  })
  const app = await createControlPlane(config)
  await listenUnix(app.server, gatewaySocket)
  t.after(async () => {
    await app.close().catch(() => {})
    fs.rmSync(directory, { recursive: true, force: true })
  })
  const setup = await unixRequest(gatewaySocket, 'GET', '/api/setup/status', {
    headers: { host: 'nas.local' },
  })
  assert.equal(setup.status, 200)
  assert.equal(setup.body.data.authMode, 'gateway')
  assert.equal(setup.body.data.needsSetup, false)
  const login = await unixRequest(gatewaySocket, 'POST', '/api/v1/auth/login', {
    body: { email: 'admin@example.test', password: 'password-123456' },
  })
  assert.equal(login.status, 403)
  assert.equal(login.body.code, 'GATEWAY_AUTH_ONLY')
  const adminMe = await unixRequest(gatewaySocket, 'GET', '/api/v1/auth/me', {
    headers: identity(2000, 'root', true),
  })
  assert.equal(adminMe.status, 200)
  assert.equal(adminMe.body.data.user.role, 'admin')
  const demoted = await unixRequest(gatewaySocket, 'GET', '/api/v1/auth/me', {
    headers: identity(2000, 'root', false),
  })
  assert.equal(demoted.status, 200)
  assert.equal(demoted.body.data.user.role, 'user')
})
