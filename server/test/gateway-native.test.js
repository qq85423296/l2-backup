import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { loadConfig } from '../src/config.js'
import { createControlPlane } from '../src/app.js'
import { assertGatewayTransport, parseGatewayIdentity } from '../src/services/gateway.js'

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

test('网关模式两名普通用户个人与共享目录的授权过滤、幂等刷新和单向撤权隔离', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'l2-gateway-shared-'))
  const personalDirA = path.join(directory, 'personal-a')
  const personalDirB = path.join(directory, 'personal-b')
  const sharedDir = path.join(directory, 'shared')
  const deniedDir = path.join(directory, 'denied')
  const repository = path.join(directory, 'repository')
  for (const item of [personalDirA, personalDirB, sharedDir, deniedDir, repository]) fs.mkdirSync(item)
  const apiSocket = abstractSocket('l2-shared-api')
  const gatewaySocket = abstractSocket('l2-shared-gateway')
  const token = 'gateway-shared-test-token-1234567890'
  const state = {
    token,
    folders: {
      1000: [personalDirA, sharedDir, deniedDir, sharedDir, `${sharedDir}/../outside`],
      1001: [personalDirB, sharedDir, deniedDir],
    },
    acl: new Map([
      [personalDirA, { readable: true, writable: false, deletable: false }],
      [personalDirB, { readable: true, writable: false, deletable: false }],
      [sharedDir, { readable: true, writable: true, deletable: false }],
      [deniedDir, { readable: false, writable: true, deletable: true }],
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
    BOOTSTRAP_AGENT_TOKEN: 'gateway-shared-bootstrap-token-1234567890',
    BOOTSTRAP_SOURCE_ROOTS: [personalDirA, personalDirB, sharedDir, deniedDir].join(','),
    BOOTSTRAP_REPOSITORY_ROOT: repository,
    BOOTSTRAP_NODE_ID: 'local-agent',
    SCHEDULER_INTERVAL_MS: '3600000',
    COOKIE_SECURE: 'false',
    CONTROL_BACKUP_KEY: '33'.repeat(32),
    L2_PLUGIN_DIR: path.join(directory, 'plugins'),
    L2_GATEWAY_MODE: 'true',
    L2_GATEWAY_SOCKET: gatewaySocket,
    L2_GATEWAY_PREFIX: '/app/l2-backup',
    L2_GATEWAY_API_SOCKET: apiSocket,
    L2_GATEWAY_REFRESH_INTERVAL_MS: '3600000',
    L2_GATEWAY_APP_NAME: 'l2-backup-test',
  })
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
  const identityA = identity(1000, 'alice')
  const identityB = identity(1001, 'bob')
  const meA = await unixRequest(gatewaySocket, 'GET', `${route}/auth/me`, { headers: identityA })
  const meB = await unixRequest(gatewaySocket, 'GET', `${route}/auth/me`, { headers: identityB })
  assert.equal(meA.status, 200)
  assert.equal(meB.status, 200)
  assert.equal(meA.body.data.user.role, 'user')
  assert.equal(meB.body.data.user.role, 'user')
  const csrfA = meA.body.data.csrfToken
  const csrfB = meB.body.data.csrfToken
  assert.ok(csrfA)
  assert.ok(csrfB)
  assert.notEqual(meA.body.data.user.id, meB.body.data.user.id)

  const expectedA = [personalDirA, sharedDir].sort()
  const expectedB = [personalDirB, sharedDir].sort()
  const dirsA = await unixRequest(gatewaySocket, 'GET', `${route}/gateway/directories?refresh=1`, { headers: identityA })
  const dirsB = await unixRequest(gatewaySocket, 'GET', `${route}/gateway/directories?refresh=1`, { headers: identityB })
  assert.equal(dirsA.status, 200)
  assert.equal(dirsB.status, 200)
  assert.deepEqual(dirsA.body.data.items.map(item => item.path).sort(), expectedA)
  assert.deepEqual(dirsB.body.data.items.map(item => item.path).sort(), expectedB)
  assert.equal(dirsA.body.data.revoked, 0)
  assert.equal(dirsB.body.data.revoked, 0)
  assert.deepEqual(dirsA.body.data.pausedTaskIds, [])
  assert.deepEqual(dirsB.body.data.pausedTaskIds, [])
  assert.deepEqual(dirsA.body.data.items.find(item => item.path === sharedDir), {
    path: sharedDir, readable: true, writable: true, deletable: false,
  })
  assert.deepEqual(dirsB.body.data.items.find(item => item.path === sharedDir), {
    path: sharedDir, readable: true, writable: true, deletable: false,
  })
  assert.equal(dirsA.body.data.items.some(item => item.path === deniedDir), false)
  assert.equal(dirsB.body.data.items.some(item => item.path === deniedDir), false)
  assert.ok(dirsA.body.data.localNodeId)
  assert.equal(dirsA.body.data.localNodeId, dirsB.body.data.localNodeId)
  assert.ok(dirsA.body.data.storageAccountId)
  assert.ok(dirsB.body.data.storageAccountId)
  assert.notEqual(dirsA.body.data.storageAccountId, dirsB.body.data.storageAccountId)
  const nodeId = dirsA.body.data.localNodeId
  const accountA = dirsA.body.data.storageAccountId
  const accountB = dirsB.body.data.storageAccountId

  // 重复刷新必须幂等：不重复创建节点/存储账号，不误撤权或暂停任务。
  const refreshABefore = await unixRequest(gatewaySocket, 'POST', `${route}/gateway/directories`, {
    headers: { ...identityA, 'x-csrf-token': csrfA }, body: {},
  })
  const refreshBBefore = await unixRequest(gatewaySocket, 'GET', `${route}/gateway/directories?refresh=1`, {
    headers: identityB,
  })
  for (const [label, response, expected, accountId] of [
    ['A', refreshABefore, expectedA, accountA],
    ['B', refreshBBefore, expectedB, accountB],
  ]) {
    assert.equal(response.status, 200, label)
    assert.equal(response.body.data.revoked, 0, label)
    assert.deepEqual(response.body.data.pausedTaskIds, [], label)
    assert.deepEqual(response.body.data.items.map(item => item.path).sort(), expected, label)
    assert.equal(response.body.data.localNodeId, nodeId, label)
    assert.equal(response.body.data.storageAccountId, accountId, label)
  }

  const workspaceA0 = await unixRequest(gatewaySocket, 'GET', `${route}/workspace`, { headers: identityA })
  const workspaceB0 = await unixRequest(gatewaySocket, 'GET', `${route}/workspace`, { headers: identityB })
  assert.equal(workspaceA0.status, 200)
  assert.equal(workspaceB0.status, 200)
  assert.deepEqual(workspaceA0.body.data.nodes.map(node => node.id), [nodeId])
  assert.deepEqual(workspaceB0.body.data.nodes.map(node => node.id), [nodeId])
  assert.deepEqual(workspaceA0.body.data.nodes[0].roots.slice().sort(), expectedA)
  assert.deepEqual(workspaceB0.body.data.nodes[0].roots.slice().sort(), expectedB)
  assert.deepEqual(workspaceA0.body.data.accounts.map(account => account.id), [accountA])
  assert.deepEqual(workspaceB0.body.data.accounts.map(account => account.id), [accountB])
  assert.equal(workspaceA0.body.data.accounts[0].ownerUserId, meA.body.data.user.id)
  assert.equal(workspaceB0.body.data.accounts[0].ownerUserId, meB.body.data.user.id)
  assert.deepEqual(workspaceA0.body.data.gateway.authorizedPaths.slice().sort(), expectedA)
  assert.deepEqual(workspaceB0.body.data.gateway.authorizedPaths.slice().sort(), expectedB)
  assert.equal(workspaceA0.body.data.gateway.localNodeId, nodeId)
  assert.equal(workspaceB0.body.data.gateway.localNodeId, nodeId)
  assert.equal(workspaceA0.body.data.gateway.storageAccountId, accountA)
  assert.equal(workspaceB0.body.data.gateway.storageAccountId, accountB)
  assert.equal(workspaceA0.body.data.tasks.length, 0)
  assert.equal(workspaceB0.body.data.tasks.length, 0)

  const taskBody = (name, sourcePaths, targetAccountId) => ({
    name,
    nodeId,
    sourcePaths,
    targetAccountId,
    schedule: { frequency: 'daily', time: '03:00' },
    retention: { keepLast: 2, minDays: 1, protectLatest: true },
    encrypted: true,
    verification: '强核验',
    package: '目录打包 · AES-256-GCM',
  })
  const createTask = (headers, csrf, key, name, sourcePaths, targetAccountId) => unixRequest(gatewaySocket, 'POST', `${route}/backup-tasks`, {
    headers: { ...headers, 'x-csrf-token': csrf, 'idempotency-key': key },
    body: taskBody(name, sourcePaths, targetAccountId),
  })

  const createAPersonal = await createTask(identityA, csrfA, 'shared-task-a-personal', '甲个人任务', [personalDirA], accountA)
  const createAShared = await createTask(identityA, csrfA, 'shared-task-a-shared', '甲共享任务', [sharedDir], accountA)
  const createBPersonal = await createTask(identityB, csrfB, 'shared-task-b-personal', '乙个人任务', [personalDirB], accountB)
  const createBShared = await createTask(identityB, csrfB, 'shared-task-b-shared', '乙共享任务', [sharedDir], accountB)
  for (const response of [createAPersonal, createAShared, createBPersonal, createBShared]) assert.equal(response.status, 201)
  const taskAPersonal = createAPersonal.body.data.task
  const taskAShared = createAShared.body.data.task
  const taskBPersonal = createBPersonal.body.data.task
  const taskBShared = createBShared.body.data.task
  assert.deepEqual(taskAShared.sourcePaths, [sharedDir])
  assert.deepEqual(taskBShared.sourcePaths, [sharedDir])
  assert.equal(taskAPersonal.targetAccountId, accountA)
  assert.equal(taskAShared.targetAccountId, accountA)
  assert.equal(taskBPersonal.targetAccountId, accountB)
  assert.equal(taskBShared.targetAccountId, accountB)
  assert.equal(taskAPersonal.ownerUserId, meA.body.data.user.id)
  assert.equal(taskBPersonal.ownerUserId, meB.body.data.user.id)

  const crossPersonalA = await createTask(identityA, csrfA, 'shared-task-a-cross', '越权个人目录', [personalDirB], accountA)
  assert.equal(crossPersonalA.status, 403)
  assert.equal(crossPersonalA.body.code, 'SOURCE_OUTSIDE_GRANT')
  const deniedA = await createTask(identityA, csrfA, 'shared-task-a-denied', '无效授权目录', [deniedDir], accountA)
  assert.equal(deniedA.status, 403)
  assert.equal(deniedA.body.code, 'SOURCE_OUTSIDE_GRANT')
  const crossAccountA = await createTask(identityA, csrfA, 'shared-task-a-account', '越权存储账号', [sharedDir], accountB)
  assert.equal(crossAccountA.status, 403)
  assert.equal(crossAccountA.body.code, 'PERMISSION_DENIED')
  const crossPersonalB = await createTask(identityB, csrfB, 'shared-task-b-cross', '越权个人目录乙', [personalDirA], accountB)
  assert.equal(crossPersonalB.status, 403)
  assert.equal(crossPersonalB.body.code, 'SOURCE_OUTSIDE_GRANT')

  const ownAIds = [taskAPersonal.id, taskAShared.id].sort()
  const ownBIds = [taskBPersonal.id, taskBShared.id].sort()
  const workspaceA = await unixRequest(gatewaySocket, 'GET', `${route}/workspace`, { headers: identityA })
  const workspaceB = await unixRequest(gatewaySocket, 'GET', `${route}/workspace`, { headers: identityB })
  assert.equal(workspaceA.status, 200)
  assert.equal(workspaceB.status, 200)
  assert.deepEqual(workspaceA.body.data.tasks.map(task => task.id).sort(), ownAIds)
  assert.deepEqual(workspaceB.body.data.tasks.map(task => task.id).sort(), ownBIds)
  assert.ok(workspaceA.body.data.tasks.every(task => task.targetAccountId === accountA))
  assert.ok(workspaceB.body.data.tasks.every(task => task.targetAccountId === accountB))
  assert.deepEqual(workspaceA.body.data.nodes[0].roots.slice().sort(), expectedA)
  assert.deepEqual(workspaceB.body.data.nodes[0].roots.slice().sort(), expectedB)
  assert.deepEqual(workspaceA.body.data.nodes[0].associatedTaskNames.slice().sort(), ['甲个人任务', '甲共享任务'].sort())
  assert.deepEqual(workspaceB.body.data.nodes[0].associatedTaskNames.slice().sort(), ['乙个人任务', '乙共享任务'].sort())
  assert.equal(workspaceA.body.data.nodes[0].associatedTaskCount, 2)
  assert.equal(workspaceB.body.data.nodes[0].associatedTaskCount, 2)
  assert.deepEqual(workspaceA.body.data.accounts.map(account => account.id), [accountA])
  assert.deepEqual(workspaceB.body.data.accounts.map(account => account.id), [accountB])
  const resourcesA = workspaceA.body.data.activities.map(item => item.resource)
  const resourcesB = workspaceB.body.data.activities.map(item => item.resource)
  assert.ok(resourcesA.includes(taskAPersonal.id))
  assert.ok(resourcesA.includes(taskAShared.id))
  assert.equal(resourcesA.includes(taskBPersonal.id), false)
  assert.equal(resourcesA.includes(taskBShared.id), false)
  assert.ok(resourcesB.includes(taskBPersonal.id))
  assert.ok(resourcesB.includes(taskBShared.id))
  assert.equal(resourcesB.includes(taskAPersonal.id), false)
  assert.equal(resourcesB.includes(taskAShared.id), false)
  const crossTaskA = await unixRequest(gatewaySocket, 'GET', `${route}/backup-tasks/${taskBShared.id}`, { headers: identityA })
  const crossTaskB = await unixRequest(gatewaySocket, 'GET', `${route}/backup-tasks/${taskAShared.id}`, { headers: identityB })
  assert.equal(crossTaskA.status, 404)
  assert.equal(crossTaskB.status, 404)

  const refreshAAfterTasks = await unixRequest(gatewaySocket, 'POST', `${route}/gateway/directories`, {
    headers: { ...identityA, 'x-csrf-token': csrfA }, body: {},
  })
  const refreshBAfterTasks = await unixRequest(gatewaySocket, 'GET', `${route}/gateway/directories?refresh=1`, {
    headers: identityB,
  })
  for (const [label, response, expected, ownerId] of [
    ['A', refreshAAfterTasks, expectedA, accountA],
    ['B', refreshBAfterTasks, expectedB, accountB],
  ]) {
    assert.equal(response.status, 200, label)
    assert.equal(response.body.data.revoked, 0, label)
    assert.deepEqual(response.body.data.pausedTaskIds, [], label)
    assert.deepEqual(response.body.data.items.map(item => item.path).sort(), expected, label)
    assert.equal(response.body.data.localNodeId, nodeId, label)
    assert.equal(response.body.data.storageAccountId, ownerId, label)
  }
  const workspaceAAfterRefresh = await unixRequest(gatewaySocket, 'GET', `${route}/workspace`, { headers: identityA })
  const workspaceBAfterRefresh = await unixRequest(gatewaySocket, 'GET', `${route}/workspace`, { headers: identityB })
  assert.ok(workspaceAAfterRefresh.body.data.tasks.every(task => task.enabled))
  assert.ok(workspaceBAfterRefresh.body.data.tasks.every(task => task.enabled))
  assert.ok(workspaceAAfterRefresh.body.data.tasks.every(task => !/授权已撤销/.test(task.lastResult)))
  assert.ok(workspaceBAfterRefresh.body.data.tasks.every(task => !/授权已撤销/.test(task.lastResult)))

  // 甲仅撤销共享目录：只暂停甲依赖共享目录的任务，个人目录任务和节点仍保留；乙不受影响。
  state.folders[1000] = [personalDirA]
  const revokeSharedA = await unixRequest(gatewaySocket, 'POST', `${route}/gateway/directories`, {
    headers: { ...identityA, 'x-csrf-token': csrfA }, body: {},
  })
  assert.equal(revokeSharedA.status, 200)
  assert.equal(revokeSharedA.body.data.revoked, 1)
  assert.deepEqual(revokeSharedA.body.data.pausedTaskIds, [taskAShared.id])
  assert.deepEqual(revokeSharedA.body.data.items.map(item => item.path), [personalDirA])
  assert.equal(revokeSharedA.body.data.localNodeId, nodeId)
  assert.equal(revokeSharedA.body.data.storageAccountId, accountA)

  const workspaceASharedRevoked = await unixRequest(gatewaySocket, 'GET', `${route}/workspace`, { headers: identityA })
  assert.deepEqual(workspaceASharedRevoked.body.data.nodes.map(node => node.id), [nodeId])
  assert.deepEqual(workspaceASharedRevoked.body.data.nodes[0].roots, [personalDirA])
  assert.deepEqual(workspaceASharedRevoked.body.data.nodes[0].sourceRoots, [personalDirA])
  // 暂停调度保留任务及其节点关联，关联列表仍应只包含甲自己的两条任务。
  assert.equal(workspaceASharedRevoked.body.data.nodes[0].associatedTaskCount, 2)
  assert.deepEqual(workspaceASharedRevoked.body.data.nodes[0].associatedTaskNames.slice().sort(), ['甲个人任务', '甲共享任务'].sort())
  const personalAfterSharedRevoke = workspaceASharedRevoked.body.data.tasks.find(task => task.id === taskAPersonal.id)
  const sharedAfterSharedRevoke = workspaceASharedRevoked.body.data.tasks.find(task => task.id === taskAShared.id)
  assert.equal(personalAfterSharedRevoke.enabled, true)
  assert.equal(sharedAfterSharedRevoke.enabled, false)
  assert.match(sharedAfterSharedRevoke.lastResult, /授权已撤销/)
  const createASharedAfterRevoke = await createTask(identityA, csrfA, 'shared-task-a-shared-revoked', '撤权后共享任务', [sharedDir], accountA)
  assert.equal(createASharedAfterRevoke.status, 403)
  assert.equal(createASharedAfterRevoke.body.code, 'SOURCE_OUTSIDE_GRANT')
  const runASharedAfterRevoke = await unixRequest(gatewaySocket, 'POST', `${route}/backup-tasks/${taskAShared.id}/runs`, {
    headers: { ...identityA, 'x-csrf-token': csrfA, 'idempotency-key': 'shared-run-a-shared-revoked' },
    body: {},
  })
  assert.equal(runASharedAfterRevoke.status, 403)
  assert.equal(runASharedAfterRevoke.body.code, 'SOURCE_GRANT_REVOKED')

  const workspaceBAfterAShared = await unixRequest(gatewaySocket, 'GET', `${route}/workspace`, { headers: identityB })
  assert.deepEqual(workspaceBAfterAShared.body.data.nodes.map(node => node.id), [nodeId])
  assert.deepEqual(workspaceBAfterAShared.body.data.nodes[0].roots.slice().sort(), expectedB)
  assert.deepEqual(workspaceBAfterAShared.body.data.nodes[0].associatedTaskNames.slice().sort(), ['乙个人任务', '乙共享任务'].sort())
  assert.equal(workspaceBAfterAShared.body.data.nodes[0].associatedTaskCount, 2)
  assert.deepEqual(workspaceBAfterAShared.body.data.tasks.map(task => task.id).sort(), ownBIds)
  assert.ok(workspaceBAfterAShared.body.data.tasks.every(task => task.enabled))
  assert.ok(workspaceBAfterAShared.body.data.tasks.every(task => !/授权已撤销/.test(task.lastResult)))
  assert.deepEqual(workspaceBAfterAShared.body.data.accounts.map(account => account.id), [accountB])
  const resourcesBAfterAShared = workspaceBAfterAShared.body.data.activities.map(item => item.resource)
  assert.equal(resourcesBAfterAShared.includes(taskAShared.id), false)
  assert.equal(resourcesBAfterAShared.includes(taskAPersonal.id), false)
  const refreshBAfterAShared = await unixRequest(gatewaySocket, 'POST', `${route}/gateway/directories`, {
    headers: { ...identityB, 'x-csrf-token': csrfB }, body: {},
  })
  assert.equal(refreshBAfterAShared.status, 200)
  assert.equal(refreshBAfterAShared.body.data.revoked, 0)
  assert.deepEqual(refreshBAfterAShared.body.data.pausedTaskIds, [])
  assert.deepEqual(refreshBAfterAShared.body.data.items.map(item => item.path).sort(), expectedB)
  assert.equal(refreshBAfterAShared.body.data.localNodeId, nodeId)
  assert.equal(refreshBAfterAShared.body.data.storageAccountId, accountB)
  const createBSharedExtra = await createTask(identityB, csrfB, 'shared-task-b-shared-extra', '乙共享补建', [sharedDir], accountB)
  assert.equal(createBSharedExtra.status, 201)
  const taskBSharedExtra = createBSharedExtra.body.data.task
  assert.deepEqual(taskBSharedExtra.sourcePaths, [sharedDir])
  assert.equal(taskBSharedExtra.targetAccountId, accountB)

  // 甲再撤销全部目录：仅甲的节点隐藏、剩余任务暂停；乙仍保留共享与个人授权并继续使用。
  state.folders[1000] = []
  const revokeAllA = await unixRequest(gatewaySocket, 'POST', `${route}/gateway/directories`, {
    headers: { ...identityA, 'x-csrf-token': csrfA }, body: {},
  })
  assert.equal(revokeAllA.status, 200)
  assert.equal(revokeAllA.body.data.revoked, 1)
  assert.ok(revokeAllA.body.data.pausedTaskIds.includes(taskAPersonal.id))
  assert.ok(revokeAllA.body.data.pausedTaskIds.includes(taskAShared.id))
  assert.deepEqual(revokeAllA.body.data.items, [])
  assert.equal(revokeAllA.body.data.localNodeId, null)
  assert.equal(revokeAllA.body.data.storageAccountId, accountA)
  const workspaceAAfterAll = await unixRequest(gatewaySocket, 'GET', `${route}/workspace`, { headers: identityA })
  assert.equal(workspaceAAfterAll.body.data.nodes.length, 0)
  assert.equal(workspaceAAfterAll.body.data.gateway.localNodeId, null)
  assert.deepEqual(workspaceAAfterAll.body.data.gateway.authorizedPaths, [])
  assert.ok(workspaceAAfterAll.body.data.tasks.every(task => !task.enabled))
  assert.ok(workspaceAAfterAll.body.data.tasks.every(task => /授权已撤销/.test(task.lastResult)))
  const createAAfterAll = await createTask(identityA, csrfA, 'shared-task-a-all-revoked', '全部撤权后任务', [personalDirA], accountA)
  assert.ok([403, 404].includes(createAAfterAll.status))

  const refreshBAfterAAll = await unixRequest(gatewaySocket, 'POST', `${route}/gateway/directories`, {
    headers: { ...identityB, 'x-csrf-token': csrfB }, body: {},
  })
  assert.equal(refreshBAfterAAll.status, 200)
  assert.equal(refreshBAfterAAll.body.data.revoked, 0)
  assert.deepEqual(refreshBAfterAAll.body.data.pausedTaskIds, [])
  assert.deepEqual(refreshBAfterAAll.body.data.items.map(item => item.path).sort(), expectedB)
  assert.equal(refreshBAfterAAll.body.data.localNodeId, nodeId)
  assert.equal(refreshBAfterAAll.body.data.storageAccountId, accountB)
  const createBPersonalExtra = await createTask(identityB, csrfB, 'shared-task-b-personal-extra', '乙个人补建', [personalDirB], accountB)
  assert.equal(createBPersonalExtra.status, 201)
  const taskBPersonalExtra = createBPersonalExtra.body.data.task
  const ownBFinalIds = [taskBPersonal.id, taskBShared.id, taskBSharedExtra.id, taskBPersonalExtra.id].sort()
  const workspaceBFinal = await unixRequest(gatewaySocket, 'GET', `${route}/workspace`, { headers: identityB })
  assert.deepEqual(workspaceBFinal.body.data.nodes.map(node => node.id), [nodeId])
  assert.deepEqual(workspaceBFinal.body.data.nodes[0].roots.slice().sort(), expectedB)
  assert.deepEqual(workspaceBFinal.body.data.nodes[0].associatedTaskNames.slice().sort(),
    ['乙个人任务', '乙共享任务', '乙共享补建', '乙个人补建'].sort())
  assert.equal(workspaceBFinal.body.data.nodes[0].associatedTaskCount, 4)
  assert.deepEqual(workspaceBFinal.body.data.tasks.map(task => task.id).sort(), ownBFinalIds)
  assert.ok(workspaceBFinal.body.data.tasks.every(task => task.enabled))
  assert.ok(workspaceBFinal.body.data.tasks.every(task => task.targetAccountId === accountB))
  assert.deepEqual(workspaceBFinal.body.data.accounts.map(account => account.id), [accountB])
  const resourcesBFinal = workspaceBFinal.body.data.activities.map(item => item.resource)
  assert.equal(resourcesBFinal.includes(taskAPersonal.id), false)
  assert.equal(resourcesBFinal.includes(taskAShared.id), false)
  assert.ok(resourcesBFinal.includes(taskBSharedExtra.id))
  assert.ok(resourcesBFinal.includes(taskBPersonalExtra.id))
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

test('网关模式静态页与子路由允许同源嵌入，独立部署默认与白名单保持原状', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'l2-gateway-static-'))
  const apps = []
  const publicDir = path.join(directory, 'public')
  const repository = path.join(directory, 'repository')
  fs.mkdirSync(path.join(publicDir, 'assets'), { recursive: true })
  fs.mkdirSync(repository)
  fs.writeFileSync(path.join(publicDir, 'index.html'), '<!doctype html><title>网关静态页</title>')
  fs.writeFileSync(path.join(publicDir, 'assets', 'app.js'), 'console.log("gateway-static")')
  t.after(async () => {
    for (const app of apps) await app.close().catch(() => {})
    fs.rmSync(directory, { recursive: true, force: true })
  })
  const commonEnv = {
    BOOTSTRAP_AGENT_TOKEN: 'gateway-static-bootstrap-token-1234567890',
    BOOTSTRAP_SOURCE_ROOTS: directory,
    BOOTSTRAP_REPOSITORY_ROOT: repository,
    BOOTSTRAP_NODE_ID: 'local-agent',
    SCHEDULER_INTERVAL_MS: '3600000',
    COOKIE_SECURE: 'false',
    CONTROL_BACKUP_KEY: '44'.repeat(32),
    L2_PLUGIN_DIR: path.join(directory, 'plugins'),
    PUBLIC_DIR: publicDir,
  }

  const gatewaySocket = abstractSocket('l2-static-gateway')
  const gatewayConfig = loadConfig({
    ...commonEnv,
    CONTROL_DB_PATH: path.join(directory, 'gateway.db'),
    L2_GATEWAY_MODE: 'true',
    L2_GATEWAY_SOCKET: gatewaySocket,
    L2_GATEWAY_PREFIX: '/app/l2-backup',
    L2_GATEWAY_API_SOCKET: abstractSocket('l2-static-api'),
    L2_GATEWAY_REFRESH_INTERVAL_MS: '3600000',
  })
  const gatewayApp = await createControlPlane(gatewayConfig)
  apps.push(gatewayApp)
  await listenUnix(gatewayApp.server, gatewaySocket)
  for (const route of ['/app/l2-backup/', '/app/l2-backup/app/tasks', '/app/l2-backup/assets/app.js']) {
    const response = await unixRequest(gatewaySocket, 'GET', route, { headers: { accept: 'text/html' } })
    assert.equal(response.status, 200)
    if (route.endsWith('app.js')) assert.match(response.text, /gateway-static/)
    else assert.match(response.text, /网关静态页/)
    assert.equal(response.headers['content-security-policy'], "frame-ancestors 'self'")
    assert.equal(response.headers['x-frame-options'], 'SAMEORIGIN')
  }
  const gatewayApi = await unixRequest(gatewaySocket, 'GET', '/app/l2-backup/health/live')
  assert.equal(gatewayApi.status, 200)
  assert.equal(gatewayApi.headers['x-frame-options'], 'DENY')

  const standaloneSocket = abstractSocket('l2-static-standalone')
  const standaloneConfig = loadConfig({
    ...commonEnv,
    CONTROL_DB_PATH: path.join(directory, 'standalone.db'),
    ADMIN_EMAIL: 'admin@example.test',
    ADMIN_PASSWORD: 'test-only-admin-password-987654',
  })
  const standaloneApp = await createControlPlane(standaloneConfig)
  apps.push(standaloneApp)
  await listenUnix(standaloneApp.server, standaloneSocket)
  for (const route of ['/', '/app/tasks', '/assets/app.js']) {
    const response = await unixRequest(standaloneSocket, 'GET', route, { headers: { accept: 'text/html' } })
    assert.equal(response.status, 200)
    assert.equal(response.headers['content-security-policy'], "frame-ancestors 'none'")
    assert.equal(response.headers['x-frame-options'], 'DENY')
  }

  const whitelistSocket = abstractSocket('l2-static-whitelist')
  const whitelistConfig = loadConfig({
    ...commonEnv,
    CONTROL_DB_PATH: path.join(directory, 'whitelist.db'),
    ADMIN_EMAIL: 'admin@example.test',
    ADMIN_PASSWORD: 'test-only-admin-password-987654',
    CONTROL_FRAME_ANCESTORS: 'http://192.168.0.154:3080',
  })
  const whitelistApp = await createControlPlane(whitelistConfig)
  apps.push(whitelistApp)
  await listenUnix(whitelistApp.server, whitelistSocket)
  const whitelistPage = await unixRequest(whitelistSocket, 'GET', '/app/tasks', { headers: { accept: 'text/html' } })
  assert.equal(whitelistPage.status, 200)
  assert.equal(whitelistPage.headers['content-security-policy'], "frame-ancestors 'self' http://192.168.0.154:3080")
  assert.equal(whitelistPage.headers['x-frame-options'], undefined)
})

test('网关用户名按 UTF-8 解码并保留严格身份校验', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'l2-gateway-utf8-'))
  const gatewaySocket = abstractSocket('l2-gateway-utf8')
  const config = loadConfig({
    CONTROL_DB_PATH: path.join(directory, 'control.db'),
    BOOTSTRAP_AGENT_TOKEN: 'gateway-utf8-bootstrap-token-1234567890',
    BOOTSTRAP_SOURCE_ROOTS: directory,
    BOOTSTRAP_REPOSITORY_ROOT: path.join(directory, 'repository'),
    BOOTSTRAP_NODE_ID: 'local-agent',
    SCHEDULER_INTERVAL_MS: '3600000',
    COOKIE_SECURE: 'false',
    CONTROL_BACKUP_KEY: '55'.repeat(32),
    L2_PLUGIN_DIR: path.join(directory, 'plugins'),
    L2_GATEWAY_MODE: 'true',
    L2_GATEWAY_SOCKET: gatewaySocket,
    L2_GATEWAY_API_SOCKET: abstractSocket('l2-api-utf8'),
    L2_GATEWAY_REFRESH_INTERVAL_MS: '3600000',
  })
  const app = await createControlPlane(config)
  await listenUnix(app.server, gatewaySocket)
  t.after(async () => {
    await app.close().catch(() => {})
    fs.rmSync(directory, { recursive: true, force: true })
  })
  const encodeHeader = value => Buffer.from(value, 'utf8').toString('latin1')
  const route = '/api/v1/auth/me'
  for (const [index, name] of ['张', '张三', '中'.repeat(200)].entries()) {
    const uid = 3000 + index
    const me = await unixRequest(gatewaySocket, 'GET', route, { headers: identity(uid, encodeHeader(name)) })
    assert.equal(me.status, 200)
    assert.equal(me.body.data.user.name, name)
    assert.equal(me.body.data.user.role, 'user')
    const stored = app.db.prepare('SELECT name FROM users WHERE email=?').get(`gateway-${uid}@gateway.local`)
    assert.equal(stored.name, name)
  }

  const invalidCases = [
    [identity(4000, encodeHeader('张\u0085三')), 'GATEWAY_IDENTITY_INVALID'],
    [identity(4001, Buffer.from([0xc3, 0x28]).toString('latin1')), 'GATEWAY_IDENTITY_INVALID'],
    [identity(4002, 'a'.repeat(201)), 'GATEWAY_IDENTITY_INVALID'],
    [identity(4003, encodeHeader('中'.repeat(201))), 'GATEWAY_IDENTITY_INVALID'],
    [identity('0100', 'alice'), 'GATEWAY_IDENTITY_REQUIRED'],
    [identity(0, 'alice'), 'GATEWAY_IDENTITY_REQUIRED'],
    [identity('9'.repeat(17), 'alice'), 'GATEWAY_IDENTITY_REQUIRED'],
    [{ ...identity(4004, 'alice'), 'x-gateway-admin': 'yes' }, 'GATEWAY_IDENTITY_INVALID'],
  ]
  for (const [headers, code] of invalidCases) {
    const response = await unixRequest(gatewaySocket, 'GET', route, { headers })
    assert.equal(response.status, 401)
    assert.equal(response.body.code, code)
  }
  assert.throws(() => parseGatewayIdentity({ headers: {
    [config.gatewayUidHeader]: '5000',
    [config.gatewayUsernameHeader]: '张\u0001三',
    [config.gatewayAdminHeader]: 'false',
  } }, config), error => error.code === 'GATEWAY_IDENTITY_INVALID')
  assert.throws(() => parseGatewayIdentity({ headers: {
    [config.gatewayUidHeader]: '5000',
    [config.gatewayUsernameHeader]: ['张三', '李四'],
    [config.gatewayAdminHeader]: 'false',
  } }, config), error => error.code === 'GATEWAY_IDENTITY_INVALID')
})


test('网关受信代理改写 Host/协议后仅对前缀内同源引用和有效 CSRF 放行写请求', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'l2-gateway-origin-'))
  const repository = path.join(directory, 'repository')
  fs.mkdirSync(repository)
  const gatewaySocket = abstractSocket('l2-origin-gateway')
  const apiSocket = abstractSocket('l2-origin-api')
  const token = 'gateway-origin-token-1234567890'
  const apiServer = http.createServer(async (req, res) => {
    if (req.method !== 'POST' || req.headers.authorization !== `Bearer ${token}`) {
      res.writeHead(403, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ code: 403, msg: 'denied', data: null }))
      return
    }
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    let body = {}
    try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')) } catch { /* invalid request handled below */ }
    let data = []
    if (body.req === 'folders.list') data = { paths: [] }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ reqId: body.reqId, code: 0, msg: '', data }))
  })
  await listenUnix(apiServer, apiSocket)
  const previousToken = process.env.L2_GATEWAY_API_TOKEN
  process.env.L2_GATEWAY_API_TOKEN = token
  const config = loadConfig({
    CONTROL_DB_PATH: path.join(directory, 'control.db'),
    BOOTSTRAP_AGENT_TOKEN: 'gateway-origin-bootstrap-token-1234567890',
    BOOTSTRAP_SOURCE_ROOTS: directory,
    BOOTSTRAP_REPOSITORY_ROOT: repository,
    BOOTSTRAP_NODE_ID: 'local-agent',
    SCHEDULER_INTERVAL_MS: '3600000',
    COOKIE_SECURE: 'false',
    TRUST_PROXY: 'true',
    CONTROL_BACKUP_KEY: '66'.repeat(32),
    L2_PLUGIN_DIR: path.join(directory, 'plugins'),
    L2_GATEWAY_MODE: 'true',
    L2_GATEWAY_SOCKET: gatewaySocket,
    L2_GATEWAY_PREFIX: '/app/l2-backup',
    L2_GATEWAY_API_SOCKET: apiSocket,
    L2_GATEWAY_REFRESH_INTERVAL_MS: '3600000',
    L2_GATEWAY_APP_NAME: 'l2-backup-test',
  })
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
  const externalOrigin = 'http://192.0.2.10:5666'
  const externalReferer = `${externalOrigin}/app/l2-backup/app/tasks?refresh=1`
  const me = await unixRequest(gatewaySocket, 'GET', `${route}/auth/me`, { headers: identity(1000, 'alice') })
  assert.equal(me.status, 200)
  const csrf = me.body.data.csrfToken
  assert.ok(csrf)
  const proxyHeaders = {
    host: 'internal-app:18581',
    'x-forwarded-proto': 'https',
    ...identity(1000, 'alice'),
    'x-csrf-token': csrf,
  }
  const refresh = headers => unixRequest(gatewaySocket, 'POST', `${route}/gateway/directories`, { headers, body: {} })

  const accepted = await refresh({ ...proxyHeaders, origin: externalOrigin, referer: externalReferer })
  assert.equal(accepted.status, 200)
  assert.deepEqual(accepted.body.data.items, [])
  const acceptedExactPrefix = await refresh({ ...proxyHeaders, origin: externalOrigin, referer: `${externalOrigin}/app/l2-backup` })
  assert.equal(acceptedExactPrefix.status, 200)
  const acceptedSameOriginMetadata = await refresh({
    ...proxyHeaders, origin: externalOrigin, referer: externalReferer, 'sec-fetch-site': 'same-origin',
  })
  assert.equal(acceptedSameOriginMetadata.status, 200)

  const { 'x-csrf-token': _csrf, ...headersWithoutCsrf } = proxyHeaders
  const userInfoOrigin = new URL(externalOrigin)
  userInfoOrigin.username = 'synthetic'
  const rejected = [
    ['只给 Origin', { ...proxyHeaders, origin: externalOrigin }, 403, 'ORIGIN_MISMATCH'],
    ['缺少 CSRF', { ...headersWithoutCsrf, origin: externalOrigin, referer: externalReferer }, 403, 'CSRF_INVALID'],
    ['错误 CSRF', { ...proxyHeaders, origin: externalOrigin, referer: externalReferer, 'x-csrf-token': 'wrong-token' }, 403, 'CSRF_INVALID'],
    ['跨站 Fetch Metadata', { ...proxyHeaders, origin: externalOrigin, referer: externalReferer, 'sec-fetch-site': 'cross-site' }, 403, 'CROSS_SITE_REQUEST'],
    ['同站但非 same-origin', { ...proxyHeaders, origin: externalOrigin, referer: externalReferer, 'sec-fetch-site': 'same-site' }, 403, 'CROSS_SITE_REQUEST'],
    ['引用为外站', { ...proxyHeaders, origin: externalOrigin, referer: 'http://evil.example/app/l2-backup/app/tasks' }, 403, 'ORIGIN_MISMATCH'],
    ['引用为根路径', { ...proxyHeaders, origin: externalOrigin, referer: `${externalOrigin}/` }, 403, 'ORIGIN_MISMATCH'],
    ['引用为相邻前缀', { ...proxyHeaders, origin: externalOrigin, referer: `${externalOrigin}/app/l2-backup2/app/tasks` }, 403, 'ORIGIN_MISMATCH'],
    ['引用为前缀子串', { ...proxyHeaders, origin: externalOrigin, referer: `${externalOrigin}/app/l2-backup-evil/app/tasks` }, 403, 'ORIGIN_MISMATCH'],
    ['引用为不同端口', { ...proxyHeaders, origin: externalOrigin, referer: `${externalOrigin.replace(':5666', ':5667')}/app/l2-backup/app/tasks` }, 403, 'ORIGIN_MISMATCH'],
    ['引用为不同协议', { ...proxyHeaders, origin: externalOrigin, referer: `https://192.0.2.10:5666/app/l2-backup/app/tasks` }, 403, 'ORIGIN_MISMATCH'],
    ['引用为非法 URL', { ...proxyHeaders, origin: externalOrigin, referer: 'http://[::1' }, 403, 'ORIGIN_MISMATCH'],
    ['非法 Origin', { ...proxyHeaders, origin: 'not-a-url', referer: externalReferer }, 403, 'INVALID_ORIGIN'],
    ['Origin 带凭据', { ...proxyHeaders, origin: userInfoOrigin.href.slice(0, -1), referer: externalReferer }, 403, 'ORIGIN_MISMATCH'],
    ['Origin 非规范形式', { ...proxyHeaders, origin: `${externalOrigin}/`, referer: externalReferer }, 403, 'ORIGIN_MISMATCH'],
    ['Origin 为其他协议', { ...proxyHeaders, origin: 'ftp://192.0.2.10:5666', referer: externalReferer }, 403, 'ORIGIN_MISMATCH'],
  ]
  for (const [name, headers, status, code] of rejected) {
    const response = await refresh(headers)
    assert.equal(response.status, status, name)
    assert.equal(response.body.code, code, name)
  }
})

test('网关 Origin 兜底不适用于非受信代理、空前缀与独立部署', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'l2-gateway-origin-boundary-'))
  const apps = []
  t.after(async () => {
    for (const app of apps) await app.close().catch(() => {})
    fs.rmSync(directory, { recursive: true, force: true })
  })
  const commonEnv = {
    BOOTSTRAP_AGENT_TOKEN: 'gateway-origin-boundary-token-1234567890',
    BOOTSTRAP_SOURCE_ROOTS: directory,
    BOOTSTRAP_REPOSITORY_ROOT: path.join(directory, 'repository'),
    BOOTSTRAP_NODE_ID: 'local-agent',
    SCHEDULER_INTERVAL_MS: '3600000',
    COOKIE_SECURE: 'false',
    CONTROL_BACKUP_KEY: '77'.repeat(32),
    L2_PLUGIN_DIR: path.join(directory, 'plugins'),
  }
  const probeHeaders = csrf => ({
    host: 'internal-app:18581',
    'x-forwarded-proto': 'https',
    ...identity(1000, 'alice'),
    ...(csrf ? { 'x-csrf-token': csrf } : {}),
    origin: 'http://192.0.2.10:5666',
    referer: 'http://192.0.2.10:5666/app/l2-backup/app/tasks',
  })

  const untrustedSocket = abstractSocket('l2-origin-untrusted')
  const untrusted = await createControlPlane(loadConfig({
    ...commonEnv,
    CONTROL_DB_PATH: path.join(directory, 'untrusted.db'),
    TRUST_PROXY: 'false',
    L2_GATEWAY_MODE: 'true',
    L2_GATEWAY_SOCKET: untrustedSocket,
    L2_GATEWAY_PREFIX: '/app/l2-backup',
    L2_GATEWAY_API_SOCKET: abstractSocket('l2-origin-untrusted-api'),
    L2_GATEWAY_REFRESH_INTERVAL_MS: '3600000',
  }))
  apps.push(untrusted)
  await listenUnix(untrusted.server, untrustedSocket)
  const untrustedMe = await unixRequest(untrustedSocket, 'GET', '/app/l2-backup/api/v1/auth/me', { headers: identity(1000, 'alice') })
  assert.equal(untrustedMe.status, 200)
  const untrustedWrite = await unixRequest(untrustedSocket, 'POST', '/app/l2-backup/api/v1/gateway/directories', {
    headers: probeHeaders(untrustedMe.body.data.csrfToken), body: {},
  })
  assert.equal(untrustedWrite.status, 403)
  assert.equal(untrustedWrite.body.code, 'ORIGIN_MISMATCH')

  const emptyPrefixSocket = abstractSocket('l2-origin-empty-prefix')
  const emptyPrefix = await createControlPlane(loadConfig({
    ...commonEnv,
    CONTROL_DB_PATH: path.join(directory, 'empty-prefix.db'),
    TRUST_PROXY: 'true',
    L2_GATEWAY_MODE: 'true',
    L2_GATEWAY_SOCKET: emptyPrefixSocket,
    L2_GATEWAY_API_SOCKET: abstractSocket('l2-origin-empty-prefix-api'),
    L2_GATEWAY_REFRESH_INTERVAL_MS: '3600000',
  }))
  apps.push(emptyPrefix)
  await listenUnix(emptyPrefix.server, emptyPrefixSocket)
  const emptyPrefixMe = await unixRequest(emptyPrefixSocket, 'GET', '/api/v1/auth/me', { headers: identity(1000, 'alice') })
  assert.equal(emptyPrefixMe.status, 200)
  const emptyPrefixWrite = await unixRequest(emptyPrefixSocket, 'POST', '/api/v1/gateway/directories', {
    headers: probeHeaders(emptyPrefixMe.body.data.csrfToken), body: {},
  })
  assert.equal(emptyPrefixWrite.status, 403)
  assert.equal(emptyPrefixWrite.body.code, 'ORIGIN_MISMATCH')

  const standaloneSocket = abstractSocket('l2-origin-standalone')
  const standalone = await createControlPlane(loadConfig({
    ...commonEnv,
    CONTROL_DB_PATH: path.join(directory, 'standalone.db'),
    TRUST_PROXY: 'true',
    L2_GATEWAY_PREFIX: '/app/l2-backup',
    ADMIN_EMAIL: 'admin@example.test',
    ADMIN_PASSWORD: 'test-only-admin-password-987654',
  }))
  apps.push(standalone)
  await listenUnix(standalone.server, standaloneSocket)
  const standaloneLogin = await unixRequest(standaloneSocket, 'POST', '/app/l2-backup/api/v1/auth/login', {
    headers: probeHeaders(''), body: { email: 'admin@example.test', password: 'test-only-admin-password-987654' },
  })
  assert.equal(standaloneLogin.status, 403)
  assert.equal(standaloneLogin.body.code, 'ORIGIN_MISMATCH')
})
