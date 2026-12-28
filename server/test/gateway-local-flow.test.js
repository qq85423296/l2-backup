import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { loadConfig } from '../src/config.js'
import { createControlPlane } from '../src/app.js'
import { BackupAgent, loadAgentConfig } from '../../agent/src/index.js'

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

let socketSequence = 0
function abstractSocket(prefix) {
  socketSequence += 1
  return `\0${prefix}-${process.pid}-${socketSequence}`
}

function identity(uid, name) {
  return {
    'x-gateway-user-id': String(uid),
    'x-gateway-username': name,
    'x-gateway-admin': 'false',
  }
}

async function startGatewayLocalFlow(t, { tempPrefix, sourcesByUid }) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), tempPrefix))
  const sources = {}
  const allSources = []
  for (const [uid, names] of Object.entries(sourcesByUid)) {
    sources[uid] = names.map(name => {
      const target = path.join(directory, name)
      allSources.push(target)
      return target
    })
  }
  const repository = path.join(directory, 'repository')
  const staging = path.join(directory, 'staging')
  const downloads = path.join(directory, 'downloads')
  const agentState = path.join(directory, 'agent-state')
  const plugins = path.join(directory, 'plugins')
  for (const target of [...allSources, repository, staging, downloads, agentState, plugins]) {
    fs.mkdirSync(target, { recursive: true, mode: 0o700 })
  }
  const apiSocket = abstractSocket('l2-api')
  const gatewaySocket = abstractSocket('l2-gateway')
  const apiToken = 'gateway-flow-token-1234567890'
  const bootstrapToken = 'gateway-flow-bootstrap-token-1234567890'
  const apiServer = http.createServer(async (req, res) => {
    if (req.method !== 'POST' || req.url !== '/api/v1/trimapp' || req.headers.authorization !== `Bearer ${apiToken}`) {
      res.writeHead(403, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ code: 403, msg: 'denied', data: null }))
      return
    }
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'))
    let data
    if (body.req === 'folders.list') data = { paths: sources[String(body.data?.uid)] ?? [] }
    else if (body.req === 'acl.check') {
      const paths = Array.isArray(body.data?.path) ? body.data.path : [body.data?.path]
      data = paths.filter(Boolean).map(item => ({ path: item, readable: true, writable: false, deletable: false }))
    } else {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ reqId: body.reqId, code: 404, msg: 'unknown', data: null }))
      return
    }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ reqId: body.reqId, code: 0, msg: '', data }))
  })
  await listenUnix(apiServer, apiSocket)
  const previousToken = process.env.L2_GATEWAY_API_TOKEN
  process.env.L2_GATEWAY_API_TOKEN = apiToken
  const bootstrapSourceRoots = allSources.join(',')
  const config = loadConfig({
    CONTROL_DB_PATH: path.join(directory, 'control.db'),
    BOOTSTRAP_AGENT_TOKEN: bootstrapToken,
    BOOTSTRAP_SOURCE_ROOTS: bootstrapSourceRoots,
    BOOTSTRAP_REPOSITORY_ROOT: repository,
    BOOTSTRAP_NODE_ID: 'local-agent',
    SCHEDULER_INTERVAL_MS: '3600000',
    COOKIE_SECURE: 'false',
    CONTROL_BACKUP_KEY: '33'.repeat(32),
    L2_PLUGIN_DIR: plugins,
    L2_GATEWAY_MODE: 'true',
    L2_GATEWAY_SOCKET: gatewaySocket,
    L2_GATEWAY_PREFIX: '/app/l2-backup',
    L2_GATEWAY_API_SOCKET: apiSocket,
    L2_GATEWAY_REFRESH_INTERVAL_MS: '3600000',
    L2_GATEWAY_APP_NAME: 'l2-backup-flow-test',
  })
  const app = await createControlPlane(config)
  await listenUnix(app.server, gatewaySocket)
  const agentConfig = loadAgentConfig({
    AGENT_STATE_DIR: agentState,
    AGENT_SOURCE_ROOTS: JSON.stringify(allSources),
    AGENT_REPOSITORY_ROOT: repository,
    AGENT_RESTORE_ROOT: staging,
    AGENT_DOWNLOAD_ROOT: downloads,
    AGENT_CONTROL_URL: 'http://localhost',
    AGENT_CONTROL_SOCKET: gatewaySocket,
    AGENT_NODE_ID: 'local-agent',
    AGENT_NODE_NAME: '本机节点',
    AGENT_ENROLLMENT_TOKEN: bootstrapToken,
    AGENT_PROVIDER: 'local-fs',
    L2_PLUGIN_DIR: plugins,
    BACKUP_MASTER_KEY: 'base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
  })
  const agent = new BackupAgent({ config: agentConfig })
  t.after(async () => {
    agent.stopDiscovery()
    await agent.drainDiscovery().catch(() => {})
    await app.close().catch(() => {})
    await closeServer(apiServer)
    if (previousToken === undefined) delete process.env.L2_GATEWAY_API_TOKEN
    else process.env.L2_GATEWAY_API_TOKEN = previousToken
    fs.rmSync(directory, { recursive: true, force: true })
  })
  return {
    directory, sources, repository, staging, downloads, agentState, plugins,
    apiSocket, gatewaySocket, app, agent, route: '/app/l2-backup/api/v1',
  }
}

test('网关本机 Agent 完成首次备份与原文件恢复', async t => {
  const flow = await startGatewayLocalFlow(t, {
    tempPrefix: 'l2-gw-flow-',
    sourcesByUid: { 1000: ['source-a'] },
  })
  const { downloads, gatewaySocket, app, agent, route } = flow
  const source = flow.sources[1000][0]
  const nested = path.join(source, '文档')
  fs.mkdirSync(nested, { recursive: true, mode: 0o700 })
  const hello = Buffer.from('网关模式备份内容\nhello gateway\n', 'utf8')
  const nestedFile = Buffer.from([0, 1, 2, 255, 254, 10])
  fs.writeFileSync(path.join(source, 'hello.txt'), hello)
  fs.writeFileSync(path.join(nested, 'binary.bin'), nestedFile)
  await agent.init()
  await agent.runOnce()

  const authHeaders = identity(1000, 'alice')
  const me = await unixRequest(gatewaySocket, 'GET', `${route}/auth/me`, { headers: authHeaders })
  assert.equal(me.status, 200)
  const csrf = me.body.data.csrfToken
  const dirs = await unixRequest(gatewaySocket, 'GET', `${route}/gateway/directories?refresh=1`, { headers: authHeaders })
  assert.equal(dirs.status, 200)
  const { localNodeId, storageAccountId } = dirs.body.data
  assert.ok(localNodeId)
  assert.ok(storageAccountId)
  const workspace = await unixRequest(gatewaySocket, 'GET', `${route}/workspace`, { headers: authHeaders })
  assert.equal(workspace.status, 200)
  assert.equal(workspace.body.data.nodes.find(node => node.id === localNodeId).status, '在线')

  const create = await unixRequest(gatewaySocket, 'POST', `${route}/backup-tasks`, {
    headers: { ...authHeaders, 'x-csrf-token': csrf, 'idempotency-key': 'flow-task-1' },
    body: {
      name: '网关本机备份',
      nodeId: localNodeId,
      sourcePaths: [source],
      targetAccountId: storageAccountId,
      schedule: { frequency: 'daily', time: '03:00' },
      retention: { keepLast: 2, minDays: 1, protectLatest: true },
      encrypted: true,
      verification: '强核验',
      package: '目录打包 · AES-256-GCM',
    },
  })
  assert.equal(create.status, 201)
  const taskId = create.body.data.task.id
  await agent.runOnce()
  const applied = await unixRequest(gatewaySocket, 'GET', `${route}/backup-tasks/${taskId}`, { headers: authHeaders })
  assert.equal(applied.body.data.task.configStatus, '已应用')
  assert.equal(applied.body.data.task.enabled, true)

  const runResponse = await unixRequest(gatewaySocket, 'POST', `${route}/backup-tasks/${taskId}/runs`, {
    headers: { ...authHeaders, 'x-csrf-token': csrf, 'idempotency-key': 'flow-run-1' },
    body: {},
  })
  assert.equal(runResponse.status, 202)
  for (let attempt = 0; attempt < 6; attempt += 1) {
    await agent.runOnce()
    const versions = await unixRequest(gatewaySocket, 'GET', `${route}/backup-sets?taskId=${taskId}`, { headers: authHeaders })
    if (versions.body.data.items.length > 0) break
  }
  const versions = await unixRequest(gatewaySocket, 'GET', `${route}/backup-sets?taskId=${taskId}`, { headers: authHeaders })
  assert.equal(versions.body.data.items.length, 1)
  const version = versions.body.data.items[0]
  assert.equal(version.verification, '强核验')
  const manifestResponse = await unixRequest(gatewaySocket, 'GET', `${route}/backup-sets/${version.id}/manifest`, { headers: authHeaders })
  assert.equal(manifestResponse.status, 200)
  const manifest = manifestResponse.body.data
  const fileEntries = manifest.entries.filter(entry => entry.type === 'file')
  assert.ok(fileEntries.length >= 2)
  assert.ok(manifest.entries.some(entry => entry.type === 'directory'))
  const selectedPaths = manifest.entries.map(entry => entry.path)

  const restore = await unixRequest(gatewaySocket, 'POST', `${route}/backup-sets/${version.id}/restore-originals`, {
    headers: { ...authHeaders, 'x-csrf-token': csrf, 'idempotency-key': 'flow-restore-1' },
    body: {
      mode: 'original',
      targetNodeId: localNodeId,
      targetPath: '网关恢复/首次批次',
      manifestDigest: manifest.manifestDigest,
      paths: selectedPaths,
    },
  })
  assert.equal(restore.status, 202)
  const jobId = restore.body.data.restoreJob.id
  for (let attempt = 0; attempt < 6; attempt += 1) {
    await agent.runOnce()
    const job = await unixRequest(gatewaySocket, 'GET', `${route}/restore-jobs/${jobId}`, { headers: authHeaders })
    if (job.body.data.restoreJob.status === '已完成') break
  }
  const finishedJob = await unixRequest(gatewaySocket, 'GET', `${route}/restore-jobs/${jobId}`, { headers: authHeaders })
  assert.equal(finishedJob.body.data.restoreJob.status, '已完成')
  const targetDir = path.join(downloads, '网关恢复', '首次批次')
  const restoredHello = fs.readFileSync(path.join(targetDir, fileEntries.find(entry => entry.path.endsWith('hello.txt')).path))
  assert.deepEqual(restoredHello, hello)
  const restoredBinary = fs.readFileSync(path.join(targetDir, fileEntries.find(entry => entry.path.endsWith('binary.bin')).path))
  assert.deepEqual(restoredBinary, nestedFile)
  for (const entry of manifest.entries.filter(item => item.type === 'directory')) {
    assert.ok(fs.lstatSync(path.join(targetDir, entry.path)).isDirectory())
  }

  const cancelledRun = await unixRequest(gatewaySocket, 'POST', `${route}/backup-tasks/${taskId}/runs`, {
    headers: { ...authHeaders, 'x-csrf-token': csrf, 'idempotency-key': 'flow-run-cancel-1' },
    body: {},
  })
  assert.equal(cancelledRun.status, 202)
  const cancelRunId = cancelledRun.body.data.run.id
  const cancelCommandId = cancelledRun.body.data.commandId
  app.db.prepare("UPDATE backup_runs SET status='RUNNING',cancel_requested=1 WHERE id=?").run(cancelRunId)
  const heartbeat = await agent.heartbeat()
  assert.ok(heartbeat.cancelledRuns.some(item => item.runId === cancelRunId))
  await agent.control.ackCommand(cancelCommandId, {
    nodeId: 'local-agent',
    status: 'FAILED',
    message: 'CANCELLED: 已按请求取消',
    payload: { commandId: cancelCommandId, runId: cancelRunId, error: { code: 'CANCELLED', message: '已按请求取消' } },
  })
  assert.equal(app.db.prepare('SELECT status FROM backup_runs WHERE id=?').get(cancelRunId).status, 'CANCELLED')
})

test('网关同一本机 Agent 与中心下两名普通用户加密强核验备份和恢复互相隔离', async t => {
  const flow = await startGatewayLocalFlow(t, {
    tempPrefix: 'l2-gw-users-',
    sourcesByUid: { 1000: ['source-a'], 1001: ['source-b'] },
  })
  const { downloads, gatewaySocket, agent, route } = flow
  const sourceA = flow.sources[1000][0]
  const sourceB = flow.sources[1001][0]
  const sameNameRelative = '文档/同名.txt'
  const contentA = Buffer.from('甲用户同名文件：网关双用户隔离回归。\n甲-only\n', 'utf8')
  const contentB = Buffer.from([0, 1, 2, 253, 254, 255, 10, ...Buffer.from('乙用户同名文件\n', 'utf8')])
  const onlyA = Buffer.from([0, 7, 8, 9, 255])
  const onlyB = Buffer.from([9, 8, 7, 0, 254, 10])
  assert.notDeepEqual(contentA, contentB)
  for (const [source, content, onlyName, onlyContent] of [
    [sourceA, contentA, '仅甲.bin', onlyA],
    [sourceB, contentB, '仅乙.bin', onlyB],
  ]) {
    const nested = path.join(source, '文档')
    fs.mkdirSync(nested, { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(source, sameNameRelative), content)
    fs.writeFileSync(path.join(source, onlyName), onlyContent)
  }
  await agent.init()
  await agent.runOnce()

  const headersA = identity(1000, 'alice')
  const headersB = identity(1001, 'bob')
  const meA = await unixRequest(gatewaySocket, 'GET', `${route}/auth/me`, { headers: headersA })
  const meB = await unixRequest(gatewaySocket, 'GET', `${route}/auth/me`, { headers: headersB })
  assert.equal(meA.status, 200)
  assert.equal(meB.status, 200)
  assert.equal(meA.body.data.user.role, 'user')
  assert.equal(meB.body.data.user.role, 'user')
  assert.notEqual(meA.body.data.user.id, meB.body.data.user.id)
  const userA = meA.body.data.user.id
  const userB = meB.body.data.user.id
  const csrfA = meA.body.data.csrfToken
  const csrfB = meB.body.data.csrfToken
  assert.ok(csrfA)
  assert.ok(csrfB)

  const dirsA = await unixRequest(gatewaySocket, 'GET', `${route}/gateway/directories?refresh=1`, { headers: headersA })
  const dirsB = await unixRequest(gatewaySocket, 'GET', `${route}/gateway/directories?refresh=1`, { headers: headersB })
  assert.equal(dirsA.status, 200)
  assert.equal(dirsB.status, 200)
  assert.deepEqual(dirsA.body.data.items.map(item => item.path), [sourceA])
  assert.deepEqual(dirsB.body.data.items.map(item => item.path), [sourceB])
  assert.ok(dirsA.body.data.localNodeId)
  assert.equal(dirsA.body.data.localNodeId, dirsB.body.data.localNodeId)
  assert.ok(dirsA.body.data.storageAccountId)
  assert.ok(dirsB.body.data.storageAccountId)
  assert.notEqual(dirsA.body.data.storageAccountId, dirsB.body.data.storageAccountId)
  const nodeId = dirsA.body.data.localNodeId
  const accountA = dirsA.body.data.storageAccountId
  const accountB = dirsB.body.data.storageAccountId

  for (const [headers, source, accountId, userId] of [
    [headersA, sourceA, accountA, userA],
    [headersB, sourceB, accountB, userB],
  ]) {
    const workspace = await unixRequest(gatewaySocket, 'GET', `${route}/workspace`, { headers })
    assert.equal(workspace.status, 200)
    assert.deepEqual(workspace.body.data.nodes.map(node => node.id), [nodeId])
    assert.equal(workspace.body.data.nodes[0].status, '在线')
    assert.deepEqual(workspace.body.data.nodes[0].roots, [source])
    assert.deepEqual(workspace.body.data.accounts.map(account => account.id), [accountId])
    assert.equal(workspace.body.data.accounts[0].ownerUserId, userId)
    assert.deepEqual(workspace.body.data.tasks, [])
    assert.deepEqual(workspace.body.data.versions, [])
    assert.deepEqual(workspace.body.data.recovery, [])
  }

  const createTask = (headers, csrf, key, name, source, accountId) => unixRequest(gatewaySocket, 'POST', `${route}/backup-tasks`, {
    headers: { ...headers, 'x-csrf-token': csrf, 'idempotency-key': key },
    body: {
      name,
      nodeId,
      sourcePaths: [source],
      targetAccountId: accountId,
      schedule: { frequency: 'daily', time: '03:00' },
      retention: { keepLast: 2, minDays: 1, protectLatest: true },
      encrypted: true,
      verification: '强核验',
      package: '目录打包 · AES-256-GCM',
    },
  })
  const createA = await createTask(headersA, csrfA, 'flow-users-task-a', '甲加密强核验备份', sourceA, accountA)
  const createB = await createTask(headersB, csrfB, 'flow-users-task-b', '乙加密强核验备份', sourceB, accountB)
  assert.equal(createA.status, 201)
  assert.equal(createB.status, 201)
  const taskA = createA.body.data.task
  const taskB = createB.body.data.task
  assert.equal(taskA.ownerUserId, userA)
  assert.equal(taskB.ownerUserId, userB)
  assert.deepEqual(taskA.sourcePaths, [sourceA])
  assert.deepEqual(taskB.sourcePaths, [sourceB])
  assert.equal(taskA.targetAccountId, accountA)
  assert.equal(taskB.targetAccountId, accountB)
  assert.equal(taskA.encrypted, true)
  assert.equal(taskB.encrypted, true)
  assert.equal(taskA.verification, '强核验')
  assert.equal(taskB.verification, '强核验')
  assert.notEqual(taskA.id, taskB.id)

  await agent.runOnce()
  for (const [headers, taskId] of [[headersA, taskA.id], [headersB, taskB.id]]) {
    const applied = await unixRequest(gatewaySocket, 'GET', `${route}/backup-tasks/${taskId}`, { headers })
    assert.equal(applied.status, 200)
    assert.equal(applied.body.data.task.configStatus, '已应用')
    assert.equal(applied.body.data.task.enabled, true)
  }
  for (const [headers, taskId] of [[headersA, taskB.id], [headersB, taskA.id]]) {
    const crossTask = await unixRequest(gatewaySocket, 'GET', `${route}/backup-tasks/${taskId}`, { headers })
    assert.equal(crossTask.status, 404)
  }

  const runA = await unixRequest(gatewaySocket, 'POST', `${route}/backup-tasks/${taskA.id}/runs`, {
    headers: { ...headersA, 'x-csrf-token': csrfA, 'idempotency-key': 'flow-users-run-a' },
    body: {},
  })
  const runB = await unixRequest(gatewaySocket, 'POST', `${route}/backup-tasks/${taskB.id}/runs`, {
    headers: { ...headersB, 'x-csrf-token': csrfB, 'idempotency-key': 'flow-users-run-b' },
    body: {},
  })
  assert.equal(runA.status, 202)
  assert.equal(runB.status, 202)
  assert.equal(runA.body.data.run.encrypted, true)
  assert.equal(runB.body.data.run.encrypted, true)

  let versionsA
  let versionsB
  for (let attempt = 0; attempt < 8; attempt += 1) {
    await agent.runOnce()
    versionsA = await unixRequest(gatewaySocket, 'GET', `${route}/backup-sets?taskId=${taskA.id}`, { headers: headersA })
    versionsB = await unixRequest(gatewaySocket, 'GET', `${route}/backup-sets?taskId=${taskB.id}`, { headers: headersB })
    if (versionsA.body.data.items.length > 0 && versionsB.body.data.items.length > 0) break
  }
  assert.equal(versionsA.status, 200)
  assert.equal(versionsB.status, 200)
  assert.equal(versionsA.body.data.items.length, 1)
  assert.equal(versionsB.body.data.items.length, 1)
  const versionA = versionsA.body.data.items[0]
  const versionB = versionsB.body.data.items[0]
  assert.notEqual(versionA.id, versionB.id)
  for (const version of [versionA, versionB]) {
    assert.equal(version.verification, '强核验')
    assert.equal(version.encrypted, true)
  }

  const allVersionsA = await unixRequest(gatewaySocket, 'GET', `${route}/backup-sets`, { headers: headersA })
  const allVersionsB = await unixRequest(gatewaySocket, 'GET', `${route}/backup-sets`, { headers: headersB })
  assert.deepEqual(allVersionsA.body.data.items.map(item => item.id), [versionA.id])
  assert.deepEqual(allVersionsB.body.data.items.map(item => item.id), [versionB.id])
  for (const [headers, otherTaskId, otherVersionId] of [
    [headersA, taskB.id, versionB.id],
    [headersB, taskA.id, versionA.id],
  ]) {
    const crossTaskVersions = await unixRequest(gatewaySocket, 'GET', `${route}/backup-sets?taskId=${otherTaskId}`, { headers })
    assert.equal(crossTaskVersions.status, 404)
    const crossVersion = await unixRequest(gatewaySocket, 'GET', `${route}/backup-sets/${otherVersionId}`, { headers })
    assert.equal(crossVersion.status, 404)
    const crossManifest = await unixRequest(gatewaySocket, 'GET', `${route}/backup-sets/${otherVersionId}/manifest`, { headers })
    assert.equal(crossManifest.status, 404)
  }

  const manifestA = await unixRequest(gatewaySocket, 'GET', `${route}/backup-sets/${versionA.id}/manifest`, { headers: headersA })
  const manifestB = await unixRequest(gatewaySocket, 'GET', `${route}/backup-sets/${versionB.id}/manifest`, { headers: headersB })
  assert.equal(manifestA.status, 200)
  assert.equal(manifestB.status, 200)
  const entriesA = manifestA.body.data.entries
  const entriesB = manifestB.body.data.entries
  const sameNamePathA = `${path.posix.basename(sourceA)}/${sameNameRelative}`
  const sameNamePathB = `${path.posix.basename(sourceB)}/${sameNameRelative}`
  const sameNameEntryA = entriesA.find(entry => entry.path === sameNamePathA)
  const sameNameEntryB = entriesB.find(entry => entry.path === sameNamePathB)
  assert.ok(sameNameEntryA)
  assert.ok(sameNameEntryB)
  assert.equal(sameNameEntryA.type, 'file')
  assert.equal(sameNameEntryB.type, 'file')
  assert.equal(sameNameEntryA.sha256, `sha256:${createHash('sha256').update(contentA).digest('hex')}`)
  assert.equal(sameNameEntryB.sha256, `sha256:${createHash('sha256').update(contentB).digest('hex')}`)
  assert.notEqual(sameNameEntryA.sha256, sameNameEntryB.sha256)

  for (const [headers, csrf, key, otherVersion, otherManifest, targetPath] of [
    [headersA, csrfA, 'flow-users-cross-restore-a', versionB, manifestB, '越权恢复/甲'],
    [headersB, csrfB, 'flow-users-cross-restore-b', versionA, manifestA, '越权恢复/乙'],
  ]) {
    const crossRestore = await unixRequest(gatewaySocket, 'POST', `${route}/backup-sets/${otherVersion.id}/restore-originals`, {
      headers: { ...headers, 'x-csrf-token': csrf, 'idempotency-key': key },
      body: {
        mode: 'original',
        targetNodeId: nodeId,
        targetPath,
        manifestDigest: otherManifest.body.data.manifestDigest,
        paths: otherManifest.body.data.entries.map(entry => entry.path),
      },
    })
    assert.equal(crossRestore.status, 404)
  }

  const targetPathA = '双用户恢复/甲目录'
  const targetPathB = '双用户恢复/乙目录'
  const targetDirA = path.join(downloads, targetPathA)
  const targetDirB = path.join(downloads, targetPathB)
  assert.notEqual(targetDirA, targetDirB)
  assert.equal(fs.existsSync(targetDirA), false)
  assert.equal(fs.existsSync(targetDirB), false)

  const restoreA = await unixRequest(gatewaySocket, 'POST', `${route}/backup-sets/${versionA.id}/restore-originals`, {
    headers: { ...headersA, 'x-csrf-token': csrfA, 'idempotency-key': 'flow-users-restore-a' },
    body: {
      mode: 'original',
      targetNodeId: nodeId,
      targetPath: targetPathA,
      manifestDigest: manifestA.body.data.manifestDigest,
      paths: entriesA.map(entry => entry.path),
    },
  })
  const restoreB = await unixRequest(gatewaySocket, 'POST', `${route}/backup-sets/${versionB.id}/restore-originals`, {
    headers: { ...headersB, 'x-csrf-token': csrfB, 'idempotency-key': 'flow-users-restore-b' },
    body: {
      mode: 'original',
      targetNodeId: nodeId,
      targetPath: targetPathB,
      manifestDigest: manifestB.body.data.manifestDigest,
      paths: entriesB.map(entry => entry.path),
    },
  })
  assert.equal(restoreA.status, 202)
  assert.equal(restoreB.status, 202)
  const jobA = restoreA.body.data.restoreJob
  const jobB = restoreB.body.data.restoreJob
  assert.equal(jobA.operation, 'original')
  assert.equal(jobB.operation, 'original')
  assert.equal(jobA.versionId, versionA.id)
  assert.equal(jobB.versionId, versionB.id)
  assert.equal(jobA.targetPath, targetPathA)
  assert.equal(jobB.targetPath, targetPathB)
  assert.notEqual(jobA.id, jobB.id)

  let finishedA
  let finishedB
  for (let attempt = 0; attempt < 8; attempt += 1) {
    await agent.runOnce()
    finishedA = await unixRequest(gatewaySocket, 'GET', `${route}/restore-jobs/${jobA.id}`, { headers: headersA })
    finishedB = await unixRequest(gatewaySocket, 'GET', `${route}/restore-jobs/${jobB.id}`, { headers: headersB })
    if (finishedA.body.data.restoreJob.status === '已完成' && finishedB.body.data.restoreJob.status === '已完成') break
  }
  assert.equal(finishedA.status, 200)
  assert.equal(finishedB.status, 200)
  assert.equal(finishedA.body.data.restoreJob.status, '已完成')
  assert.equal(finishedB.body.data.restoreJob.status, '已完成')
  assert.equal(finishedA.body.data.restoreJob.result.mode, 'original')
  assert.equal(finishedB.body.data.restoreJob.result.mode, 'original')
  assert.equal(finishedA.body.data.restoreJob.result.verified, true)
  assert.equal(finishedB.body.data.restoreJob.result.verified, true)
  assert.equal(finishedA.body.data.restoreJob.result.targetDir, targetDirA)
  assert.equal(finishedB.body.data.restoreJob.result.targetDir, targetDirB)

  for (const [headers, otherJobId] of [[headersA, jobB.id], [headersB, jobA.id]]) {
    const crossJob = await unixRequest(gatewaySocket, 'GET', `${route}/restore-jobs/${otherJobId}`, { headers })
    assert.equal(crossJob.status, 404)
  }
  const jobsA = await unixRequest(gatewaySocket, 'GET', `${route}/restore-jobs`, { headers: headersA })
  const jobsB = await unixRequest(gatewaySocket, 'GET', `${route}/restore-jobs`, { headers: headersB })
  assert.equal(jobsA.status, 200)
  assert.equal(jobsB.status, 200)
  assert.deepEqual(jobsA.body.data.items.map(item => item.id), [jobA.id])
  assert.deepEqual(jobsB.body.data.items.map(item => item.id), [jobB.id])

  for (const [headers, taskId, accountId, versionId, jobId] of [
    [headersA, taskA.id, accountA, versionA.id, jobA.id],
    [headersB, taskB.id, accountB, versionB.id, jobB.id],
  ]) {
    const workspace = await unixRequest(gatewaySocket, 'GET', `${route}/workspace`, { headers })
    assert.equal(workspace.status, 200)
    assert.deepEqual(workspace.body.data.nodes.map(node => node.id), [nodeId])
    assert.deepEqual(workspace.body.data.accounts.map(account => account.id), [accountId])
    assert.deepEqual(workspace.body.data.tasks.map(task => task.id), [taskId])
    assert.deepEqual(workspace.body.data.versions.map(version => version.id), [versionId])
    assert.deepEqual(workspace.body.data.recovery.map(item => item.id), [jobId])
  }

  const restoredSameA = fs.readFileSync(path.join(targetDirA, sameNameEntryA.path))
  const restoredSameB = fs.readFileSync(path.join(targetDirB, sameNameEntryB.path))
  assert.deepEqual(restoredSameA, contentA)
  assert.deepEqual(restoredSameB, contentB)
  assert.notDeepEqual(restoredSameA, restoredSameB)
  const uniqueEntryA = entriesA.find(entry => entry.path.endsWith('/仅甲.bin'))
  const uniqueEntryB = entriesB.find(entry => entry.path.endsWith('/仅乙.bin'))
  assert.ok(uniqueEntryA)
  assert.ok(uniqueEntryB)
  assert.equal(fs.existsSync(path.join(targetDirA, uniqueEntryA.path)), true)
  assert.equal(fs.existsSync(path.join(targetDirA, uniqueEntryB.path)), false)
  assert.equal(fs.existsSync(path.join(targetDirB, uniqueEntryB.path)), true)
  assert.equal(fs.existsSync(path.join(targetDirB, uniqueEntryA.path)), false)

  for (const [label, source, targetDir, manifest] of [
    ['甲', sourceA, targetDirA, manifestA],
    ['乙', sourceB, targetDirB, manifestB],
  ]) {
    const sourceRootName = path.posix.basename(source)
    for (const entry of manifest.body.data.entries) {
      const restoredPath = path.join(targetDir, entry.path)
      if (entry.type === 'file') {
        assert.ok(entry.path.startsWith(`${sourceRootName}/`))
        const sourcePath = path.join(source, entry.path.slice(sourceRootName.length + 1))
        assert.deepEqual(fs.readFileSync(restoredPath), fs.readFileSync(sourcePath),
          `${label}恢复文件必须与本人源明文逐字节一致：${entry.path}`)
      } else {
        assert.ok(fs.lstatSync(restoredPath).isDirectory(), `${label}恢复目录必须存在：${entry.path}`)
      }
    }
  }
})
