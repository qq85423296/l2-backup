import test from 'node:test'
import assert from 'node:assert/strict'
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

test('网关本机 Agent 完成首次备份与原文件恢复', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'l2-gw-flow-'))
  const source = path.join(directory, 'source-a')
  const nested = path.join(source, '文档')
  const repository = path.join(directory, 'repository')
  const staging = path.join(directory, 'staging')
  const downloads = path.join(directory, 'downloads')
  const agentState = path.join(directory, 'agent-state')
  const plugins = path.join(directory, 'plugins')
  for (const target of [source, nested, repository, staging, downloads, agentState, plugins]) {
    fs.mkdirSync(target, { recursive: true, mode: 0o700 })
  }
  const hello = Buffer.from('网关模式备份内容\nhello gateway\n', 'utf8')
  const nestedFile = Buffer.from([0, 1, 2, 255, 254, 10])
  fs.writeFileSync(path.join(source, 'hello.txt'), hello)
  fs.writeFileSync(path.join(nested, 'binary.bin'), nestedFile)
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
    if (body.req === 'folders.list') data = { paths: body.data?.uid === 1000 ? [source] : [] }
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
  const config = loadConfig({
    CONTROL_DB_PATH: path.join(directory, 'control.db'),
    BOOTSTRAP_AGENT_TOKEN: bootstrapToken,
    BOOTSTRAP_SOURCE_ROOTS: source,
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
    AGENT_SOURCE_ROOTS: source,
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
  await agent.init()
  await agent.runOnce()

  const route = '/app/l2-backup/api/v1'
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
