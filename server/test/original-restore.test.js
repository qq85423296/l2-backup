import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { loadConfig } from '../src/config.js'
import { createControlPlane } from '../src/app.js'
import { ADMIN_PASSWORD, AGENT_TOKEN, validTask } from './helpers.js'

/**
 * 1.1.0 原文件恢复控制面回归（开发方案 §11.7 冻结契约）。
 *
 * 覆盖：专用 POST /api/v1/backup-sets/:id/restore-originals 入口（幂等键
 * 必填、202 与 {restoreJob,commandId}）、资源权限与任务/账号归属、原始
 * 存储快照与 local-fs rootRef 单次拼接、路径展开与 selectionDigest 冻结
 * 算法、默认 original-<作业ID> 目录与指定安全相对目录、删除互斥双向
 * 保护、作业投影（restore-jobs 与工作区恢复中心）以及严格完成回执
 * （部分/错误/越权回执一律 409 拒绝）。旧恢复入口拒绝原文件参数混入；
 * 原包下载入口保持兼容；旧 Agent 拒绝（INVALID_COMMAND）可以结束作业；
 * 失败回执只保留脱敏错误与批次清单内的相对 failedPaths（≤20 项）。
 *
 * 夹具为完全合成数据：批次经真实 runs/events:batch 通道登记，清单、
 * 摘要与下载根均为合成值；不读取真实凭据、真实网盘或线上服务。
 */

const DIGEST_A = `sha256:${'a'.repeat(64)}`
const DIGEST_B = `sha256:${'b'.repeat(64)}`
const DIGEST_C = `sha256:${'c'.repeat(64)}`
const DIGEST_D = `sha256:${'d'.repeat(64)}`
const MANIFEST_DIGEST = `sha256:${'e'.repeat(64)}`
const BIG_MANIFEST_DIGEST = `sha256:${'9'.repeat(64)}`
const HOST = 'l2-control.test'

const MANIFEST = [
  { type: 'directory', path: 'docs', mode: 0o755, mtimeMs: 1700000000000 },
  { type: 'file', path: 'docs/readme.txt', size: 11, plaintextDigest: DIGEST_A, mode: 0o644, mtimeMs: 1700000000001 },
  { type: 'file', path: 'docs/empty.bin', size: 0, plaintextDigest: DIGEST_C, mode: 0o644, mtimeMs: 1700000000002 },
  { type: 'directory', path: 'docs/nested', mode: 0o755, mtimeMs: 1700000000003 },
  { type: 'file', path: 'docs/nested/deep.txt', size: 5, plaintextDigest: DIGEST_B, mode: 0o644, mtimeMs: 1700000000004 },
  { type: 'directory', path: 'empty-dir', mode: 0o755, mtimeMs: 1700000000005 },
  { type: 'file', path: 'z-last.txt', size: 3, plaintextDigest: DIGEST_D, mode: 0o644, mtimeMs: 1700000000006 },
]

const BIG_MANIFEST = Array.from({ length: 25 }, (_, index) => ({
  type: 'file',
  path: `f/${String(index + 1).padStart(2, '0')}.txt`,
  size: 1,
  plaintextDigest: `sha256:${'f'.repeat(62)}${String(index + 1).padStart(2, '0')}`,
  mode: 0o644,
  mtimeMs: 1700000001000 + index,
}))

// 冻结契约向量：['docs','z-last.txt'] 的展开结果（含零字节文件与空目录）。
const EXPECTED_SELECTION = [
  ['docs', 'directory', null, null],
  ['docs/empty.bin', 'file', 0, DIGEST_C],
  ['docs/nested', 'directory', null, null],
  ['docs/nested/deep.txt', 'file', 5, DIGEST_B],
  ['docs/readme.txt', 'file', 11, DIGEST_A],
  ['z-last.txt', 'file', 3, DIGEST_D],
]

// 冻结契约向量：['docs']（等价于 ['docs','docs/readme.txt'] 的交叠选择）。
const EXPECTED_DOCS_ONLY = [
  ['docs', 'directory', null, null],
  ['docs/empty.bin', 'file', 0, DIGEST_C],
  ['docs/nested', 'directory', null, null],
  ['docs/nested/deep.txt', 'file', 5, DIGEST_B],
  ['docs/readme.txt', 'file', 11, DIGEST_A],
]

function selectionDigestOf(tuples) {
  return `sha256:${createHash('sha256').update(JSON.stringify(tuples), 'utf8').digest('hex')}`
}

const EXPECTED_SELECTION_DIGEST = selectionDigestOf(EXPECTED_SELECTION)

let server, admin, agentToken, accountId, taskId, downloadRoot

function commandRow(commandId) {
  return server.db.prepare('SELECT * FROM commands WHERE id=?').get(commandId)
}

function commandPayload(commandId) {
  return JSON.parse(commandRow(commandId).payload_json)
}

function restoreJobRow(jobId) {
  return server.db.prepare('SELECT * FROM restore_jobs WHERE id=?').get(jobId)
}

async function createVersion({ label, manifest = MANIFEST, manifestDigest = MANIFEST_DIGEST, manifestTruncated = false }) {
  const created = await request(server, 'POST', `/api/v1/backup-tasks/${taskId}/test-runs`, {
    cookie: admin.cookie, csrf: admin.csrf, body: {}, key: `original-run-${label}-${randomUUID()}`,
  })
  assert.equal(created.status, 202, created.text)
  const runId = created.body.data.run.id
  const event = await request(server, 'POST', '/api/agent/v1/runs/events:batch', {
    token: agentToken,
    body: {
      nodeId: 'mvp-agent', batchId: `original-event-${label}-${randomUUID()}`,
      events: [{
        runId, sequence: 1, type: 'RUN_SUCCEEDED', occurredAt: new Date().toISOString(),
        payload: {
          versionId: runId, createdAt: new Date().toISOString(), sizeBytes: 19, fileCount: 4,
          verification: '强核验', manifestDigest, summary: `original fixture ${label}`,
          manifest, objects: [], objectsTruncated: false, manifestTruncated,
        },
      }],
    },
  })
  assert.equal(event.status, 200, event.text)
  assert.equal(event.body.data.results[0].status, 'ACCEPTED', event.text)
  return runId
}

async function createOriginal(versionId, overrides = {}) {
  const {
    paths = ['docs', 'z-last.txt'], targetPath, targetNodeId = 'mvp-agent',
    manifestDigest = MANIFEST_DIGEST, key = `original-restore-${randomUUID()}`, mode = 'original',
    session = admin, body: extra = {},
  } = overrides
  const body = { mode, targetNodeId, manifestDigest, paths, ...extra }
  if (targetPath !== undefined) body.targetPath = targetPath
  return request(server, 'POST', `/api/v1/backup-sets/${versionId}/restore-originals`, {
    cookie: session.cookie, csrf: session.csrf, body, key,
  })
}

async function ack(commandId, status, payload, message) {
  return request(server, 'POST', `/api/agent/v1/commands/${commandId}/ack`, {
    token: agentToken,
    body: { nodeId: 'mvp-agent', status, ...(message ? { message } : {}), payload },
  })
}

async function startSocketServer() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'original-restore-test-'))
  const source = path.join(directory, 'source')
  const repository = path.join(directory, 'repository')
  fs.mkdirSync(source)
  fs.mkdirSync(repository)
  const config = loadConfig({
    CONTROL_DB_PATH: path.join(directory, 'control.db'),
    HOST: '127.0.0.1', PORT: '0',
    ADMIN_EMAIL: 'admin@example.test', ADMIN_PASSWORD,
    BOOTSTRAP_AGENT_TOKEN: AGENT_TOKEN,
    BOOTSTRAP_SOURCE_ROOTS: source,
    BOOTSTRAP_REPOSITORY_ROOT: repository,
    BOOTSTRAP_NODE_ID: 'mvp-agent',
    SCHEDULER_INTERVAL_MS: '3600000',
    COOKIE_SECURE: 'false',
    CONTROL_BACKUP_KEY: '11'.repeat(32),
    L2_PLUGIN_DIR: path.join(directory, 'plugins'),
  })
  const app = await createControlPlane(config)
  // 批内抽象 Unix socket：真实 HTTP 解析与路由，禁 TCP、无文件系统 socket。
  const socketPath = `\0l2-original-${randomUUID()}`
  await new Promise((resolve, reject) => {
    app.server.once('error', reject)
    app.server.listen(socketPath, () => {
      app.server.off('error', reject)
      resolve()
    })
  })
  return {
    ...app, socketPath, directory, source, repository,
    async cleanup() {
      await app.close()
      fs.rmSync(directory, { recursive: true, force: true })
    },
  }
}

function request(target, method, route, { body, cookie, csrf, token, headers = {}, key } = {}) {
  const merged = { host: HOST, ...headers }
  if (cookie) merged.cookie = cookie
  if (csrf) merged['x-csrf-token'] = csrf
  if (token) merged.authorization = `Bearer ${token}`
  if (key) merged['idempotency-key'] = key
  const payload = body === undefined ? '' : JSON.stringify(body)
  if (body !== undefined) {
    merged['content-type'] = 'application/json'
    merged.origin = merged.origin || `http://${HOST}`
  }
  merged['content-length'] = String(Buffer.byteLength(payload))
  return new Promise((resolve, reject) => {
    const req = http.request({ socketPath: target.socketPath, method, path: route, headers: merged }, response => {
      const chunks = []
      response.on('data', chunk => chunks.push(chunk))
      response.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8')
        let data
        try { data = JSON.parse(text) } catch { data = text }
        resolve({
          status: response.statusCode,
          body: data,
          text,
          headers: {
            get(name) {
              const value = response.headers[String(name).toLowerCase()]
              return Array.isArray(value) ? value.join('; ') : value
            },
          },
        })
      })
    })
    req.on('error', reject)
    if (payload) req.write(payload)
    req.end()
  })
}

async function login(target, { email = 'admin@example.test', password = ADMIN_PASSWORD } = {}) {
  const response = await request(target, 'POST', '/api/v1/auth/login', { body: { email, password } })
  if (response.status !== 200) return { ...response, cookie: '', csrf: '' }
  return {
    ...response,
    cookie: response.headers.get('set-cookie')?.split(';')[0] || '',
    csrf: response.body.data?.csrfToken || '',
  }
}

async function createUser(target, adminSession, {
  email, name, role = 'user', nodeIds = ['mvp-agent'],
  password = 'test-user-password-123456', accountIds = [],
}) {
  const response = await request(target, 'POST', '/api/admin/v1/users', {
    cookie: adminSession.cookie, csrf: adminSession.csrf,
    body: { email, name, password, role },
  })
  if (response.status !== 201) throw new Error(`createUser failed: ${response.text}`)
  const user = response.body.data.user
  for (const nodeId of new Set(nodeIds)) target.db.prepare('UPDATE nodes SET owner_user_id=? WHERE id=?').run(user.id, nodeId)
  for (const accountId of new Set(accountIds)) target.db.prepare('UPDATE storage_accounts SET owner_user_id=? WHERE id=?').run(user.id, accountId)
  return { ...user, password }
}

async function enrollAgent(target = server, nodeId = 'mvp-agent', enrollmentToken = AGENT_TOKEN) {
  const response = await request(target, 'POST', '/api/agent/v1/enroll', {
    body: { nodeId, enrollmentToken, protocolVersion: '1.0' },
  })
  if (response.status !== 200) throw new Error(`enroll failed: ${response.text}`)
  const agentToken = response.body.data.agentToken
  const beat = await request(target, 'POST', '/api/agent/v1/heartbeat', {
    token: agentToken,
    body: {
      nodeId, protocolVersion: '1.0', agentVersion: 'test-agent',
      provider: { type: 'local-fs', status: '可用' },
    },
  })
  if (beat.status !== 200) throw new Error(`agent heartbeat failed: ${beat.text}`)
  return agentToken
}

function bootstrapAccountId(target) {
  return target.db.prepare('SELECT id FROM storage_accounts').get().id
}

before(async () => {
  server = await startSocketServer()
  admin = await login(server)
  accountId = await bootstrapAccountId(server)
  agentToken = await enrollAgent(server)
  downloadRoot = path.join(server.directory, 'downloads')
  fs.mkdirSync(downloadRoot)
  const source = path.join(server.source, 'data')
  fs.mkdirSync(source)
  fs.writeFileSync(path.join(source, 'synthetic.txt'), '合成原文件恢复夹具\n'.repeat(8))
  const beat = await request(server, 'POST', '/api/agent/v1/heartbeat', {
    token: agentToken,
    body: {
      nodeId: 'mvp-agent', protocolVersion: '1.0', agentVersion: 'test-agent', hostname: 'original-host', downloadRoot,
      provider: { type: 'local-fs', status: '可用' }, configVersion: 0, appliedVersion: 0,
    },
  })
  assert.equal(beat.status, 200, beat.text)
  const created = await request(server, 'POST', '/api/v1/backup-tasks', {
    cookie: admin.cookie, csrf: admin.csrf,
    body: validTask(server, {
      name: '原文件恢复任务', targetAccountId: accountId, manualOnly: true,
      retention: { keepLast: 10, minDays: 7, protectLatest: true },
    }),
    key: 'original-restore-task',
  })
  assert.equal(created.status, 201, created.text)
  taskId = created.body.data.task.id
  await request(server, 'POST', `/api/v1/backup-tasks/${taskId}/apply`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  const config = await request(server, 'POST', '/api/agent/v1/config/pull', { token: agentToken, body: { nodeId: 'mvp-agent' } })
  const task = config.body.data.tasks.find(item => item.id === taskId)
  assert.ok(task)
  const acked = await request(server, 'POST', '/api/agent/v1/config/ack', {
    token: agentToken, body: { nodeId: 'mvp-agent', taskId, configVersion: task.configVersion, status: 'APPLIED' },
  })
  assert.equal(acked.status, 200, acked.text)
})

after(async () => { if (server) await server.cleanup() })

test('专用入口创建作业与命令契约：展开摘要、默认目录与快照单次拼接', async () => {
  const versionId = await createVersion({ label: 'contract' })
  const manifest = await request(server, 'GET', `/api/v1/backup-sets/${versionId}/manifest`, { cookie: admin.cookie })
  assert.equal(manifest.status, 200, manifest.text)
  assert.equal(manifest.body.data.manifestDigest, MANIFEST_DIGEST)
  assert.equal(manifest.body.data.complete, true)
  assert.equal(manifest.body.data.entries.length, MANIFEST.length)

  const created = await createOriginal(versionId, { key: 'original-contract-1' })
  assert.equal(created.status, 202, created.text)
  const { restoreJob: job, commandId } = created.body.data
  assert.equal(job.operation, 'original')
  assert.equal(job.downloadOnly, false)
  assert.equal(job.status, '排队中')
  assert.equal(job.targetNodeId, 'mvp-agent')
  assert.equal(job.targetPath, `original-${job.id}`)
  assert.equal(job.targetRoot, downloadRoot)
  assert.deepEqual(job.files, ['docs', 'z-last.txt'])
  assert.ok(commandId)

  const command = commandRow(commandId)
  assert.equal(command.type, 'RESTORE_DOWNLOAD')
  assert.equal(command.node_id, 'mvp-agent')
  assert.equal(command.restore_job_id, job.id)
  const payload = commandPayload(commandId)
  assert.equal(payload.mode, 'original')
  assert.equal(payload.downloadOnly, false)
  assert.deepEqual(payload.paths, ['docs', 'z-last.txt'])
  assert.equal(payload.restoreJobId, job.id)
  assert.equal(payload.versionId, versionId)
  assert.equal(payload.runId, versionId)
  assert.equal(payload.taskId, taskId)
  assert.equal(payload.targetPath, `original-${job.id}`)
  assert.equal(payload.targetRoot, downloadRoot)
  assert.equal(payload.manifestDigest, MANIFEST_DIGEST)
  assert.equal(payload.selectionDigest, EXPECTED_SELECTION_DIGEST)
  assert.equal(payload.fileCount, 4)
  assert.equal(payload.directoryCount, 2)
  assert.equal(payload.sizeBytes, 19)
  // local-fs 的 rootRef 已包含任务子目录，只拼接一次。
  assert.equal(payload.rootRef, path.join(server.repository, 'daily'))
  assert.equal(payload.repositoryRoot, path.join(server.repository, 'daily'))
  assert.equal(payload.subdirectory, 'daily')
  assert.equal(payload.versionSnapshot.manifestDigest, MANIFEST_DIGEST)
  assert.equal(payload.versionSnapshot.nodeId, 'mvp-agent')
  assert.equal(payload.taskSnapshot.name, '原文件恢复任务')
  // 不携带原包下载的 files、includeObjects 或 expectedFiles。
  for (const forbidden of ['files', 'expectedFiles', 'includeObjects', 'expectedComplete']) {
    assert.ok(!(forbidden in payload), `原文件恢复命令不得携带 ${forbidden}`)
  }

  const replay = await createOriginal(versionId, { key: 'original-contract-1' })
  assert.equal(replay.status, 202, replay.text)
  assert.equal(replay.headers.get('idempotent-replay'), 'true')
  assert.deepEqual(replay.body.data, created.body.data)
  const conflict = await createOriginal(versionId, { key: 'original-contract-1', paths: ['z-last.txt'] })
  assert.equal(conflict.status, 409)
  assert.equal(conflict.body.code, 'IDEMPOTENCY_CONFLICT')
  const missingKey = await request(server, 'POST', `/api/v1/backup-sets/${versionId}/restore-originals`, {
    cookie: admin.cookie, csrf: admin.csrf, body: { mode: 'original', targetNodeId: 'mvp-agent', manifestDigest: MANIFEST_DIGEST, paths: ['docs'] },
  })
  assert.equal(missingKey.status, 400)
  assert.equal(missingKey.body.code, 'IDEMPOTENCY_KEY_REQUIRED')

  const packageMix = [
    { files: [{ objectId: 'synthetic-object' }] },
    { includeObjects: true },
    { expectedFiles: [] },
    { expectedComplete: true },
    { downloadOnly: true },
    { operation: 'download' },
  ]
  for (const extra of packageMix) {
    const mixed = await createOriginal(versionId, { key: `original-package-mix-${randomUUID()}`, body: extra })
    assert.equal(mixed.status, 400, JSON.stringify(extra))
    assert.equal(mixed.body.code, 'RESTORE_OPERATION_INVALID', JSON.stringify(extra))
  }

  const custom = await createOriginal(versionId, { key: 'original-contract-2', targetPath: 'my-restore/2026-12-28', paths: ['empty-dir', 'docs/empty.bin'] })
  assert.equal(custom.status, 202, custom.text)
  assert.equal(custom.body.data.restoreJob.targetPath, 'my-restore/2026-12-28')
  const customPayload = commandPayload(custom.body.data.commandId)
  // 交叠只计一次；空目录与零字节文件均可选且参与冻结摘要。
  assert.equal(customPayload.fileCount, 1)
  assert.equal(customPayload.directoryCount, 1)
  assert.equal(customPayload.sizeBytes, 0)
  assert.equal(customPayload.selectionDigest, selectionDigestOf([
    ['docs/empty.bin', 'file', 0, DIGEST_C],
    ['empty-dir', 'directory', null, null],
  ]))
  const overlap = await createOriginal(versionId, { key: 'original-contract-3', paths: ['docs', 'docs/readme.txt'] })
  assert.equal(overlap.status, 202, overlap.text)
  assert.equal(commandPayload(overlap.body.data.commandId).selectionDigest, selectionDigestOf(EXPECTED_DOCS_ONLY),
    '目录与文件交叠选择只计一次，摘要必须与仅选整目录一致')

  for (const unsafe of ['../escape', '/absolute', 'docs//x', 'docs/./readme.txt', 'a\\b']) {
    const response = await createOriginal(versionId, { key: `original-unsafe-${randomUUID()}`, targetPath: unsafe })
    assert.equal(response.status, 400, `${unsafe}: ${response.text}`)
    assert.equal(response.body.code, 'UNSAFE_PATH')
  }
  assert.equal((await createOriginal(versionId, { key: `original-deep-${randomUUID()}`, targetPath: 'a/b/c/d/e/f/g/h/i' })).status, 400)
  assert.equal((await createOriginal(versionId, { key: `original-long-${randomUUID()}`, targetPath: `${'x'.repeat(257)}` })).status, 400)
}, { timeout: 60_000 })

test('严格完成回执：部分或错误字段一律拒绝，校验通过才完成并投影', async () => {
  const versionId = await createVersion({ label: 'receipt' })
  const created = await createOriginal(versionId, { key: 'original-receipt-1' })
  assert.equal(created.status, 202, created.text)
  const job = created.body.data.restoreJob
  const commandId = created.body.data.commandId
  const payload = commandPayload(commandId)
  const targetDir = path.join(downloadRoot, job.targetPath)
  const receipt = () => ({
    mode: 'original', commandId, restoreJobId: job.id, versionId, targetDir,
    manifestDigest: payload.manifestDigest, selectionDigest: payload.selectionDigest,
    fileCount: payload.fileCount, directoryCount: payload.directoryCount, sizeBytes: payload.sizeBytes,
    verified: true,
  })

  const accepted = await ack(commandId, 'ACCEPTED', { commandId, progress: { phase: '预检' } })
  assert.equal(accepted.status, 200, accepted.text)
  assert.equal(restoreJobRow(job.id).status, '恢复执行中')
  assert.ok(restoreJobRow(job.id).started_at)
  assert.deepEqual(JSON.parse(restoreJobRow(job.id).progress_json), { phase: '预检' })

  const badReceipts = [
    ['mode', 'download'],
    ['commandId', randomUUID()],
    ['targetDir', `${targetDir}-2`],
    ['manifestDigest', `sha256:${'0'.repeat(64)}`],
    ['selectionDigest', `sha256:${'0'.repeat(64)}`],
    ['fileCount', payload.fileCount + 1],
    ['directoryCount', payload.directoryCount + 1],
    ['sizeBytes', payload.sizeBytes + 1],
    ['verified', false],
    ['failedPaths', ['docs/readme.txt']],
    ['partial', true],
    ['error', { code: 'ORIGINAL_FAILED', message: '部分失败' }],
  ]
  for (const [field, value] of badReceipts) {
    const response = await ack(commandId, 'COMPLETED', { ...receipt(), [field]: value })
    assert.equal(response.status, 409, `${field}: ${response.text}`)
    assert.equal(response.body.code, 'ORIGINAL_ACK_INVALID')
    assert.equal(restoreJobRow(job.id).status, '恢复执行中')
  }
  for (const [field, value] of [['restoreJobId', randomUUID()], ['versionId', randomUUID()]]) {
    const response = await ack(commandId, 'COMPLETED', { ...receipt(), [field]: value })
    assert.equal(response.status, 409, `${field}: ${response.text}`)
    assert.equal(response.body.code, 'ORIGINAL_ACK_MISMATCH')
    assert.equal(restoreJobRow(job.id).status, '恢复执行中')
  }
  for (const field of ['mode', 'commandId', 'targetDir', 'selectionDigest', 'fileCount', 'verified']) {
    const partial = receipt()
    delete partial[field]
    const response = await ack(commandId, 'COMPLETED', partial)
    assert.equal(response.status, 409, `缺少 ${field}: ${response.text}`)
    assert.equal(restoreJobRow(job.id).status, '恢复执行中')
  }
  const completed = await ack(commandId, 'COMPLETED', receipt())
  assert.equal(completed.status, 200, completed.text)
  const row = restoreJobRow(job.id)
  assert.equal(row.status, '已完成')
  assert.ok(row.finished_at)
  assert.deepEqual(JSON.parse(row.result_json), {
    mode: 'original', commandId, restoreJobId: job.id, versionId, targetDir,
    manifestDigest: payload.manifestDigest, selectionDigest: payload.selectionDigest,
    fileCount: payload.fileCount, directoryCount: payload.directoryCount, sizeBytes: payload.sizeBytes,
    verified: true,
  })
  assert.equal(row.error_json, null)

  const replay = await ack(commandId, 'COMPLETED', receipt())
  assert.equal(replay.status, 200, replay.text)
  assert.equal(replay.body.data.duplicate, true)
  const rewrite = await ack(commandId, 'COMPLETED', { ...receipt(), sizeBytes: payload.sizeBytes + 1 })
  assert.equal(rewrite.status, 409)
  assert.equal(rewrite.body.code, 'COMMAND_TERMINAL')

  const detail = await request(server, 'GET', `/api/v1/restore-jobs/${job.id}`, { cookie: admin.cookie })
  assert.equal(detail.status, 200, detail.text)
  const projected = detail.body.data.restoreJob
  assert.equal(projected.operation, 'original')
  assert.equal(projected.status, '已完成')
  assert.equal(projected.targetRoot, downloadRoot)
  assert.deepEqual(projected.files, ['docs', 'z-last.txt'])
  assert.equal(projected.result.selectionDigest, EXPECTED_SELECTION_DIGEST)
  assert.equal(projected.result.verified, true)
  assert.equal(projected.error, null)
  const listed = await request(server, 'GET', `/api/v1/restore-jobs?taskId=${taskId}`, { cookie: admin.cookie })
  assert.ok(listed.body.data.items.some(item => item.id === job.id))
  const workspace = await request(server, 'GET', '/api/v1/workspace', { cookie: admin.cookie })
  const recoveryRow = workspace.body.data.recovery.find(item => item.id === job.id)
  assert.ok(recoveryRow, '恢复中心工作区必须投影原文件恢复作业')
  assert.equal(recoveryRow.operation, 'original')
  assert.equal(recoveryRow.result.selectionDigest, EXPECTED_SELECTION_DIGEST)
  assert.equal(recoveryRow.status, '已完成')
}, { timeout: 60_000 })

test('清单与选择校验：无效清单、未知选择与非法路径全部拒绝', async () => {
  const versionId = await createVersion({ label: 'selection' })
  const cases = [
    [{ paths: ['not-in-manifest'] }, 409, 'SELECTION_PATH_UNKNOWN'],
    [{ paths: ['docs', 'docs'] }, 400, 'SELECTION_PATH_DUPLICATE'],
    [{ paths: ['../escape'] }, 400, 'UNSAFE_PATH'],
    [{ paths: ['/absolute'] }, 400, 'UNSAFE_PATH'],
    [{ paths: ['docs//x'] }, 400, 'UNSAFE_PATH'],
    [{ paths: ['docs/./readme.txt'] }, 400, 'UNSAFE_PATH'],
    [{ paths: [] }, 400, 'SELECTION_PATHS_INVALID'],
    [{ paths: Array.from({ length: 1001 }, () => 'docs') }, 400, 'SELECTION_PATHS_INVALID'],
    [{ manifestDigest: `sha256:${'0'.repeat(64)}` }, 409, 'MANIFEST_DIGEST_MISMATCH'],
    [{ manifestDigest: 'not-a-digest' }, 400, 'MANIFEST_DIGEST_INVALID'],
  ]
  for (const [overrides, status, code] of cases) {
    const response = await createOriginal(versionId, { key: `original-sel-${randomUUID()}`, ...overrides })
    assert.equal(response.status, status, JSON.stringify(overrides))
    assert.equal(response.body.code, code, JSON.stringify(overrides))
  }

  const truncated = await createVersion({ label: 'truncated', manifestTruncated: true })
  const truncatedResponse = await createOriginal(truncated, { key: `original-trunc-${randomUUID()}` })
  assert.equal(truncatedResponse.status, 409)
  assert.equal(truncatedResponse.body.code, 'MANIFEST_INCOMPLETE')
  assert.ok(truncatedResponse.body.message.includes('下载备份包'), '截断清单必须提示改用下载备份包或离线取回')
  assert.ok(truncatedResponse.body.message.includes('离线取回'))

  const emptyManifestVersion = await createVersion({ label: 'empty-manifest', manifest: [] })
  const emptyResponse = await createOriginal(emptyManifestVersion, { key: `original-empty-${randomUUID()}` })
  assert.equal(emptyResponse.status, 409)
  assert.equal(emptyResponse.body.code, 'MANIFEST_INCOMPLETE')
  assert.ok(emptyResponse.body.message.includes('下载备份包'), '空清单必须提示改用下载备份包或离线取回')
  assert.ok(emptyResponse.body.message.includes('离线取回'))

  const invalidManifests = [
    ['bad-type', [{ type: 'symlink', path: 'x', size: 1, plaintextDigest: DIGEST_A, mode: 0o644, mtimeMs: 1 }]],
    ['bad-digest', [{ type: 'file', path: 'x.txt', size: 1, plaintextDigest: 'md5:zz', mode: 0o644, mtimeMs: 1 }]],
    ['bad-size', [{ type: 'file', path: 'x.txt', size: -1, plaintextDigest: DIGEST_A, mode: 0o644, mtimeMs: 1 }]],
    ['bad-path', [{ type: 'file', path: './x.txt', size: 1, plaintextDigest: DIGEST_A, mode: 0o644, mtimeMs: 1 }]],
    ['duplicate', [
      { type: 'file', path: 'x.txt', size: 1, plaintextDigest: DIGEST_A, mode: 0o644, mtimeMs: 1 },
      { type: 'file', path: 'x.txt', size: 2, plaintextDigest: DIGEST_B, mode: 0o644, mtimeMs: 2 },
    ]],
    ['conflict', [
      { type: 'file', path: 'a', size: 1, plaintextDigest: DIGEST_A, mode: 0o644, mtimeMs: 1 },
      { type: 'file', path: 'a/b', size: 1, plaintextDigest: DIGEST_B, mode: 0o644, mtimeMs: 2 },
    ]],
    ['file-with-empty-directory-child', [
      { type: 'file', path: 'a', size: 1, plaintextDigest: DIGEST_A, mode: 0o644, mtimeMs: 1 },
      { type: 'directory', path: 'a/empty', mode: 0o755, mtimeMs: 2 },
    ]],
    ['file-with-nested-empty-directory-child', [
      { type: 'file', path: 'a', size: 1, plaintextDigest: DIGEST_A, mode: 0o644, mtimeMs: 1 },
      { type: 'directory', path: 'a/b/empty', mode: 0o755, mtimeMs: 2 },
    ]],
  ]
  for (const [label, manifest] of invalidManifests) {
    const invalidVersion = await createVersion({ label, manifest })
    const response = await createOriginal(invalidVersion, { key: `original-invalid-${label}-${randomUUID()}` })
    assert.equal(response.status, 409, label)
    assert.equal(response.body.code, 'MANIFEST_INVALID', label)
  }

  const deletedVersion = await createVersion({ label: 'deleted' })
  server.db.prepare('UPDATE backup_sets SET deleted_at=? WHERE id=?').run(new Date().toISOString(), deletedVersion)
  const deletedResponse = await createOriginal(deletedVersion, { key: `original-deleted-${randomUUID()}` })
  assert.equal(deletedResponse.status, 409)
  assert.equal(deletedResponse.body.code, 'VERSION_DELETED')
}, { timeout: 60_000 })

test('旧恢复入口拒绝原文件参数混入，原包下载入口保持兼容', async () => {
  const versionId = await createVersion({ label: 'legacy-entry' })
  const legacyUrl = `/api/v1/backup-sets/${versionId}/restore-jobs`
  const mixed = [
    { mode: 'original', targetNodeId: 'mvp-agent', manifestDigest: MANIFEST_DIGEST, paths: ['docs'] },
    { mode: 'download', paths: ['docs'] },
    { targetPath: 'restore/staging', selectionDigest: EXPECTED_SELECTION_DIGEST },
    { manifestDigest: MANIFEST_DIGEST },
    { paths: ['docs', 'z-last.txt'] },
    { operation: 'original', paths: ['docs'] },
  ]
  for (const body of mixed) {
    const response = await request(server, 'POST', legacyUrl, {
      cookie: admin.cookie, csrf: admin.csrf, body, key: `legacy-mixed-${randomUUID()}`,
    })
    assert.equal(response.status, 400, JSON.stringify(body))
    assert.equal(response.body.code, 'RESTORE_OPERATION_INVALID')
  }

  const download = await request(server, 'POST', legacyUrl, {
    cookie: admin.cookie, csrf: admin.csrf, body: { mode: 'download' }, key: `legacy-download-${randomUUID()}`,
  })
  assert.equal(download.status, 202, download.text)
  assert.equal(download.body.data.restoreJob.operation, 'download')
  const downloadPayload = commandPayload(download.body.data.commandId)
  assert.equal(downloadPayload.downloadOnly, true)
  assert.equal(downloadPayload.includeObjects, true)
  assert.ok(Array.isArray(downloadPayload.files) && downloadPayload.files.length === 1)
  assert.ok(Array.isArray(downloadPayload.expectedFiles))
  assert.ok(!('mode' in downloadPayload), '原包下载命令不得携带 mode=original')
  assert.ok(!('selectionDigest' in downloadPayload))
}, { timeout: 60_000 })

test('删除互斥双向保护：删除在途拒绝新恢复，恢复在途或结果未知阻止删除', async () => {
  const deleting = await createVersion({ label: 'deleting' })
  const deletion = await request(server, 'DELETE', `/api/v1/backup-sets/${deleting}`, { cookie: admin.cookie, csrf: admin.csrf })
  assert.equal(deletion.status, 202, deletion.text)
  const blocked = await createOriginal(deleting, { key: `original-del-block-${randomUUID()}` })
  assert.equal(blocked.status, 409)
  assert.equal(blocked.body.code, 'DELETE_IN_PROGRESS')

  const active = await createVersion({ label: 'active-restore' })
  const created = await createOriginal(active, { key: 'original-active-1' })
  assert.equal(created.status, 202, created.text)
  const activeDelete = await request(server, 'DELETE', `/api/v1/backup-sets/${active}`, { cookie: admin.cookie, csrf: admin.csrf })
  assert.equal(activeDelete.status, 409)
  assert.equal(activeDelete.body.code, 'RESTORE_ACTIVE')

  const unknown = await createVersion({ label: 'unknown-restore' })
  const unknownJob = await createOriginal(unknown, { key: 'original-unknown-1' })
  assert.equal(unknownJob.status, 202, unknownJob.text)
  const unknownAck = await ack(unknownJob.body.data.commandId, 'UNKNOWN', {
    commandId: unknownJob.body.data.commandId,
    restoreJobId: unknownJob.body.data.restoreJob.id,
    versionId: unknown,
    error: { code: 'ORIGINAL_UNKNOWN', message: '节点回执结果未知' },
  })
  assert.equal(unknownAck.status, 200, unknownAck.text)
  const unknownRow = restoreJobRow(unknownJob.body.data.restoreJob.id)
  assert.equal(unknownRow.status, '结果未知')
  assert.equal(unknownRow.finished_at, null, '结果未知不得写终态时间，删除互斥继续生效')
  assert.deepEqual(JSON.parse(unknownRow.error_json), { code: 'ORIGINAL_UNKNOWN', message: '节点回执结果未知' })
  const unknownDelete = await request(server, 'DELETE', `/api/v1/backup-sets/${unknown}`, { cookie: admin.cookie, csrf: admin.csrf })
  assert.equal(unknownDelete.status, 409)
  assert.equal(unknownDelete.body.code, 'RESTORE_ACTIVE')
}, { timeout: 60_000 })

test('旧 Agent 拒绝可以结束作业，失败信息脱敏且 failedPaths 限清单相对路径', async () => {
  const legacyVersion = await createVersion({ label: 'old-agent' })
  const legacyJob = await createOriginal(legacyVersion, { key: 'original-old-agent-1' })
  assert.equal(legacyJob.status, 202, legacyJob.text)
  const commandId = legacyJob.body.data.commandId
  const rejection = await ack(commandId, 'FAILED', {
    commandId,
    restoreJobId: legacyJob.body.data.restoreJob.id,
    versionId: legacyVersion,
    error: { code: 'INVALID_COMMAND', message: 'RESTORE_DOWNLOAD 必须显式声明 downloadOnly' },
  }, '旧节点安全拒绝原文件恢复命令')
  assert.equal(rejection.status, 200, rejection.text)
  const row = restoreJobRow(legacyJob.body.data.restoreJob.id)
  assert.equal(row.status, '恢复失败')
  assert.ok(row.finished_at, '旧 Agent 拒绝必须能够结束作业')
  assert.equal(JSON.parse(row.error_json).code, 'INVALID_COMMAND')

  const bigVersion = await createVersion({ label: 'failed-paths', manifest: BIG_MANIFEST, manifestDigest: BIG_MANIFEST_DIGEST })
  const failJob = await createOriginal(bigVersion, { key: 'original-failed-paths-1', paths: ['f/01.txt'], manifestDigest: BIG_MANIFEST_DIGEST })
  assert.equal(failJob.status, 202, failJob.text)
  const failed = await ack(failJob.body.data.commandId, 'FAILED', {
    commandId: failJob.body.data.commandId,
    restoreJobId: failJob.body.data.restoreJob.id,
    versionId: bigVersion,
    error: { code: 'VERIFY_FAILED!', message: '校验失败，详见 http://10.0.0.1/secret 与本地路径 /var/log/agent.log' },
    failedPaths: ['/etc/passwd', 42, 'not-in-manifest', 'f/01.txt', ...BIG_MANIFEST.map(entry => entry.path)],
  })
  assert.equal(failed.status, 200, failed.text)
  const failRow = restoreJobRow(failJob.body.data.restoreJob.id)
  assert.equal(failRow.status, '恢复失败')
  const error = JSON.parse(failRow.error_json)
  assert.equal(error.code, 'ORIGINAL_FAILED', '非法错误码必须回退到安全默认码')
  assert.ok(error.message.includes('[REDACTED_URL]'), '失败信息必须脱敏 URL')
  assert.ok(!error.message.includes('http://10.0.0.1'))
  assert.equal(error.failedPaths.length, 20, 'failedPaths 最多 20 项')
  assert.deepEqual(error.failedPaths, BIG_MANIFEST.slice(0, 20).map(entry => entry.path))
  assert.ok(error.failedPaths.every(item => BIG_MANIFEST.some(entry => entry.path === item)), 'failedPaths 必须限批次清单内的相对路径')

  const malformed = await createOriginal(bigVersion, { key: 'original-failed-malformed-1', paths: ['f/01.txt'], manifestDigest: BIG_MANIFEST_DIGEST })
  const malformedAck = await ack(malformed.body.data.commandId, 'FAILED', {
    commandId: malformed.body.data.commandId,
    error: { code: 'IO_ERROR', message: '写入失败' },
    failedPaths: 'docs',
  })
  assert.equal(malformedAck.status, 409)
  assert.equal(malformedAck.body.code, 'ORIGINAL_ACK_INVALID')
}, { timeout: 60_000 })

test('目标节点约束：未上报下载根、停用与缺失目标节点均拒绝', async () => {
  const versionId = await createVersion({ label: 'target-node' })
  const missing = await request(server, 'POST', `/api/v1/backup-sets/${versionId}/restore-originals`, {
    cookie: admin.cookie, csrf: admin.csrf,
    body: { mode: 'original', manifestDigest: MANIFEST_DIGEST, paths: ['docs'] },
    key: `original-no-node-${randomUUID()}`,
  })
  assert.equal(missing.status, 400)
  assert.equal(missing.body.code, 'TARGET_NODE_REQUIRED')
  const unknownNode = await createOriginal(versionId, { key: `original-unknown-node-${randomUUID()}`, targetNodeId: 'ghost-agent' })
  assert.equal(unknownNode.status, 404)
  assert.equal(unknownNode.body.code, 'NODE_NOT_FOUND')

  const created = await request(server, 'POST', '/api/v1/nodes', {
    cookie: admin.cookie, csrf: admin.csrf,
    body: { id: 'secondary-agent', name: '未上报下载根节点', sourceRoots: [server.source] },
  })
  assert.equal(created.status, 201, created.text)
  const noRoot = await createOriginal(versionId, { key: `original-no-root-${randomUUID()}`, targetNodeId: 'secondary-agent' })
  assert.equal(noRoot.status, 409)
  assert.equal(noRoot.body.code, 'DOWNLOAD_ROOT_REQUIRED')

  server.db.prepare("UPDATE nodes SET enabled=0 WHERE id='mvp-agent'").run()
  const disabled = await createOriginal(versionId, { key: `original-disabled-${randomUUID()}` })
  assert.equal(disabled.status, 409)
  assert.equal(disabled.body.code, 'NODE_DISABLED')
  server.db.prepare("UPDATE nodes SET enabled=1 WHERE id='mvp-agent'").run()
  assert.equal((await createOriginal(versionId, { key: `original-restored-node-${randomUUID()}` })).status, 202)
}, { timeout: 60_000 })

test('越权拒绝：非归属用户按资源隐藏，缺节点归属时拒绝创建', async () => {
  const versionId = await createVersion({ label: 'permissions' })
  const outsider = await login(server, await createUser(server, admin, {
    email: 'original-outsider@example.test', name: '无关用户', nodeIds: [], accountIds: [],
  }))
  const hidden = await request(server, 'POST', `/api/v1/backup-sets/${versionId}/restore-originals`, {
    cookie: outsider.cookie, csrf: outsider.csrf,
    body: { mode: 'original', targetNodeId: 'mvp-agent', manifestDigest: MANIFEST_DIGEST, paths: ['docs'] },
    key: `original-outsider-${randomUUID()}`,
  })
  assert.equal(hidden.status, 404)
  assert.equal(hidden.body.code, 'VERSION_NOT_FOUND')

  const ownerUser = await createUser(server, admin, {
    email: 'original-owner@example.test', name: '任务归属用户', nodeIds: [], accountIds: [accountId],
  })
  const owner = await login(server, ownerUser)
  server.db.prepare('UPDATE backup_tasks SET owner_user_id=? WHERE id=?').run(ownerUser.id, taskId)
  const denied = await request(server, 'POST', `/api/v1/backup-sets/${versionId}/restore-originals`, {
    cookie: owner.cookie, csrf: owner.csrf,
    body: { mode: 'original', targetNodeId: 'mvp-agent', manifestDigest: MANIFEST_DIGEST, paths: ['docs'] },
    key: `original-owner-${randomUUID()}`,
  })
  assert.equal(denied.status, 403)
  assert.equal(denied.body.code, 'PERMISSION_DENIED')
  const adminUserId = server.db.prepare("SELECT id FROM users WHERE email='admin@example.test'").get().id
  server.db.prepare('UPDATE backup_tasks SET owner_user_id=? WHERE id=?').run(adminUserId, taskId)
  server.db.prepare('UPDATE storage_accounts SET owner_user_id=? WHERE id=?').run(adminUserId, accountId)
}, { timeout: 60_000 })

test('幂等重放前复核当前归属与恢复权限：资源转移后拒绝旧账号并保留正常重放与键冲突', async () => {
  const readOwner = (table, id) => server.db.prepare(`SELECT owner_user_id FROM ${table} WHERE id=?`).get(id)?.owner_user_id ?? null
  const setOwner = (table, id, userId) => server.db.prepare(`UPDATE ${table} SET owner_user_id=? WHERE id=?`).run(userId, id)
  const originalOwners = {
    task: readOwner('backup_tasks', taskId),
    account: readOwner('storage_accounts', accountId),
    sourceNode: readOwner('nodes', 'mvp-agent'),
    targetNode: null,
  }
  let replayUser = null
  try {
    const createdNode = await request(server, 'POST', '/api/v1/nodes', {
      cookie: admin.cookie, csrf: admin.csrf,
      body: { id: 'replay-target', name: '幂等重放目标节点', sourceRoots: [server.source] },
    })
    assert.equal(createdNode.status, 201, createdNode.text)
    server.db.prepare('UPDATE nodes SET download_root=?,enabled=1 WHERE id=?').run(downloadRoot, 'replay-target')
    originalOwners.targetNode = readOwner('nodes', 'replay-target')

    replayUser = await createUser(server, admin, {
      email: `original-replay-${randomUUID()}@example.test`, name: '幂等重放归属用户',
      nodeIds: ['mvp-agent', 'replay-target'], accountIds: [accountId],
    })
    const owner = await login(server, replayUser)
    setOwner('backup_tasks', taskId, replayUser.id)

    const versionId = await createVersion({ label: 'replay-ownership' })
    const key = 'original-replay-ownership-1'
    const first = await createOriginal(versionId, { key, session: owner, targetNodeId: 'replay-target' })
    assert.equal(first.status, 202, first.text)
    const firstCommandId = first.body.data.commandId

    const replay = await createOriginal(versionId, { key, session: owner, targetNodeId: 'replay-target' })
    assert.equal(replay.status, 202, replay.text)
    assert.equal(replay.headers.get('idempotent-replay'), 'true')
    assert.deepEqual(replay.body.data, first.body.data)

    const conflict = await createOriginal(versionId, {
      key, session: owner, targetNodeId: 'replay-target', paths: ['z-last.txt'],
    })
    assert.equal(conflict.status, 409)
    assert.equal(conflict.body.code, 'IDEMPOTENCY_CONFLICT')

    const assertRejectedReplay = async (label, status, code) => {
      const denied = await createOriginal(versionId, { key, session: owner, targetNodeId: 'replay-target' })
      assert.equal(denied.status, status, `${label}: ${denied.text}`)
      assert.equal(denied.body.code, code, label)
      assert.ok(!denied.text.includes(firstCommandId), `${label} 不得向旧账号返回历史响应`)
      assert.equal(denied.body.data, undefined, label)
    }

    setOwner('backup_tasks', taskId, originalOwners.task)
    await assertRejectedReplay('任务归属转移', 404, 'VERSION_NOT_FOUND')
    setOwner('backup_tasks', taskId, replayUser.id)
    const taskRestored = await createOriginal(versionId, { key, session: owner, targetNodeId: 'replay-target' })
    assert.equal(taskRestored.status, 202, taskRestored.text)
    assert.equal(taskRestored.headers.get('idempotent-replay'), 'true')

    setOwner('storage_accounts', accountId, originalOwners.account)
    await assertRejectedReplay('账号归属转移', 404, 'ACCOUNT_NOT_FOUND')
    setOwner('storage_accounts', accountId, replayUser.id)

    setOwner('nodes', 'mvp-agent', originalOwners.sourceNode)
    await assertRejectedReplay('源节点归属转移', 403, 'PERMISSION_DENIED')
    setOwner('nodes', 'mvp-agent', replayUser.id)

    setOwner('nodes', 'replay-target', originalOwners.targetNode)
    await assertRejectedReplay('目标节点归属转移', 404, 'NODE_NOT_FOUND')
    setOwner('nodes', 'replay-target', replayUser.id)

    const restored = await createOriginal(versionId, { key, session: owner, targetNodeId: 'replay-target' })
    assert.equal(restored.status, 202, restored.text)
    assert.equal(restored.headers.get('idempotent-replay'), 'true')
    assert.deepEqual(restored.body.data, first.body.data)
  } finally {
    setOwner('backup_tasks', taskId, originalOwners.task)
    setOwner('storage_accounts', accountId, originalOwners.account)
    setOwner('nodes', 'mvp-agent', originalOwners.sourceNode)
    if (originalOwners.targetNode !== null || server.db.prepare("SELECT 1 AS present FROM nodes WHERE id='replay-target'").get()) {
      setOwner('nodes', 'replay-target', originalOwners.targetNode)
    }
  }
}, { timeout: 60_000 })
