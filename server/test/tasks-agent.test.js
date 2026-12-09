import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { bootstrapAccountId, createUser, enrollAgent, login, request, startTestServer, validTask } from './helpers.js'
import { dispatchDueTasks } from '../src/scheduler.js'

let server, admin, agentToken, accountId, appliedTaskId

before(async () => {
  server = await startTestServer()
  admin = await login(server)
  accountId = await bootstrapAccountId(server)
})
after(async () => { await server.cleanup() })

async function createTask(overrides = {}, key = `task-${crypto.randomUUID()}`) {
  const body = validTask(server, { targetAccountId: accountId, ...overrides })
  const response = await request(server, 'POST', '/api/v1/backup-tasks', { cookie: admin.cookie, csrf: admin.csrf, body, key })
  assert.equal(response.status, 201, response.text)
  return { id: response.body.data.task.id, body, response }
}

async function applyAndEnable(taskId, enable = true) {
  const apply = await request(server, 'POST', `/api/v1/backup-tasks/${taskId}/apply`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  assert.equal(apply.status, 202, apply.text)
  const versionBeforeReplay = server.db.prepare('SELECT config_version FROM nodes WHERE id=?').get('mvp-agent').config_version
  const repeatedApply = await request(server, 'POST', `/api/v1/backup-tasks/${taskId}/apply`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  assert.equal(repeatedApply.status, 202)
  assert.equal(repeatedApply.body.data.configVersion, apply.body.data.configVersion)
  assert.equal(repeatedApply.body.data.idempotent, true)
  assert.equal(server.db.prepare('SELECT config_version FROM nodes WHERE id=?').get('mvp-agent').config_version, versionBeforeReplay)
  const pulled = await request(server, 'POST', '/api/agent/v1/config/pull', { token: agentToken, body: { nodeId: 'mvp-agent' } })
  assert.equal(pulled.status, 200, pulled.text)
  assert.ok(Number.isSafeInteger(pulled.body.data.configVersion))
  const task = pulled.body.data.tasks.find(item => item.id === taskId)
  assert.ok(task)
  assert.ok(Number.isSafeInteger(task.configVersion))
  const ack = await request(server, 'POST', '/api/agent/v1/config/ack', {
    token: agentToken, body: { nodeId: 'mvp-agent', taskId, configVersion: task.configVersion, status: 'APPLIED' },
  })
  assert.equal(ack.status, 200, ack.text)
  if (enable) {
    const enabled = await request(server, 'POST', `/api/v1/backup-tasks/${taskId}/enable`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
    assert.equal(enabled.status, 200, enabled.text)
    assert.ok(Number.isFinite(Date.parse(enabled.body.data.task.nextRun)))
  }
}

async function createRun(taskId = appliedTaskId, key = `run-${crypto.randomUUID()}`) {
  const response = await request(server, 'POST', `/api/v1/backup-tasks/${taskId}/runs`, { cookie: admin.cookie, csrf: admin.csrf, body: {}, key })
  assert.equal(response.status, 202, response.text)
  return response.body.data.run
}

async function eventBatch(runId, events, batchId = `batch-${crypto.randomUUID()}`) {
  return request(server, 'POST', '/api/agent/v1/runs/events:batch', {
    token: agentToken, body: { nodeId: 'mvp-agent', batchId, events: events.map(event => ({ occurredAt: new Date().toISOString(), payload: {}, ...event, runId })) },
  })
}

function successEvent(sequence, runId) {
  return {
    sequence, type: 'RUN_SUCCEEDED', occurredAt: new Date().toISOString(),
    payload: {
      versionId: runId, createdAt: new Date().toISOString(), sizeBytes: 1024, fileCount: 2,
      verification: '强核验', manifestDigest: `sha256:${'a'.repeat(64)}`, summary: '完整回读核验通过',
      manifest: [{ path: 'data', files: 2, sizeBytes: 1024 }],
    },
  }
}

test('Agent 一次性注册、节点身份、心跳与整数版本契约', async () => {
  const enrolled = await request(server, 'POST', '/api/agent/v1/enroll', {
    body: { nodeId: 'mvp-agent', enrollmentToken: 'test-bootstrap-enrollment-token-123456789', protocolVersion: '1.0' },
  })
  assert.equal(enrolled.status, 200, enrolled.text)
  assert.equal(enrolled.body.data.node.id, 'mvp-agent')
  assert.equal(enrolled.body.data.configVersion, 0)
  assert.ok(Number.isSafeInteger(enrolled.body.data.configVersion))
  agentToken = enrolled.body.data.agentToken
  const reused = await request(server, 'POST', '/api/agent/v1/enroll', {
    body: { nodeId: 'mvp-agent', enrollmentToken: 'test-bootstrap-enrollment-token-123456789', protocolVersion: '1.0' },
  })
  assert.equal(reused.status, 401)
  const mismatch = await request(server, 'POST', '/api/agent/v1/heartbeat', {
    token: agentToken, body: { nodeId: 'other-node', protocolVersion: '1.0', agentVersion: '1.0.0', provider: { type: 'local-fs', status: '可用' }, configVersion: 0, appliedVersion: 0 },
  })
  assert.equal(mismatch.status, 403)
  assert.equal(mismatch.body.code, 'NODE_IDENTITY_MISMATCH')
  const badToken = await request(server, 'POST', '/api/agent/v1/config/pull', { token: 'invalid-agent-token-1234567890', body: { nodeId: 'mvp-agent' } })
  assert.equal(badToken.status, 401)
  const badVersion = await request(server, 'POST', '/api/agent/v1/heartbeat', {
    token: agentToken, body: { nodeId: 'mvp-agent', protocolVersion: '1.0', provider: { type: 'local-fs', status: '可用' }, configVersion: 'v0', appliedVersion: 0 },
  })
  assert.equal(badVersion.status, 400)
  const heartbeat = await request(server, 'POST', '/api/agent/v1/heartbeat', {
    token: agentToken, body: { nodeId: 'mvp-agent', protocolVersion: '1.0', agentVersion: '1.0.0', provider: { type: 'local-fs', status: '可用' }, configVersion: 0, appliedVersion: 0 },
  })
  assert.equal(heartbeat.status, 200, heartbeat.text)
  assert.equal(heartbeat.body.data.configVersion, 0)
  const advanced = await request(server, 'POST', '/api/agent/v1/heartbeat', {
    token: agentToken, body: { nodeId: 'mvp-agent', protocolVersion: '1.0', agentVersion: '1.0.0', provider: { type: 'local-fs', status: '可用' }, configVersion: 15, appliedVersion: 15 },
  })
  assert.equal(advanced.status, 200, advanced.text)
  assert.equal(server.db.prepare("SELECT applied_version FROM nodes WHERE id='mvp-agent'").get().applied_version, 15)
  await request(server, 'POST', '/api/agent/v1/heartbeat', {
    token: agentToken, body: { nodeId: 'mvp-agent', protocolVersion: '1.0', agentVersion: '1.0.0', provider: { type: 'local-fs', status: '可用' }, configVersion: 15, appliedVersion: 7 },
  })
  assert.equal(server.db.prepare("SELECT applied_version FROM nodes WHERE id='mvp-agent'").get().applied_version, 15)
  const workspace = (await request(server, 'GET', '/api/v1/workspace', { cookie: admin.cookie })).body.data
  assert.equal(workspace.accounts[0].status, '可用')
})

test('任务创建幂等、ACK 前禁止运行，停用后禁止手动运行', async () => {
  const created = await createTask({ name: '主任务', subdirectory: 'daily' }, 'create-task-once')
  appliedTaskId = created.id
  const replay = await request(server, 'POST', '/api/v1/backup-tasks', { cookie: admin.cookie, csrf: admin.csrf, body: created.body, key: 'create-task-once' })
  assert.equal(replay.status, 201)
  assert.equal(replay.body.data.task.id, appliedTaskId)
  assert.equal(replay.headers.get('idempotent-replay'), 'true')
  const conflict = await request(server, 'POST', '/api/v1/backup-tasks', {
    cookie: admin.cookie, csrf: admin.csrf, body: validTask(server, { targetAccountId: accountId, name: '不同请求' }), key: 'create-task-once',
  })
  assert.equal(conflict.status, 409)
  assert.equal(conflict.body.code, 'IDEMPOTENCY_CONFLICT')
  const earlyEnable = await request(server, 'POST', `/api/v1/backup-tasks/${appliedTaskId}/enable`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  assert.equal(earlyEnable.status, 409)
  const earlyRun = await request(server, 'POST', `/api/v1/backup-tasks/${appliedTaskId}/runs`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  assert.equal(earlyRun.status, 409)
  await applyAndEnable(appliedTaskId, false)
  const disabled = await request(server, 'POST', `/api/v1/backup-tasks/${appliedTaskId}/disable`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  assert.equal(disabled.status, 200, disabled.text)
  const disabledRun = await request(server, 'POST', `/api/v1/backup-tasks/${appliedTaskId}/runs`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  assert.equal(disabledRun.status, 409)
  assert.equal(disabledRun.body.code, 'TASK_DISABLED')
  const enabled = await request(server, 'POST', `/api/v1/backup-tasks/${appliedTaskId}/enable`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  assert.equal(enabled.status, 200)
  const badAck = await request(server, 'POST', '/api/agent/v1/config/ack', {
    token: agentToken, body: { nodeId: 'mvp-agent', taskId: appliedTaskId, configVersion: 'v1', status: 'APPLIED' },
  })
  assert.equal(badAck.status, 400)
})

test('运行幂等；只有 PENDING 可中心取消，已交付只记录取消意图', async () => {
  const run = await createRun(appliedTaskId, 'run-idem-1')
  const replay = await request(server, 'POST', `/api/v1/backup-tasks/${appliedTaskId}/runs`, { cookie: admin.cookie, csrf: admin.csrf, body: {}, key: 'run-idem-1' })
  assert.equal(replay.body.data.run.id, run.id)
  const conflict = await request(server, 'POST', `/api/v1/backup-tasks/${appliedTaskId}/runs`, { cookie: admin.cookie, csrf: admin.csrf, body: { different: true }, key: 'run-idem-1' })
  assert.equal(conflict.status, 409)
  const pendingCancel = await request(server, 'POST', `/api/v1/backup-runs/${run.id}/cancel`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  assert.equal(pendingCancel.body.data.run.status, 'CANCELLED')
  assert.equal(server.db.prepare('SELECT status FROM commands WHERE run_id=?').get(run.id).status, 'CANCELLED')

  const delivered = await createRun()
  const pulled = await request(server, 'POST', '/api/agent/v1/commands/pull', { token: agentToken, body: { nodeId: 'mvp-agent' } })
  assert.ok(pulled.body.data.commands.some(command => command.payload.runId === delivered.id))
  const cancel = await request(server, 'POST', `/api/v1/backup-runs/${delivered.id}/cancel`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  assert.equal(cancel.status, 202)
  assert.equal(cancel.body.data.run.cancelRequested, true)
  assert.notEqual(cancel.body.data.run.status, 'CANCELLED')
  assert.equal(server.db.prepare('SELECT status FROM commands WHERE run_id=?').get(delivered.id).status, 'DELIVERED')
})

test('乱序事件连续归并、强核验版本、重报幂等、冲突与终态不降级', async () => {
  const run = await createRun()
  const seq2 = successEvent(2, run.id)
  const first = await eventBatch(run.id, [seq2], 'out-of-order-batch')
  assert.equal(first.status, 200, first.text)
  assert.equal(first.body.data.runs[0].highestContiguousSequence, 0)
  assert.equal((await request(server, 'GET', `/api/v1/backup-runs/${run.id}`, { cookie: admin.cookie })).body.data.run.status, 'QUEUED')
  const started = { sequence: 1, type: 'RUN_STARTED', occurredAt: new Date().toISOString(), payload: { message: '开始' } }
  const second = await eventBatch(run.id, [started])
  assert.equal(second.body.data.runs[0].highestContiguousSequence, 2)
  const finished = await request(server, 'GET', `/api/v1/backup-runs/${run.id}`, { cookie: admin.cookie })
  assert.equal(finished.body.data.run.status, 'SUCCEEDED')
  const version = server.db.prepare('SELECT * FROM backup_sets WHERE run_id=?').get(run.id)
  assert.equal(version.id, run.id)
  assert.equal(version.verification, '强核验')
  const exactReplay = await eventBatch(run.id, [seq2], 'out-of-order-batch')
  assert.deepEqual(exactReplay.body.data, first.body.data)
  const duplicate = await eventBatch(run.id, [started])
  assert.equal(duplicate.body.data.results[0].status, 'DUPLICATE')
  const conflict = await eventBatch(run.id, [{ sequence: 1, type: 'RUN_FAILED', payload: { message: '篡改' } }])
  assert.equal(conflict.status, 409)
  assert.equal(conflict.body.code, 'EVENT_SEQUENCE_CONFLICT')
  assert.equal(server.db.prepare('SELECT event_type FROM run_events WHERE run_id=? AND sequence=1').get(run.id).event_type, 'RUN_STARTED')
  const late = await eventBatch(run.id, [{ sequence: 3, type: 'PROGRESS', payload: { stage: '迟到的上传进度' } }])
  assert.equal(late.status, 200)
  assert.equal((await request(server, 'GET', `/api/v1/backup-runs/${run.id}`, { cookie: admin.cookie })).body.data.run.status, 'SUCCEEDED')
  const versions = await request(server, 'GET', '/api/v1/backup-sets', { cookie: admin.cookie })
  assert.ok(versions.body.data.items.some(item => item.id === run.id && item.runId === run.id))

  const weakRun = await createRun()
  const weak = successEvent(1, weakRun.id)
  weak.payload.manifestDigest = 'not-a-digest'
  const rejected = await eventBatch(weakRun.id, [weak])
  assert.equal(rejected.body.data.results[0].status, 'REJECTED')
  assert.equal(rejected.body.data.results[0].reason, 'VERSION_EVIDENCE_INVALID')
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM backup_sets WHERE run_id=?').get(weakRun.id).count, 0)
})

test('100 次终态重报与乱序补齐只归并一次，同批冲突返回 409 并回滚', async () => {
  const run = await createRun()
  const terminal = successEvent(100, run.id)
  const deferred = await eventBatch(run.id, [terminal], 'hundred-terminal-first')
  assert.equal(deferred.status, 200, deferred.text)
  assert.equal(deferred.body.data.runs[0].highestContiguousSequence, 0)
  const preceding = Array.from({ length: 99 }, (_, index) => ({
    sequence: index + 1,
    type: index === 0 ? 'RUN_STARTED' : 'PROGRESS',
    payload: { stage: `连续事件 ${index + 1}` },
  }))
  const filled = await eventBatch(run.id, preceding.toReversed(), 'hundred-out-of-order-fill')
  assert.equal(filled.status, 200, filled.text)
  assert.equal(filled.body.data.runs[0].highestContiguousSequence, 100)
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const replay = await eventBatch(run.id, [terminal], `hundred-replay-${attempt}`)
    assert.equal(replay.status, 200, replay.text)
    assert.equal(replay.body.data.results[0].status, 'DUPLICATE')
  }
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM run_events WHERE run_id=?').get(run.id).count, 100)
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM backup_sets WHERE run_id=?').get(run.id).count, 1)
  assert.equal((await request(server, 'GET', `/api/v1/backup-runs/${run.id}`, { cookie: admin.cookie })).body.data.run.status, 'SUCCEEDED')

  const conflict = await eventBatch(run.id, [
    { sequence: 101, type: 'PROGRESS', payload: { stage: '同事务不得残留' } },
    { sequence: 1, type: 'RUN_FAILED', payload: { message: '同键异内容' } },
  ], 'hundred-conflicting-batch')
  assert.equal(conflict.status, 409)
  assert.equal(conflict.body.code, 'EVENT_SEQUENCE_CONFLICT')
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM run_events WHERE run_id=? AND sequence=101').get(run.id).count, 0)
  assert.equal(server.db.prepare('SELECT event_type FROM run_events WHERE run_id=? AND sequence=1').get(run.id).event_type, 'RUN_STARTED')
})

test('UNKNOWN 不被进度降级，命令终态不可改写', async () => {
  const run = await createRun()
  const pulled = await request(server, 'POST', '/api/agent/v1/commands/pull', { token: agentToken, body: { nodeId: 'mvp-agent' } })
  const command = pulled.body.data.commands.find(item => item.payload.runId === run.id)
  assert.ok(command)
  const accepted = await request(server, 'POST', `/api/agent/v1/commands/${command.id}/ack`, {
    token: agentToken, body: { nodeId: 'mvp-agent', status: 'ACCEPTED', message: '收到', payload: {} },
  })
  assert.equal(accepted.status, 200)
  await eventBatch(run.id, [{ sequence: 1, type: 'RUN_UNKNOWN', payload: { message: '上传结果未知' } }])
  await eventBatch(run.id, [{ sequence: 2, type: 'PROGRESS', payload: { stage: '迟到进度' } }])
  assert.equal((await request(server, 'GET', `/api/v1/backup-runs/${run.id}`, { cookie: admin.cookie })).body.data.run.status, 'UNKNOWN')
  const completed = await request(server, 'POST', `/api/agent/v1/commands/${command.id}/ack`, {
    token: agentToken, body: { nodeId: 'mvp-agent', status: 'COMPLETED', message: '无法确认', payload: {} },
  })
  assert.equal(completed.status, 200)
  const downgrade = await request(server, 'POST', `/api/agent/v1/commands/${command.id}/ack`, {
    token: agentToken, body: { nodeId: 'mvp-agent', status: 'FAILED', message: '篡改终态', payload: {} },
  })
  assert.equal(downgrade.status, 409)
})

test('恢复携带非空 subdirectory，完成仅待复核；锁定和保留策略真实更新', async () => {
  const version = server.db.prepare('SELECT * FROM backup_sets ORDER BY created_at LIMIT 1').get()
  assert.ok(version)
  for (const targetPath of ['/absolute/path', '../escape', 'a/../../escape', 'a\\b']) {
    const denied = await request(server, 'POST', `/api/v1/backup-sets/${version.id}/restore-jobs`, {
      cookie: admin.cookie, csrf: admin.csrf, body: { targetPath },
    })
    assert.equal(denied.status, 400)
  }
  const restored = await request(server, 'POST', `/api/v1/backup-sets/${version.id}/restore-jobs`, {
    cookie: admin.cookie, csrf: admin.csrf, body: { targetPath: 'restore/job-1' }, key: 'restore-idem-1',
  })
  assert.equal(restored.status, 202, restored.text)
  const restoreId = restored.body.data.restoreJob.id
  const replay = await request(server, 'POST', `/api/v1/backup-sets/${version.id}/restore-jobs`, {
    cookie: admin.cookie, csrf: admin.csrf, body: { targetPath: 'restore/job-1' }, key: 'restore-idem-1',
  })
  assert.equal(replay.body.data.restoreJob.id, restoreId)
  const commands = await request(server, 'POST', '/api/agent/v1/commands/pull', { token: agentToken, body: { nodeId: 'mvp-agent' } })
  const command = commands.body.data.commands.find(item => item.type === 'RESTORE' && item.payload.restoreJobId === restoreId)
  assert.ok(command)
  assert.equal(command.payload.subdirectory, 'daily')
  assert.equal(command.payload.targetPath, 'restore/job-1')
  const earlyReview = await request(server, 'POST', `/api/v1/restore-jobs/${restoreId}/review`, { cookie: admin.cookie, csrf: admin.csrf, body: { conclusion: 'PASS', note: '过早' } })
  assert.equal(earlyReview.status, 409)
  const completed = await request(server, 'POST', `/api/agent/v1/commands/${command.id}/ack`, {
    token: agentToken, body: { nodeId: 'mvp-agent', status: 'COMPLETED', message: '暂存恢复完成', payload: {} },
  })
  assert.equal(completed.status, 200)
  const pending = await request(server, 'GET', `/api/v1/restore-jobs/${restoreId}`, { cookie: admin.cookie })
  assert.equal(pending.body.data.restoreJob.status, '待人工复核')
  for (const conclusion of ['FAILED', 'TRUE', '不通过', 'pass', 'PASS FAIL', 'FAIL+']) {
    const invalid = await request(server, 'POST', `/api/v1/restore-jobs/${restoreId}/review`, {
      cookie: admin.cookie, csrf: admin.csrf, body: { conclusion, note: '未知枚举不得 fail-open' },
    })
    assert.equal(invalid.status, 400, `${conclusion} 必须被拒绝`)
    assert.equal(invalid.body.code, 'INVALID_REVIEW_CONCLUSION')
  }
  const stillPending = await request(server, 'GET', `/api/v1/restore-jobs/${restoreId}`, { cookie: admin.cookie })
  assert.equal(stillPending.body.data.restoreJob.reviewed, false)
  assert.equal(stillPending.body.data.restoreJob.status, '待人工复核')
  const reviewed = await request(server, 'POST', `/api/v1/restore-jobs/${restoreId}/review`, { cookie: admin.cookie, csrf: admin.csrf, body: { conclusion: ' PASS ', note: '逐文件核对通过' } })
  assert.equal(reviewed.body.data.restoreJob.status, '已完成')
  assert.equal(reviewed.body.data.restoreJob.reviewed, true)
  assert.equal(reviewed.body.data.restoreJob.conclusion, 'PASS')
  const failedRestore = await request(server, 'POST', `/api/v1/backup-sets/${version.id}/restore-jobs`, {
    cookie: admin.cookie, csrf: admin.csrf, body: { targetPath: 'restore/job-fail' }, key: 'restore-idem-fail',
  })
  const failedRestoreId = failedRestore.body.data.restoreJob.id
  const failedCommands = await request(server, 'POST', '/api/agent/v1/commands/pull', { token: agentToken, body: { nodeId: 'mvp-agent' } })
  const failedCommand = failedCommands.body.data.commands.find(item => item.type === 'RESTORE' && item.payload.restoreJobId === failedRestoreId)
  await request(server, 'POST', `/api/agent/v1/commands/${failedCommand.id}/ack`, {
    token: agentToken, body: { nodeId: 'mvp-agent', status: 'COMPLETED', message: '暂存恢复完成', payload: {} },
  })
  const failedReview = await request(server, 'POST', `/api/v1/restore-jobs/${failedRestoreId}/review`, {
    cookie: admin.cookie, csrf: admin.csrf, body: { conclusion: 'FAIL ', note: 'trim 后必须仍是失败' },
  })
  assert.equal(failedReview.status, 200)
  assert.equal(failedReview.body.data.restoreJob.status, '复核未通过')
  assert.equal(failedReview.body.data.restoreJob.conclusion, 'FAIL')
  const locked = await request(server, 'POST', `/api/v1/backup-sets/${version.id}/lock`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  assert.equal(locked.body.data.locked, true)
  const unlocked = await request(server, 'POST', `/api/v1/backup-sets/${version.id}/unlock`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  assert.equal(unlocked.body.data.locked, false)
  await request(server, 'POST', `/api/v1/backup-tasks/${appliedTaskId}/disable`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  const beforeRetention = server.db.prepare('SELECT desired_version,revision FROM backup_tasks WHERE id=?').get(appliedTaskId)
  const retention = await request(server, 'PATCH', `/api/v1/retention/${appliedTaskId}`, {
    cookie: admin.cookie, csrf: admin.csrf,
    headers: { 'If-Match': String(beforeRetention.desired_version) },
    body: { keepLast: 9, minDays: 30, protectLatest: true },
  })
  assert.equal(retention.status, 200, retention.text)
  assert.equal(retention.body.data.keepLast, 9)
  const afterRetention = server.db.prepare('SELECT revision,desired_version,config_status,enabled FROM backup_tasks WHERE id=?').get(appliedTaskId)
  assert.equal(afterRetention.revision, beforeRetention.revision + 1)
  assert.ok(afterRetention.desired_version > beforeRetention.desired_version)
  assert.equal(afterRetention.config_status, '待应用')
  assert.equal(afterRetention.enabled, 0)
  const stale = await request(server, 'PATCH', `/api/v1/retention/${appliedTaskId}`, {
    cookie: admin.cookie, csrf: admin.csrf,
    headers: { 'If-Match': String(beforeRetention.desired_version) },
    body: { keepLast: 10, minDays: 31, protectLatest: false },
  })
  assert.equal(stale.status, 409)
  assert.equal(stale.body.code, 'DESIRED_VERSION_CONFLICT')
  const reapplied = server.db.prepare('SELECT desired_version FROM backup_tasks WHERE id=?').get(appliedTaskId)
  server.db.prepare("UPDATE backup_tasks SET config_status='已应用',apply_requested=1,applied_version=?,enabled=1 WHERE id=?")
    .run(reapplied.desired_version, appliedTaskId)
})

test('调度使用 occurrence 唯一键并推进 nextRun', async () => {
  const past = new Date(Date.now() - 60000).toISOString()
  server.db.prepare('UPDATE backup_tasks SET next_run=?,planned_next_run=? WHERE id=?').run(past, past, appliedTaskId)
  const dispatched = dispatchDueTasks(server.db)
  assert.ok(dispatched.length >= 1)
  const run = server.db.prepare('SELECT * FROM backup_runs WHERE occurrence_key=?').get(`scheduled:${past}`)
  assert.ok(run)
  const task = server.db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(appliedTaskId)
  assert.ok(Date.parse(task.next_run) > Date.parse(past))
})

test('多表业务写入与 audit 同事务，失败不留下半成品或幂等结果', async () => {
  server.db.exec(`CREATE TRIGGER reject_audit BEFORE INSERT ON audit_logs WHEN NEW.action IN ('创建备份任务','手动执行备份','发起暂存恢复') BEGIN SELECT RAISE(ABORT,'audit rejected'); END`)
  try {
    const body = validTask(server, { targetAccountId: accountId, name: '必须回滚的任务' })
    const task = await request(server, 'POST', '/api/v1/backup-tasks', { cookie: admin.cookie, csrf: admin.csrf, body, key: 'rollback-task' })
    assert.equal(task.status, 500)
    assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM backup_tasks WHERE name=?').get(body.name).count, 0)
    assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM idempotency_keys WHERE key=?').get('rollback-task').count, 0)
    const beforeRuns = server.db.prepare('SELECT COUNT(*) AS count FROM backup_runs').get().count
    const run = await request(server, 'POST', `/api/v1/backup-tasks/${appliedTaskId}/runs`, { cookie: admin.cookie, csrf: admin.csrf, body: {}, key: 'rollback-run' })
    assert.equal(run.status, 500)
    assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM backup_runs').get().count, beforeRuns)
    const version = server.db.prepare('SELECT * FROM backup_sets ORDER BY created_at LIMIT 1').get()
    const beforeRestores = server.db.prepare('SELECT COUNT(*) AS count FROM restore_jobs').get().count
    const restore = await request(server, 'POST', `/api/v1/backup-sets/${version.id}/restore-jobs`, { cookie: admin.cookie, csrf: admin.csrf, body: { targetPath: 'restore/rollback' }, key: 'rollback-restore' })
    assert.equal(restore.status, 500)
    assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM restore_jobs').get().count, beforeRestores)
  } finally { server.db.exec('DROP TRIGGER reject_audit') }
})
