import test, { before, after, describe } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { closeDatabase, openDatabase } from '../src/db.js'
import { bootstrapAccountId, createUser, enrollAgent, login, request, startTestServer, validTask } from './helpers.js'
import { dispatchDueTasks } from '../src/scheduler.js'
import { ensureProviderRegistrySchema } from '../src/services/provider-registry.js'
import { ensureUserAlertsSchema } from '../src/services/user-alerts.js'
import { receiveEventBatch, ackCommand } from '../src/services/agent.js'
import { createDownloadRestore, createRestore, createRun as createProductionRun, downloadObjectsForVersion, setVersionLock, updateDownloadRestoreForAck } from '../src/services/control.js'
import { deleteBackupVersion, enqueueBackupVersionDeletion, enqueueTaskRetentionCleanup } from '../src/services/backup-delete.js'

let server, admin, agentToken, accountId, appliedTaskId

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

// 原 HTTP 回归完整保留失败语义：需要 TCP 监听的环境被拒绝时整套如实
// 失败，不跳过、不隐藏。端口无关的 P0-2 函数级回归独立在组外，可用
// --test-name-pattern='端口无关' 单独执行。
describe('HTTP 回归（需要 TCP 监听）', () => {
  before(async () => {
    server = await startTestServer()
    admin = await login(server)
    accountId = await bootstrapAccountId(server)
  })
  after(async () => { await server.cleanup() })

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

})

// ---------------------------------------------------------------------------
// P0-2 端口无关回归：直接调用生产函数（receiveEventBatch →
// downloadObjectsForVersion → createDownloadRestore →
// updateDownloadRestoreForAck），全部合成数据，不依赖 TCP 监听。

/** 与 agent/src/backup.js objectsEvidenceDigest 同一投影；固定向量锁定方案。 */
function evidenceDigestOf(objects) {
  const records = objects
    .filter(object => object.kind !== 'descriptor')
    .map(object => [object.path, Number.isSafeInteger(object.sizeBytes) ? object.sizeBytes : null, object.sha256 ?? null])
  const digest = `sha256:${createHash('sha256').update(`backup-objects-evidence/v1\0${JSON.stringify(records)}`).digest('hex')}`
  if (records.length === 2 && records[0][1] === 111 && records[1][1] === 222) {
    assert.equal(digest, 'sha256:b005142573fca3f8f2881e82e9e8ff2cdc61ef77a26db60f9907d32eb3c53361')
  }
  return digest
}

function portFreeFixture() {
  const db = openDatabase(':memory:')
  // 与 createControlPlane 相同的最小 schema 补齐：事件/回执路径会触发告警队列。
  ensureProviderRegistrySchema(db)
  ensureUserAlertsSchema(db)
  const now = new Date().toISOString()
  const organizationId = 'org-p0'
  const nodeId = 'node-p0'
  const accountId = 'account-p0'
  const taskId = 'task-p0'
  const repositoryRoot = '/tmp/synthetic-p0-repository'
  db.prepare('INSERT INTO organizations(id,name,created_at) VALUES(?,?,?)').run(organizationId, 'P0 组织', now)
  db.prepare(`INSERT INTO users(id,organization_id,email,name,role,status,password_hash,totp_secret,created_at,updated_at)
    VALUES(?,?,?,?,'admin','active','synthetic-hash','synthetic-totp',?,?)`)
    .run('user-p0', organizationId, 'p0@example.test', 'P0 用户', now, now)
  db.prepare(`INSERT INTO nodes(id,organization_id,name,source_roots,enabled,status,download_root,created_at,updated_at)
    VALUES(?,?,?,'[]',1,'在线','/synthetic-downloads',?,?)`)
    .run(nodeId, organizationId, 'P0 节点', now, now)
  db.prepare(`INSERT INTO storage_accounts(id,organization_id,name,provider,status,root,config_json,created_at,updated_at)
    VALUES(?,?,?,?,?,?,?,?,?)`)
    .run(accountId, organizationId, 'P0 本地空间', 'local-fs', '可用', repositoryRoot, JSON.stringify({ authGeneration: 0 }), now, now)
  db.prepare(`INSERT INTO backup_tasks(id,organization_id,node_id,name,source_paths,target_account_id,schedule_json,
    verification,package,retention_json,created_at,updated_at)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(taskId, organizationId, nodeId, 'P0 任务', JSON.stringify(['/synthetic-source']), accountId,
      JSON.stringify({ frequency: 'daily', time: '02:30' }), '强核验', '目录打包 · AES-256-GCM',
      JSON.stringify({ keepLast: 3, minDays: 7, protectLatest: true }), now, now)
  const accountSnapshot = {
    rootRef: repositoryRoot,
    authGeneration: 0,
    taskSnapshot: { id: taskId, nodeId, targetAccountId: accountId, name: 'P0 任务', subdirectory: '' },
  }
  return {
    db, organizationId, nodeId, accountId, taskId, accountSnapshot,
    auth: { user: { id: 'user-p0', organizationId, role: 'admin' } },
  }
}

function seedRun(fixture, runId) {
  fixture.db.prepare(`INSERT INTO backup_runs(id,organization_id,task_id,node_id,occurrence_key,trigger_type,status,stage,
    config_version,message,created_at,target_account_id,provider,account_snapshot_json,manual_only)
    VALUES(?,?,?,?,?,?,'QUEUED','等待节点受理',0,'',?,?,?,?,0)`)
    .run(runId, fixture.organizationId, fixture.taskId, fixture.nodeId, `synthetic:${runId}`, 'manual-test',
      new Date().toISOString(), fixture.accountId, 'local-fs', JSON.stringify(fixture.accountSnapshot))
  return fixture.db.prepare('SELECT * FROM nodes WHERE id=?').get(fixture.nodeId)
}

function syntheticObjects(runId, fileCount) {
  const objects = [
    { id: `versions/${runId}/descriptor.json`, name: 'descriptor.json', path: `versions/${runId}/descriptor.json`, kind: 'descriptor' },
    { id: 'objects/aa/bb/m0ffee.bin', name: 'm0ffee.bin', path: 'objects/aa/bb/m0ffee.bin', kind: 'manifest', sha256: `sha256:${'1'.repeat(64)}`, sizeBytes: 111 },
  ]
  for (let index = 0; index < fileCount; index += 1) {
    const hex = `${'2'.repeat(62)}${String(index).padStart(2, '0')}`
    const objectRef = `objects/cc/dd/${hex}.bin`
    objects.push({ id: objectRef, name: `${hex}.bin`, path: objectRef, kind: 'object', sha256: `sha256:${hex}`, sizeBytes: 222 })
  }
  return objects
}

function registerTruncatedVersion(fixture, node, runId, objects, { includeObjects = 2, fileCount } = {}) {
  const now = new Date().toISOString()
  const digest = evidenceDigestOf(objects)
  const bytes = objects.filter(object => object.kind !== 'descriptor')
    .reduce((total, object) => total + object.sizeBytes, 0)
  const response = receiveEventBatch(fixture.db, node, {
    nodeId: node.id,
    batchId: `p0-batch-${runId}`,
    events: [{
      runId,
      sequence: 1,
      type: 'RUN_SUCCEEDED',
      occurredAt: now,
      payload: {
        versionId: runId, createdAt: now,
        sizeBytes: 222 * (fileCount ?? objects.length - 2), fileCount: fileCount ?? objects.length - 2,
        verification: '强核验', manifestDigest: `sha256:${'a'.repeat(64)}`, summary: '合成大目录批次',
        manifest: [], manifestTruncated: true,
        objects: objects.slice(0, includeObjects), objectsTruncated: true,
        objectsTotal: objects.length, objectsDigest: digest, objectsBytes: bytes,
      },
    }],
  })
  assert.equal(response.results[0].status, 'ACCEPTED', JSON.stringify(response))
  return { digest, bytes, total: objects.length }
}

/** 构造只下载回执：descriptor 之外 name/repositoryPath 均为对象引用。 */
function receiptFiles(job, sources, descriptorSize) {
  const targetDir = `${job.targetRoot}/${job.targetPath}`
  return sources.map(source => source.kind === 'descriptor'
    ? {
      name: 'descriptor.json', path: `${targetDir}/descriptor.json`,
      sizeBytes: descriptorSize, sha256: `sha256:${'d'.repeat(64)}`,
      repositoryPath: source.path,
    }
    : {
      name: source.path, path: `${targetDir}/${source.path}`,
      sizeBytes: source.sizeBytes, sha256: source.sha256,
      repositoryPath: source.path,
    })
}

function createDownloadJob(fixture, runId) {
  const created = createDownloadRestore(fixture.db, fixture.auth, runId, {}, `req-${runId}`)
  const job = created.restoreJob
  const command = fixture.db.prepare('SELECT * FROM commands WHERE id=?').get(created.commandId)
  return { job, command }
}

function ackCompleted(fixture, command, payload) {
  return updateDownloadRestoreForAck(fixture.db, command, {
    nodeId: fixture.nodeId, status: 'COMPLETED', message: '合成完成', payload,
  })
}

function assertAckRejected(fixture, command, payload, code) {
  assert.throws(() => ackCompleted(fixture, command, payload), error => {
    assert.equal(error.code, code)
    assert.equal(error.status, 409)
    return true
  }, `应拒绝并返回 ${code}`)
}

test('端口无关：截断索引批次只允许整批下载，截断回执凭备份期证据放行', async () => {
  const fixture = portFreeFixture()
  try {
    const runId = 'run-p0-truncated'
    const node = seedRun(fixture, runId)
    const objects = syntheticObjects(runId, 5)
    const evidence = registerTruncatedVersion(fixture, node, runId, objects)
    const version = fixture.db.prepare('SELECT * FROM backup_sets WHERE id=?').get(runId)
    assert.equal(version.objects_truncated, 1)
    assert.equal(version.manifest_truncated, 1)
    // 事件证据原样持久化在 run_events（无 DB 变更）。
    const persisted = JSON.parse(fixture.db.prepare('SELECT payload_json FROM run_events WHERE run_id=?').get(runId).payload_json)
    assert.equal(persisted.objectsTotal, evidence.total)
    assert.equal(persisted.objectsDigest, evidence.digest)
    assert.equal(persisted.objectsBytes, evidence.bytes)

    // 前端 batchNeedsWholeBatch 契约：本地截断快照返回空白名单。
    const whitelist = downloadObjectsForVersion(fixture.db, version)
    assert.deepEqual(whitelist.objects, [])
    assert.deepEqual(whitelist.objectPaths, [])
    assert.equal(whitelist.objectsComplete, false)
    assert.ok(whitelist.objectLocationReason.includes('只能整批下载'))

    // 索引不完整拒绝单选；默认整批入口仍可用且保留可信 descriptor 入口。
    assert.throws(() => createDownloadRestore(fixture.db, fixture.auth, runId, { files: [{ objectId: objects[1].id }] }, 'req-p0'),
      error => error.code === 'OBJECT_INDEX_INCOMPLETE' && error.status === 409)
    const { job, command } = createDownloadJob(fixture, runId)
    const commandPayload = JSON.parse(command.payload_json)
    assert.equal(commandPayload.includeObjects, true)
    assert.equal(commandPayload.files.length, 1)
    assert.equal(commandPayload.files[0].name, 'descriptor.json')
    assert.equal(commandPayload.expectedComplete, false)

    // 正例：截断回执与备份期证据完全一致，总字节为全量而非前缀合计。
    const descriptorSize = 137
    const sources = [objects[0], objects[1], objects[2], objects[3]]
    const files = receiptFiles(job, sources, descriptorSize)
    ackCompleted(fixture, command, {
      restoreJobId: job.id, versionId: runId, targetDir: files[0].path.slice(0, files[0].path.lastIndexOf('/')),
      files, filesTruncated: true, filesTotal: evidence.total,
      filesOmitted: evidence.total - files.length, filesDigest: evidence.digest,
      bytesTotal: evidence.bytes + descriptorSize,
    })
    const done = fixture.db.prepare('SELECT * FROM restore_jobs WHERE id=?').get(job.id)
    assert.equal(done.status, '已完成')
    const result = JSON.parse(done.result_json)
    assert.equal(result.filesTruncated, true)
    assert.equal(result.filesTotal, evidence.total)
    assert.equal(result.filesOmitted, evidence.total - files.length)
    assert.equal(result.filesDigest, evidence.digest)
    assert.equal(result.bytesTotal, evidence.bytes + descriptorSize, '存储总字节必须是全量字节数而非前缀合计')
  } finally {
    closeDatabase(fixture.db)
  }
})

test('端口无关：截断回执反例——总数、摘要、省略数、前缀冒充与顺序范围', async () => {
  const fixture = portFreeFixture()
  try {
    const runId = 'run-p0-negative'
    const node = seedRun(fixture, runId)
    const objects = syntheticObjects(runId, 5)
    const evidence = registerTruncatedVersion(fixture, node, runId, objects, { includeObjects: 3 })
    const descriptorSize = 137
    const base = () => {
      const { job, command } = createDownloadJob(fixture, runId)
      const sources = [objects[0], objects[1], objects[2], objects[3]]
      const files = receiptFiles(job, sources, descriptorSize)
      return {
        job, command, files,
        payload: {
          restoreJobId: job.id, versionId: runId, targetDir: `${job.targetRoot}/${job.targetPath}`,
          files, filesTruncated: true, filesTotal: evidence.total,
          filesOmitted: evidence.total - files.length, filesDigest: evidence.digest,
          bytesTotal: evidence.bytes + descriptorSize,
        },
      }
    }

    // 文件总数与证据不一致。
    const wrongTotal = base()
    wrongTotal.payload.filesTotal = evidence.total + 1
    assertAckRejected(fixture, wrongTotal.command, wrongTotal.payload, 'DOWNLOAD_ACK_INVALID')
    // 证据摘要不一致。
    const wrongDigest = base()
    wrongDigest.payload.filesDigest = `sha256:${'0'.repeat(64)}`
    assertAckRejected(fixture, wrongDigest.command, wrongDigest.payload, 'DOWNLOAD_ACK_INVALID')
    // 省略数量缺失、非正数或与总数不一致。
    const reportedCount = base().files.length
    for (const filesOmitted of [undefined, 0, -1, evidence.total - reportedCount - 1]) {
      const wrongOmitted = base()
      if (filesOmitted === undefined) delete wrongOmitted.payload.filesOmitted
      else wrongOmitted.payload.filesOmitted = filesOmitted
      assertAckRejected(fixture, wrongOmitted.command, wrongOmitted.payload, 'DOWNLOAD_ACK_INVALID')
    }
    // 总字节小于前缀合计（前缀字节冒充全量）。
    const wrongBytes = base()
    wrongBytes.payload.bytesTotal = wrongBytes.payload.bytesTotal - 1
    assertAckRejected(fixture, wrongBytes.command, wrongBytes.payload, 'DOWNLOAD_ACK_INVALID')
    // 未截断回执只回报登记前缀：数量与证据不一致，前缀不得冒充全量。
    const prefixOnly = base()
    delete prefixOnly.payload.filesTruncated
    delete prefixOnly.payload.filesTotal
    delete prefixOnly.payload.filesOmitted
    delete prefixOnly.payload.filesDigest
    prefixOnly.payload.bytesTotal = prefixOnly.files
      .filter(file => file.name !== 'descriptor.json').reduce((total, file) => total + file.sizeBytes, 0) + descriptorSize
    assertAckRejected(fixture, prefixOnly.command, prefixOnly.payload, 'DOWNLOAD_ACK_INVALID')
    // 仓库路径与已校验对象名不一致（descriptor 之外）。
    const wrongRepositoryPath = base()
    wrongRepositoryPath.files[1].repositoryPath = 'objects/zz/zz/forged.bin'
    assertAckRejected(fixture, wrongRepositoryPath.command, wrongRepositoryPath.payload, 'DOWNLOAD_ACK_INVALID')
    // 已知前缀顺序违反：已登记对象之间的相对顺序与登记顺序不一致。
    const wrongOrder = base()
    wrongOrder.payload.files = [wrongOrder.files[0], wrongOrder.files[2], wrongOrder.files[1], wrongOrder.files[3]]
    assertAckRejected(fixture, wrongOrder.command, wrongOrder.payload, 'DOWNLOAD_ACK_INVALID')
    // 已登记对象出现在未登记对象之后（展开顺序 = 登记前缀 + 未登记尾部）。
    const wrongInterleave = base()
    wrongInterleave.payload.files = [wrongInterleave.files[0], wrongInterleave.files[3], wrongInterleave.files[1], wrongInterleave.files[2]]
    assertAckRejected(fixture, wrongInterleave.command, wrongInterleave.payload, 'DOWNLOAD_ACK_INVALID')
    // 描述符必达：回执未首先回报 descriptor.json。
    const noDescriptor = base()
    noDescriptor.payload.files = noDescriptor.files.slice(1)
    noDescriptor.payload.filesOmitted = evidence.total - noDescriptor.payload.files.length
    assertAckRejected(fixture, noDescriptor.command, noDescriptor.payload, 'DOWNLOAD_ACK_INVALID')
    // 失败回执走独立的诊断性校验，不再误经 partial 路径拒绝成功截断回执。
    const failure = base()
    updateDownloadRestoreForAck(fixture.db, failure.command, {
      nodeId: fixture.nodeId, status: 'FAILED', message: '合成失败',
      payload: {
        restoreJobId: failure.job.id, versionId: runId,
        targetDir: `${failure.job.targetRoot}/${failure.job.targetPath}`,
        files: failure.files.slice(0, 2), error: { code: 'DOWNLOAD_INCOMPLETE', message: '部分对象失败' },
      },
    })
    assert.equal(fixture.db.prepare('SELECT status FROM restore_jobs WHERE id=?').get(failure.job.id).status, '失败')
  } finally {
    closeDatabase(fixture.db)
  }
})

test('端口无关：完整旧对象快照按同一投影补证据，仅结构数量不足以判定截断完成', async () => {
  const fixture = portFreeFixture()
  try {
    // 旧版完整快照：事件没有证据字段，但 objects_json 完整未截断。
    const completeRunId = 'run-p0-legacy-complete'
    const completeNode = seedRun(fixture, completeRunId)
    const objects = syntheticObjects(completeRunId, 3)
    registerTruncatedVersion(fixture, completeNode, completeRunId, objects, { includeObjects: objects.length })
    fixture.db.prepare('UPDATE backup_sets SET objects_truncated=0 WHERE id=?').run(completeRunId)
    const completeVersion = fixture.db.prepare('SELECT * FROM backup_sets WHERE id=?').get(completeRunId)
    const complete = downloadObjectsForVersion(fixture.db, completeVersion)
    assert.equal(complete.objectsComplete, true)
    assert.equal(complete.objects.length, objects.length)
    const evidence = {
      total: objects.length,
      digest: evidenceDigestOf(objects),
      bytes: objects.filter(object => object.kind !== 'descriptor').reduce((total, object) => total + object.sizeBytes, 0),
    }
    const { job, command } = createDownloadJob(fixture, completeRunId)
    const descriptorSize = 137
    // 旧版批次真实展开规模较小：完整回执按证据核对数量与重算摘要。
    const files = receiptFiles(job, objects, descriptorSize)
    ackCompleted(fixture, command, {
      restoreJobId: job.id, versionId: completeRunId, targetDir: `${job.targetRoot}/${job.targetPath}`,
      files, bytesTotal: evidence.bytes + descriptorSize,
    })
    assert.equal(fixture.db.prepare('SELECT status FROM restore_jobs WHERE id=?').get(job.id).status, '已完成')

    // 旧版不完整快照且无事件证据：仅有 file_count+2 结构数量，截断回执拒绝。
    const legacyRunId = 'run-p0-legacy-incomplete'
    seedRun(fixture, legacyRunId)
    const now = new Date().toISOString()
    fixture.db.prepare(`INSERT INTO backup_sets(id,run_id,task_id,node_id,created_at,size_bytes,file_count,verification,
      manifest_digest,summary,manifest_json,objects_json,objects_truncated,manifest_truncated,target_account_id,provider,
      account_snapshot_json) VALUES(?,?,?,?,?,?,?,'强核验',?,?,?,?,?,?,?,?,?)`)
      .run(legacyRunId, legacyRunId, fixture.taskId, fixture.nodeId, now, 666, 3, `sha256:${'a'.repeat(64)}`,
        '旧版批次', '[]', '[]', 1, 1, fixture.accountId, 'local-fs', JSON.stringify(fixture.accountSnapshot))
    const legacy = createDownloadJob(fixture, legacyRunId)
    const legacyObjects = syntheticObjects(legacyRunId, 3)
    const legacyFiles = receiptFiles(legacy.job, legacyObjects, descriptorSize)
    assertAckRejected(fixture, legacy.command, {
      restoreJobId: legacy.job.id, versionId: legacyRunId, targetDir: `${legacy.job.targetRoot}/${legacy.job.targetPath}`,
      files: legacyFiles, filesTruncated: true, filesTotal: 5, filesOmitted: 5 - legacyFiles.length,
      filesDigest: evidenceDigestOf(legacyObjects),
      bytesTotal: 111 + 222 * 3 + descriptorSize,
    }, 'DOWNLOAD_ACK_INVALID')
  } finally {
    closeDatabase(fixture.db)
  }
})

test('端口无关：证据矛盾一律拒绝；事件对象条目超 1 万被逐事件拒绝', async () => {
  const fixture = portFreeFixture()
  try {
    // 事件 objectsTotal 与 file_count+2 结构证据矛盾：未截断回执也不得绕过。
    const runId = 'run-p0-conflict'
    const node = seedRun(fixture, runId)
    const objects = syntheticObjects(runId, 3)
    registerTruncatedVersion(fixture, node, runId, objects, { includeObjects: objects.length, fileCount: 9 })
    fixture.db.prepare('UPDATE backup_sets SET objects_truncated=0 WHERE id=?').run(runId)
    const { job, command } = createDownloadJob(fixture, runId)
    const descriptorSize = 137
    const files = receiptFiles(job, objects, descriptorSize)
    assertAckRejected(fixture, command, {
      restoreJobId: job.id, versionId: runId, targetDir: `${job.targetRoot}/${job.targetPath}`,
      files, bytesTotal: 111 + 222 * 3 + descriptorSize,
    }, 'DOWNLOAD_ACK_INVALID')

    // 中心限制不放宽：对象条目超 1 万的事件被逐事件拒绝且不入库。
    const bigRunId = 'run-p0-oversize-objects'
    const bigNode = seedRun(fixture, bigRunId)
    const bigObjects = syntheticObjects(bigRunId, 10_001)
    const response = receiveEventBatch(fixture.db, bigNode, {
      nodeId: bigNode.id,
      batchId: 'p0-batch-oversize',
      events: [{
        runId: bigRunId, sequence: 1, type: 'RUN_SUCCEEDED', occurredAt: new Date().toISOString(),
        payload: {
          versionId: bigRunId, createdAt: new Date().toISOString(), sizeBytes: 1, fileCount: 10_001,
          verification: '强核验', manifestDigest: `sha256:${'a'.repeat(64)}`, summary: '超限事件',
          manifest: [], objects: bigObjects,
        },
      }],
    })
    assert.equal(response.results[0].status, 'REJECTED')
    assert.equal(response.results[0].reason, 'VERSION_EVIDENCE_INVALID')
    assert.equal(fixture.db.prepare('SELECT COUNT(*) AS count FROM backup_sets WHERE id=?').get(bigRunId).count, 0)
  } finally {
    closeDatabase(fixture.db)
  }
})

// ---------------------------------------------------------------------------
// 端口无关回归（E组 2026-12-27 保护方向补缺）：删除命令在途时反向保护
// 锁定与恢复；删除结果未知时自动保留清理不重发命令。

function deletionGuardFixture(options = {}) {
  const fixture = portFreeFixture()
  fixture.db.prepare(`UPDATE backup_tasks SET config_status='已应用',apply_requested=1,desired_version=1,
    applied_version=1,enabled=1,retention_json=? WHERE id=?`)
    .run(JSON.stringify(options.retention ?? { keepLast: 3, minDays: 7, protectLatest: true }), fixture.taskId)
  return fixture
}

function registerGuardVersion(fixture, createdAt, label) {
  const created = createProductionRun(fixture.db, fixture.auth, fixture.taskId, `req-guard-${crypto.randomUUID()}`)
  const runId = created.run.id
  const node = fixture.db.prepare('SELECT * FROM nodes WHERE id=?').get(fixture.nodeId)
  const response = receiveEventBatch(fixture.db, node, {
    nodeId: fixture.nodeId,
    batchId: `guard-batch-${runId}`,
    events: [{
      runId, sequence: 1, type: 'RUN_SUCCEEDED', occurredAt: new Date().toISOString(),
      payload: {
        versionId: runId, createdAt, sizeBytes: 7, fileCount: 1, verification: '强核验',
        manifestDigest: `sha256:${'a'.repeat(64)}`, summary: `保护缺口合成批次 ${label}`, manifest: [],
      },
    }],
  })
  assert.equal(response.results[0].status, 'ACCEPTED', JSON.stringify(response))
  return runId
}

function guardDeletionAckPayload(fixture, commandId, extra = {}) {
  const command = fixture.db.prepare('SELECT * FROM commands WHERE id=?').get(commandId)
  const payload = JSON.parse(command.payload_json)
  return {
    deletionId: payload.deletionId,
    versionId: payload.versionId,
    runId: payload.runId,
    taskId: payload.taskId,
    accountId: payload.accountId,
    provider: payload.provider,
    rootRef: payload.rootRef,
    subdirectory: payload.subdirectory,
    authGeneration: payload.config.authGeneration,
    namePath: payload.config.namePath === undefined ? null : payload.config.namePath,
    taskName: payload.taskName,
    ...extra,
  }
}

function guardAckDeletion(fixture, commandId, status, payload) {
  const node = fixture.db.prepare('SELECT * FROM nodes WHERE id=?').get(fixture.nodeId)
  return ackCommand(fixture.db, node, commandId, { nodeId: fixture.nodeId, status, message: '保护缺口合成 ACK', payload })
}

const inFlightError = error => error.code === 'DELETE_IN_PROGRESS' && error.status === 409

test('端口无关：删除在途（手动/保留/父级）拒绝新增锁定与恢复且无副作用，明确失败后恢复正常', async () => {
  const fixture = deletionGuardFixture()
  try {
    const future = index => new Date(Date.now() + (10 - index) * 60000).toISOString()
    const vManual = registerGuardVersion(fixture, future(1), 'manual-inflight')
    const vRetention = registerGuardVersion(fixture, future(2), 'retention-inflight')
    const vParent = registerGuardVersion(fixture, future(3), 'parent-inflight')
    assert.equal(fixture.db.prepare('SELECT COUNT(*) AS count FROM backup_delete_requests').get().count, 0)

    const manualCommand = deleteBackupVersion(fixture.db, fixture.auth, vManual, 'req-guard-manual').commandId
    const retentionCommand = enqueueBackupVersionDeletion(fixture.db,
      fixture.db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(fixture.accountId),
      fixture.db.prepare('SELECT * FROM backup_sets WHERE id=?').get(vRetention), null, 'retention').commandId
    const parentNow = new Date().toISOString()
    fixture.db.prepare(`INSERT INTO resource_delete_requests(id,organization_id,resource_type,resource_id,requester_user_id,status,
      delete_contents,uninstall_agent,command_id,steps_json,updated_at,error_json,created_at,started_at,finished_at)
      VALUES(?,?,?,?,?,'PENDING',1,0,NULL,'{}',?,NULL,?,NULL,NULL)`)
      .run('parent-req-guard-1', fixture.organizationId, 'task', fixture.taskId, 'user-p0', parentNow, parentNow)
    const parentCommand = enqueueBackupVersionDeletion(fixture.db,
      fixture.db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(fixture.accountId),
      fixture.db.prepare('SELECT * FROM backup_sets WHERE id=?').get(vParent), 'user-p0', 'resource',
      { parentRequestId: 'parent-req-guard-1' }).commandId
    assert.equal(fixture.db.prepare('SELECT COUNT(*) AS count FROM backup_delete_requests').get().count, 3)

    for (const [label, versionId] of [['手动', vManual], ['保留', vRetention], ['父级', vParent]]) {
      const beforeCommands = fixture.db.prepare('SELECT COUNT(*) AS count FROM commands').get().count
      const beforeRestores = fixture.db.prepare('SELECT COUNT(*) AS count FROM restore_jobs').get().count
      const beforeAudit = fixture.db.prepare('SELECT COUNT(*) AS count FROM audit_logs').get().count
      assert.throws(() => setVersionLock(fixture.db, fixture.auth, versionId, true, `req-lock-${label}`), inFlightError, `${label}删除在途时锁定应被拒绝`)
      assert.throws(() => createDownloadRestore(fixture.db, fixture.auth, versionId, { targetPath: `guard/${label}` }, `req-download-${label}`), inFlightError, `${label}删除在途时只下载恢复应被拒绝`)
      assert.throws(() => createRestore(fixture.db, fixture.auth, versionId, { targetPath: `guard/stage-${label}` }, `req-restore-${label}`), inFlightError, `${label}删除在途时旧恢复应被拒绝`)
      assert.equal(fixture.db.prepare('SELECT COUNT(*) AS count FROM commands').get().count, beforeCommands, `${label}不得新增命令`)
      assert.equal(fixture.db.prepare('SELECT COUNT(*) AS count FROM restore_jobs').get().count, beforeRestores, `${label}不得新增恢复任务`)
      assert.equal(fixture.db.prepare('SELECT COUNT(*) AS count FROM audit_logs').get().count, beforeAudit, `${label}不得新增审计`)
      assert.equal(fixture.db.prepare('SELECT locked FROM backup_sets WHERE id=?').get(versionId).locked, 0, `${label}锁定位不得被写入`)
    }

    // 在途删除照常完成：原有删除链路不回归。
    guardAckDeletion(fixture, manualCommand, 'ACCEPTED', {})
    guardAckDeletion(fixture, manualCommand, 'COMPLETED', { ...guardDeletionAckPayload(fixture, manualCommand), remoteDeleted: true })
    assert.ok(fixture.db.prepare('SELECT deleted_at FROM backup_sets WHERE id=?').get(vManual).deleted_at)

    // 明确失败且无在途后：可正常锁定与恢复。
    guardAckDeletion(fixture, retentionCommand, 'FAILED', { ...guardDeletionAckPayload(fixture, retentionCommand), error: { code: 'UPSTREAM_FAILED', message: '合成上游失败' } })
    assert.equal(fixture.db.prepare('SELECT deleted_at FROM backup_sets WHERE id=?').get(vRetention).deleted_at, null)
    assert.equal(setVersionLock(fixture.db, fixture.auth, vRetention, true, 'req-lock-after-fail').locked, true)
    const download = createDownloadRestore(fixture.db, fixture.auth, vRetention, { targetPath: 'guard/after-fail' }, 'req-download-after-fail')
    assert.equal(fixture.db.prepare('SELECT status FROM restore_jobs WHERE id=?').get(download.restoreJob.id).status, '排队中')
    assert.ok(createRestore(fixture.db, fixture.auth, vRetention, { targetPath: 'guard/stage-after-fail' }, 'req-restore-after-fail').commandId)
    // 父级在途删除仍拒绝锁定。
    assert.throws(() => setVersionLock(fixture.db, fixture.auth, vParent, true, 'req-lock-parent-2'), inFlightError)
  } finally {
    closeDatabase(fixture.db)
  }
})

test('端口无关：删除受理中同样拒绝锁定与恢复；结果未知保留抢救下载与人工锁定', async () => {
  const fixture = deletionGuardFixture()
  try {
    const future = index => new Date(Date.now() + (10 - index) * 60000).toISOString()
    const accepted = registerGuardVersion(fixture, future(1), 'accepted')
    const unknownRescue = registerGuardVersion(fixture, future(2), 'unknown-rescue')
    const unknownRetry = registerGuardVersion(fixture, future(3), 'unknown-retry')
    const acceptedCommand = deleteBackupVersion(fixture.db, fixture.auth, accepted, 'req-guard-accepted').commandId
    guardAckDeletion(fixture, acceptedCommand, 'ACCEPTED', {})
    assert.throws(() => setVersionLock(fixture.db, fixture.auth, accepted, true, 'req-lock-accepted'), inFlightError, '受理中的删除仍应拒绝锁定')
    assert.throws(() => createDownloadRestore(fixture.db, fixture.auth, accepted, { targetPath: 'guard/accepted' }, 'req-download-accepted'), inFlightError)
    assert.throws(() => createRestore(fixture.db, fixture.auth, accepted, { targetPath: 'guard/stage-accepted' }, 'req-restore-accepted'), inFlightError)

    const unknownCommand = deleteBackupVersion(fixture.db, fixture.auth, unknownRescue, 'req-guard-unknown').commandId
    guardAckDeletion(fixture, unknownCommand, 'ACCEPTED', {})
    guardAckDeletion(fixture, unknownCommand, 'UNKNOWN', { ...guardDeletionAckPayload(fixture, unknownCommand), error: { code: 'UPSTREAM_UNKNOWN', message: '合成结果未知' } })
    const request = fixture.db.prepare('SELECT * FROM backup_delete_requests WHERE command_id=?').get(unknownCommand)
    assert.equal(request.status, 'UNKNOWN')
    assert.equal(fixture.db.prepare('SELECT deleted_at FROM backup_sets WHERE id=?').get(unknownRescue).deleted_at, null, 'UNKNOWN 不删除版本')
    // 结果未明没有在途命令：抢救下载与人工锁定保护必须保留；下载中的
    // 恢复任务同时继续阻挡新删除（既有保护不退化）。
    assert.ok(createDownloadRestore(fixture.db, fixture.auth, unknownRescue, { targetPath: 'guard/rescue' }, 'req-download-rescue').commandId)
    assert.throws(() => deleteBackupVersion(fixture.db, fixture.auth, unknownRescue, 'req-delete-rescue-active'), error => error.code === 'RESTORE_ACTIVE' && error.status === 409)
    assert.equal(setVersionLock(fixture.db, fixture.auth, unknownRescue, true, 'req-lock-rescue').locked, true)
    // 另一结果未明版本（无在途下载）：手动重试删除仍可用，并按手动确认结果删除。
    const retryCommand = deleteBackupVersion(fixture.db, fixture.auth, unknownRetry, 'req-guard-unknown-retry').commandId
    guardAckDeletion(fixture, retryCommand, 'UNKNOWN', { ...guardDeletionAckPayload(fixture, retryCommand), error: { code: 'UPSTREAM_UNKNOWN', message: '合成结果未知' } })
    const manualRetry = deleteBackupVersion(fixture.db, fixture.auth, unknownRetry, 'req-guard-manual-retry')
    guardAckDeletion(fixture, manualRetry.commandId, 'COMPLETED', { ...guardDeletionAckPayload(fixture, manualRetry.commandId), remoteDeleted: true })
    assert.ok(fixture.db.prepare('SELECT deleted_at FROM backup_sets WHERE id=?').get(unknownRetry).deleted_at)
  } finally {
    closeDatabase(fixture.db)
  }
})

test('端口无关：删除结果未知后自动保留清理不重发命令；明确失败可重试；坏时间不按超期清理', async () => {
  const fixture = deletionGuardFixture({ retention: { keepLast: 1, minDays: 0, protectLatest: true } })
  try {
    const future = index => new Date(Date.now() + index * 60000).toISOString()
    const older = registerGuardVersion(fixture, future(9), 'unknown-outcome')
    registerGuardVersion(fixture, future(10), 'newest')
    const command = deleteBackupVersion(fixture.db, fixture.auth, older, 'req-retain-unknown').commandId
    guardAckDeletion(fixture, command, 'ACCEPTED', {})
    guardAckDeletion(fixture, command, 'UNKNOWN', { ...guardDeletionAckPayload(fixture, command), error: { code: 'UPSTREAM_UNKNOWN', message: '合成结果未知' } })
    // 时间流逝（批次变旧）后下一轮自动清理：不应对结果未明版本再次发删除命令。
    const aged = new Date(Date.now() - 30 * 86400000).toISOString()
    const newerAged = new Date(Date.now() - 29 * 86400000).toISOString()
    const newestId = fixture.db.prepare('SELECT id FROM backup_sets WHERE task_id=? AND id<>?').get(fixture.taskId, older).id
    fixture.db.prepare('UPDATE backup_sets SET created_at=? WHERE id=?').run(aged, older)
    fixture.db.prepare('UPDATE backup_sets SET created_at=? WHERE id=?').run(newerAged, newestId)
    const requestsBefore = fixture.db.prepare('SELECT COUNT(*) AS count FROM backup_delete_requests').get().count
    assert.equal(enqueueTaskRetentionCleanup(fixture.db, fixture.taskId, 'next-round'), 0, '自动清理必须跳过结果未明的版本')
    assert.equal(fixture.db.prepare('SELECT COUNT(*) AS count FROM backup_delete_requests').get().count, requestsBefore)
    // 人工核查记录不被清除或改写。
    const kept = fixture.db.prepare('SELECT * FROM backup_delete_requests WHERE command_id=?').get(command)
    assert.equal(kept.status, 'UNKNOWN')
    assert.equal(JSON.parse(kept.error_json).code, 'BACKUP_DELETE_UNKNOWN')
  } finally {
    closeDatabase(fixture.db)
  }

  // 明确失败（FAILED）后自动清理允许重试入队。
  const failedFixture = deletionGuardFixture({ retention: { keepLast: 1, minDays: 0, protectLatest: true } })
  try {
    const future = index => new Date(Date.now() + index * 60000).toISOString()
    const failed = registerGuardVersion(failedFixture, future(9), 'failed-outcome')
    registerGuardVersion(failedFixture, future(10), 'newest')
    const command = deleteBackupVersion(failedFixture.db, failedFixture.auth, failed, 'req-retain-failed').commandId
    guardAckDeletion(failedFixture, command, 'ACCEPTED', {})
    guardAckDeletion(failedFixture, command, 'FAILED', { ...guardDeletionAckPayload(failedFixture, command), error: { code: 'UPSTREAM_FAILED', message: '合成失败' } })
    const failedNewest = failedFixture.db.prepare('SELECT id FROM backup_sets WHERE task_id=? AND id<>?').get(failedFixture.taskId, failed).id
    failedFixture.db.prepare('UPDATE backup_sets SET created_at=? WHERE id=?').run(new Date(Date.now() - 30 * 86400000).toISOString(), failed)
    failedFixture.db.prepare('UPDATE backup_sets SET created_at=? WHERE id=?').run(new Date(Date.now() - 29 * 86400000).toISOString(), failedNewest)
    assert.equal(enqueueTaskRetentionCleanup(failedFixture.db, failedFixture.taskId, 'retry-round'), 1, '明确失败后自动清理允许重试')
    assert.ok(failedFixture.db.prepare("SELECT 1 AS ok FROM backup_delete_requests WHERE version_id=? AND status='PENDING' AND reason='retention'").get(failed))
  } finally {
    closeDatabase(failedFixture.db)
  }

  // 不可解析的版本时间不得当成超期候选。
  const badTimeFixture = deletionGuardFixture({ retention: { keepLast: 1, minDays: 0, protectLatest: true } })
  try {
    const future = index => new Date(Date.now() + index * 60000).toISOString()
    const badTime = registerGuardVersion(badTimeFixture, future(9), 'bad-time')
    const newest = registerGuardVersion(badTimeFixture, future(10), 'newest')
    badTimeFixture.db.prepare("UPDATE backup_sets SET created_at='not-a-timestamp' WHERE id=?").run(badTime)
    badTimeFixture.db.prepare("UPDATE backup_sets SET created_at='~tilde-newest' WHERE id=?").run(newest)
    assert.equal(enqueueTaskRetentionCleanup(badTimeFixture.db, badTimeFixture.taskId, 'bad-time-round'), 0, '不可解析时间不得按超期入队删除')
    assert.equal(badTimeFixture.db.prepare('SELECT COUNT(*) AS count FROM backup_delete_requests WHERE version_id=?').get(badTime).count, 0)
    assert.equal(badTimeFixture.db.prepare('SELECT deleted_at FROM backup_sets WHERE id=?').get(badTime).deleted_at, null)
  } finally {
    closeDatabase(badTimeFixture.db)
  }
})

test('端口无关：先锁定与在途恢复仍阻挡删除（既有保护不退化）', async () => {
  const fixture = deletionGuardFixture()
  try {
    const future = index => new Date(Date.now() + (10 - index) * 60000).toISOString()
    const locked = registerGuardVersion(fixture, future(1), 'locked-blocks-delete')
    setVersionLock(fixture.db, fixture.auth, locked, true, 'req-lock-block')
    assert.throws(() => deleteBackupVersion(fixture.db, fixture.auth, locked, 'req-delete-locked'), error => error.code === 'VERSION_LOCKED' && error.status === 409)
    setVersionLock(fixture.db, fixture.auth, locked, false, 'req-unlock-block')
    assert.doesNotThrow(() => deleteBackupVersion(fixture.db, fixture.auth, locked, 'req-delete-unlocked'), '解锁后删除不再被锁定阻挡')

    const downloading = registerGuardVersion(fixture, future(2), 'restore-blocks-delete')
    createDownloadRestore(fixture.db, fixture.auth, downloading, { targetPath: 'guard/active-download' }, 'req-download-block')
    assert.throws(() => deleteBackupVersion(fixture.db, fixture.auth, downloading, 'req-delete-active'), error => error.code === 'RESTORE_ACTIVE' && error.status === 409)
    assert.equal(fixture.db.prepare('SELECT deleted_at FROM backup_sets WHERE id=?').get(downloading).deleted_at, null)
  } finally {
    closeDatabase(fixture.db)
  }
})

test('端口无关：无效时间批次不占保留名额，应保护的正常版本不被挤出误删', async () => {
  const fixture = deletionGuardFixture({ retention: { keepLast: 2, minDays: 0, protectLatest: true } })
  try {
    // 以未来时间注册避免注册期自动清理干扰，再改期进入混合新旧时间场景。
    const future = index => new Date(Date.now() + (20 - index) * 60000).toISOString()
    const bad = registerGuardVersion(fixture, future(0), 'bad-time-newest')
    const newest = registerGuardVersion(fixture, future(1), 'newest')
    const second = registerGuardVersion(fixture, future(2), 'second')
    const older1 = registerGuardVersion(fixture, future(3), 'older1')
    const older2 = registerGuardVersion(fixture, future(4), 'older2')
    assert.equal(fixture.db.prepare('SELECT COUNT(*) AS count FROM backup_delete_requests').get().count, 0)
    const age = (versionId, createdAt) => fixture.db.prepare('UPDATE backup_sets SET created_at=? WHERE id=?').run(createdAt, versionId)
    age(bad, 'not-a-timestamp')
    age(newest, '2026-01-04T00:00:00.000Z')
    age(second, '2026-01-03T00:00:00.000Z')
    age(older1, '2026-01-02T00:00:00.000Z')
    age(older2, '2026-01-01T00:00:00.000Z')
    // 字符串降序把 not-a-timestamp 排最前；有效序为 newest、second、older1、older2。
    assert.equal(enqueueTaskRetentionCleanup(fixture.db, fixture.taskId, 'mixed-time-round'), 2, '只清理确实多出的两个旧版')
    const queued = fixture.db.prepare('SELECT version_id FROM backup_delete_requests').all().map(row => row.version_id).sort()
    assert.deepEqual(queued, [older1, older2].sort(), '最新两个正常版本受 keepLast=2 保护')
    assert.ok(!queued.includes(second), '正常版本不得被无效时间批次挤出保留窗口而误删')
    assert.ok(!queued.includes(newest))
    assert.equal(fixture.db.prepare('SELECT deleted_at FROM backup_sets WHERE id=?').get(bad).deleted_at, null, '无效时间批次不删')
    assert.equal(enqueueTaskRetentionCleanup(fixture.db, fixture.taskId, 'mixed-time-round-2'), 0, '重复轮次不扩删')
    assert.equal(fixture.db.prepare('SELECT COUNT(*) AS count FROM backup_delete_requests').get().count, 2)
  } finally {
    closeDatabase(fixture.db)
  }
})

test('端口无关：在途或结果未决删除批次不占保留名额，正常版本按有效序受保护', async () => {
  const fixture = deletionGuardFixture({ retention: { keepLast: 1, minDays: 0, protectLatest: true } })
  try {
    const future = index => new Date(Date.now() + (20 - index) * 60000).toISOString()
    const unknownNewest = registerGuardVersion(fixture, future(0), 'unknown-newest')
    const newest = registerGuardVersion(fixture, future(1), 'newest')
    const older = registerGuardVersion(fixture, future(2), 'older')
    const age = (versionId, createdAt) => fixture.db.prepare('UPDATE backup_sets SET created_at=? WHERE id=?').run(createdAt, versionId)
    age(unknownNewest, '2026-01-04T00:00:00.000Z')
    age(newest, '2026-01-03T00:00:00.000Z')
    age(older, '2026-01-02T00:00:00.000Z')
    const command = deleteBackupVersion(fixture.db, fixture.auth, unknownNewest, 'req-slot-unknown').commandId
    guardAckDeletion(fixture, command, 'ACCEPTED', {})
    guardAckDeletion(fixture, command, 'UNKNOWN', { ...guardDeletionAckPayload(fixture, command), error: { code: 'UPSTREAM_UNKNOWN', message: '合成结果未知' } })
    assert.equal(fixture.db.prepare('SELECT deleted_at FROM backup_sets WHERE id=?').get(unknownNewest).deleted_at, null)
    // 未决批次可能实际已删，不占名额：有效序 [newest, older]，保护 newest，清 older。
    assert.equal(enqueueTaskRetentionCleanup(fixture.db, fixture.taskId, 'unresolved-slot-round'), 1)
    assert.deepEqual(fixture.db.prepare('SELECT version_id FROM backup_delete_requests WHERE reason=?').all('retention').map(row => row.version_id), [older])
    assert.ok(!fixture.db.prepare('SELECT 1 AS ok FROM backup_delete_requests WHERE version_id=? AND reason=?').get(newest, 'retention'), '正常新版本不得被未决批次挤出保留窗口')
    assert.equal(fixture.db.prepare('SELECT COUNT(*) AS count FROM backup_delete_requests WHERE version_id=?').get(unknownNewest).count, 1, '未决记录不被清除或改写')
    assert.equal(enqueueTaskRetentionCleanup(fixture.db, fixture.taskId, 'unresolved-slot-round-2'), 0, '重复轮次不扩删')
  } finally {
    closeDatabase(fixture.db)
  }

  // 在途（PENDING）删除同样不占名额。
  const pendingFixture = deletionGuardFixture({ retention: { keepLast: 1, minDays: 0, protectLatest: true } })
  try {
    const future = index => new Date(Date.now() + (20 - index) * 60000).toISOString()
    const pendingNewest = registerGuardVersion(pendingFixture, future(0), 'pending-newest')
    const newest = registerGuardVersion(pendingFixture, future(1), 'newest')
    const older = registerGuardVersion(pendingFixture, future(2), 'older')
    const age = (versionId, createdAt) => pendingFixture.db.prepare('UPDATE backup_sets SET created_at=? WHERE id=?').run(createdAt, versionId)
    age(pendingNewest, '2026-01-04T00:00:00.000Z')
    age(newest, '2026-01-03T00:00:00.000Z')
    age(older, '2026-01-02T00:00:00.000Z')
    deleteBackupVersion(pendingFixture.db, pendingFixture.auth, pendingNewest, 'req-slot-pending')
    assert.equal(enqueueTaskRetentionCleanup(pendingFixture.db, pendingFixture.taskId, 'pending-slot-round'), 1)
    assert.deepEqual(pendingFixture.db.prepare('SELECT version_id FROM backup_delete_requests WHERE reason=?').all('retention').map(row => row.version_id), [older])
    assert.ok(!pendingFixture.db.prepare('SELECT 1 AS ok FROM backup_delete_requests WHERE version_id=? AND reason=?').get(newest, 'retention'))
  } finally {
    closeDatabase(pendingFixture.db)
  }
})

test('端口无关：锁定、在途下载、明确失败版本仍按既有份数规则占保留名额', async () => {
  const scenario = retention => deletionGuardFixture({ retention })
  // 锁定的完好版本排最前仍占名额：次新与旧版照常清理，锁定版本不删。
  const lockedFixture = scenario({ keepLast: 1, minDays: 0, protectLatest: true })
  try {
    const future = index => new Date(Date.now() + (20 - index) * 60000).toISOString()
    const locked = registerGuardVersion(lockedFixture, future(0), 'locked-newest')
    const middle = registerGuardVersion(lockedFixture, future(1), 'middle')
    const older = registerGuardVersion(lockedFixture, future(2), 'older')
    const age = (versionId, createdAt) => lockedFixture.db.prepare('UPDATE backup_sets SET created_at=? WHERE id=?').run(createdAt, versionId)
    age(locked, '2026-01-05T00:00:00.000Z')
    age(middle, '2026-01-04T00:00:00.000Z')
    age(older, '2026-01-03T00:00:00.000Z')
    setVersionLock(lockedFixture.db, lockedFixture.auth, locked, true, 'req-slot-lock')
    assert.equal(enqueueTaskRetentionCleanup(lockedFixture.db, lockedFixture.taskId, 'locked-slot-round'), 2)
    assert.deepEqual(lockedFixture.db.prepare('SELECT version_id FROM backup_delete_requests').all().map(row => row.version_id).sort(), [middle, older].sort())
    assert.equal(lockedFixture.db.prepare('SELECT deleted_at FROM backup_sets WHERE id=?').get(locked).deleted_at, null)
  } finally {
    closeDatabase(lockedFixture.db)
  }

  // 在途下载（活跃恢复）版本排最前仍占名额：不删它，其余照常清理。
  const downloadFixture = scenario({ keepLast: 1, minDays: 0, protectLatest: true })
  try {
    const future = index => new Date(Date.now() + (20 - index) * 60000).toISOString()
    const downloading = registerGuardVersion(downloadFixture, future(0), 'downloading-newest')
    const middle = registerGuardVersion(downloadFixture, future(1), 'middle')
    const older = registerGuardVersion(downloadFixture, future(2), 'older')
    const age = (versionId, createdAt) => downloadFixture.db.prepare('UPDATE backup_sets SET created_at=? WHERE id=?').run(createdAt, versionId)
    age(downloading, '2026-01-05T00:00:00.000Z')
    age(middle, '2026-01-04T00:00:00.000Z')
    age(older, '2026-01-03T00:00:00.000Z')
    createDownloadRestore(downloadFixture.db, downloadFixture.auth, downloading, { targetPath: 'slot/download-active' }, 'req-slot-download')
    assert.equal(enqueueTaskRetentionCleanup(downloadFixture.db, downloadFixture.taskId, 'download-slot-round'), 2)
    assert.deepEqual(downloadFixture.db.prepare('SELECT version_id FROM backup_delete_requests').all().map(row => row.version_id).sort(), [middle, older].sort())
    assert.equal(downloadFixture.db.prepare('SELECT deleted_at FROM backup_sets WHERE id=?').get(downloading).deleted_at, null)
  } finally {
    closeDatabase(downloadFixture.db)
  }

  // 明确失败（FAILED，确定还在）版本排最前仍占名额：在窗口内不重发，其余照常清理。
  const failedFixture = scenario({ keepLast: 1, minDays: 0, protectLatest: true })
  try {
    const future = index => new Date(Date.now() + (20 - index) * 60000).toISOString()
    const failed = registerGuardVersion(failedFixture, future(0), 'failed-newest')
    const middle = registerGuardVersion(failedFixture, future(1), 'middle')
    const older = registerGuardVersion(failedFixture, future(2), 'older')
    const age = (versionId, createdAt) => failedFixture.db.prepare('UPDATE backup_sets SET created_at=? WHERE id=?').run(createdAt, versionId)
    age(failed, '2026-01-05T00:00:00.000Z')
    age(middle, '2026-01-04T00:00:00.000Z')
    age(older, '2026-01-03T00:00:00.000Z')
    const command = deleteBackupVersion(failedFixture.db, failedFixture.auth, failed, 'req-slot-failed').commandId
    guardAckDeletion(failedFixture, command, 'ACCEPTED', {})
    guardAckDeletion(failedFixture, command, 'FAILED', { ...guardDeletionAckPayload(failedFixture, command), error: { code: 'UPSTREAM_FAILED', message: '合成失败' } })
    assert.equal(enqueueTaskRetentionCleanup(failedFixture.db, failedFixture.taskId, 'failed-slot-round'), 2)
    assert.deepEqual(failedFixture.db.prepare('SELECT version_id FROM backup_delete_requests WHERE reason=?').all('retention').map(row => row.version_id).sort(), [middle, older].sort())
    assert.equal(failedFixture.db.prepare('SELECT COUNT(*) AS count FROM backup_delete_requests WHERE version_id=?').get(failed).count, 1)
  } finally {
    closeDatabase(failedFixture.db)
  }
})
