import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { bootstrapAccountId, enrollAgent, login, request, startTestServer, validTask } from './helpers.js'
import { dispatchDueTasks } from '../src/scheduler.js'

let server, admin, agentToken, taskId, occurrence, runId, commandId, payload

before(async () => {
  server = await startTestServer()
  admin = await login(server)
  const accountId = await bootstrapAccountId(server)
  agentToken = await enrollAgent(server)
  const created = await request(server, 'POST', '/api/v1/backup-tasks', {
    cookie: admin.cookie, csrf: admin.csrf, body: validTask(server, { targetAccountId: accountId }), key: 'offline-register-task',
  })
  taskId = created.body.data.task.id
  await request(server, 'POST', `/api/v1/backup-tasks/${taskId}/apply`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  const config = await request(server, 'POST', '/api/agent/v1/config/pull', { token: agentToken, body: { nodeId: 'mvp-agent' } })
  const task = config.body.data.tasks.find(item => item.id === taskId)
  await request(server, 'POST', '/api/agent/v1/config/ack', { token: agentToken, body: { nodeId: 'mvp-agent', taskId, configVersion: task.configVersion, status: 'APPLIED' } })
  occurrence = '2026-11-19T02:30:00.000Z'
  const safeOccurrence = occurrence.replaceAll(':', '-')
  runId = `scheduled-${taskId}-${safeOccurrence}`
  commandId = `scheduled-command-${taskId}-${safeOccurrence}`
  payload = { runId, taskId, sourcePaths: [`${server.source}/data`], subdirectory: 'daily', configVersion: task.configVersion, occurrenceKey: `scheduled:${occurrence}`, offline: true }
})
after(async () => { await server.cleanup() })

test('离线运行按确定性坐标登记、去重并补报强核验版本', async () => {
  const registered = await request(server, 'POST', '/api/agent/v1/offline-runs:register', {
    token: agentToken,
    body: { nodeId: 'mvp-agent', taskId, runId, commandId, occurrence, configVersion: payload.configVersion, payload },
  })
  assert.equal(registered.status, 200, registered.text)
  assert.equal(registered.body.data.duplicate, false)
  const duplicate = await request(server, 'POST', '/api/agent/v1/offline-runs:register', {
    token: agentToken,
    body: { nodeId: 'mvp-agent', taskId, runId, commandId, occurrence, configVersion: payload.configVersion, payload },
  })
  assert.equal(duplicate.body.data.duplicate, true)
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM backup_runs WHERE id=?').get(runId).count, 1)

  server.db.prepare("UPDATE backup_tasks SET enabled=1,config_status='已应用',next_run=? WHERE id=?").run(occurrence, taskId)
  const dispatched = dispatchDueTasks(server.db, new Date(Date.parse(occurrence) + 1000))
  assert.ok(dispatched.includes(runId))
  assert.notEqual(server.db.prepare('SELECT next_run FROM backup_tasks WHERE id=?').get(taskId).next_run, occurrence)
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM backup_runs WHERE id=?').get(runId).count, 1)

  const events = await request(server, 'POST', '/api/agent/v1/runs/events:batch', {
    token: agentToken,
    body: { nodeId: 'mvp-agent', batchId: 'offline-register-success', events: [{ runId, sequence: 1, type: 'RUN_SUCCEEDED', occurredAt: new Date().toISOString(), payload: {
      versionId: runId, createdAt: new Date().toISOString(), sizeBytes: 100, fileCount: 1,
      verification: '强核验', manifestDigest: `sha256:${'d'.repeat(64)}`, summary: '离线补报版本', manifest: [],
    } }] },
  })
  assert.equal(events.status, 200, events.text)
  const ack = await request(server, 'POST', `/api/agent/v1/commands/${commandId}/ack`, {
    token: agentToken, body: { nodeId: 'mvp-agent', status: 'COMPLETED', message: '离线原命令完成', payload: { runId } },
  })
  assert.equal(ack.status, 200, ack.text)
  assert.equal(server.db.prepare('SELECT verification FROM backup_sets WHERE id=?').get(runId).verification, '强核验')
  assert.equal(server.db.prepare('SELECT status FROM commands WHERE id=?').get(commandId).status, 'COMPLETED')
})

test('离线登记拒绝错误坐标、载荷变化和未授权节点', async () => {
  const otherOccurrence = '2026-11-20T02:30:00.000Z'
  const otherSafeOccurrence = otherOccurrence.replaceAll(':', '-')
  const otherRun = `scheduled-${taskId}-${otherSafeOccurrence}`
  const otherCommand = `scheduled-command-${taskId}-${otherSafeOccurrence}`
  const otherPayload = { ...payload, runId: otherRun, occurrenceKey: `scheduled:${otherOccurrence}` }
  const bad = await request(server, 'POST', '/api/agent/v1/offline-runs:register', {
    token: agentToken,
    body: { nodeId: 'mvp-agent', taskId, runId: 'wrong-id', commandId: otherCommand, occurrence: otherOccurrence, configVersion: payload.configVersion, payload: otherPayload },
  })
  assert.equal(bad.status, 409)
  assert.equal(bad.body.code, 'OFFLINE_COORDINATE_MISMATCH')
  const registered = await request(server, 'POST', '/api/agent/v1/offline-runs:register', {
    token: agentToken,
    body: { nodeId: 'mvp-agent', taskId, runId: otherRun, commandId: otherCommand, occurrence: otherOccurrence, configVersion: payload.configVersion, payload: otherPayload },
  })
  assert.equal(registered.status, 200, registered.text)
  const changed = await request(server, 'POST', '/api/agent/v1/offline-runs:register', {
    token: agentToken,
    body: { nodeId: 'mvp-agent', taskId, runId: otherRun, commandId: otherCommand, occurrence: otherOccurrence, configVersion: payload.configVersion, payload: { ...otherPayload, sourcePaths: ['/etc'] } },
  })
  assert.equal(changed.status, 409)
  assert.equal(changed.body.code, 'OFFLINE_COMMAND_CONFLICT')
  const foreign = await request(server, 'POST', '/api/agent/v1/offline-runs:register', {
    token: 'invalid-agent-token',
    body: { nodeId: 'mvp-agent', taskId, runId: otherRun, commandId: otherCommand, occurrence: otherOccurrence, configVersion: payload.configVersion, payload: otherPayload },
  })
  assert.equal(foreign.status, 401)
})
