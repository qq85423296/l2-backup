import test from 'node:test'
import assert from 'node:assert/strict'
import { bootstrapAccountId, enrollAgent, login, request, startTestServer, validTask } from './helpers.js'
import { repairLegacyTaskActivation } from '../src/services/control.js'

test('creating a scheduled task automatically applies config and enables it', async t => {
  const server = await startTestServer()
  t.after(() => server.cleanup())
  const admin = await login(server)
  const accountId = await bootstrapAccountId(server)
  const created = await request(server, 'POST', '/api/v1/backup-tasks', {
    cookie: admin.cookie,
    csrf: admin.csrf,
    key: 'auto-apply-scheduled-task',
    body: validTask(server, { name: '保存即启用', manualOnly: false, targetAccountId: accountId }),
  })
  assert.equal(created.status, 201, created.text)
  const task = created.body.data.task
  assert.equal(task.desiredVersion, 1)
  assert.equal(task.appliedVersion, 0)
  assert.equal(task.enabled, true)
  assert.equal(task.configStatus, '待应用')
  assert.ok(task.nextRun)
  const node = server.db.prepare('SELECT config_version FROM nodes WHERE id=?').get(task.nodeId)
  assert.equal(node.config_version, 1)
  const revision = server.db.prepare('SELECT revision FROM backup_task_revisions WHERE task_id=?').get(task.id)
  assert.equal(revision.revision, 1)
})

test('manual test tasks apply config but never enable scheduling', async t => {
  const server = await startTestServer()
  t.after(() => server.cleanup())
  const admin = await login(server)
  const accountId = await bootstrapAccountId(server)
  const created = await request(server, 'POST', '/api/v1/backup-tasks', {
    cookie: admin.cookie,
    csrf: admin.csrf,
    key: 'auto-apply-manual-task',
    body: validTask(server, { name: '手动测试也自动应用', manualOnly: true, targetAccountId: accountId }),
  })
  assert.equal(created.status, 201, created.text)
  const task = created.body.data.task
  assert.equal(task.desiredVersion, 1)
  assert.equal(task.appliedVersion, 0)
  assert.equal(task.enabled, false)
  assert.equal(task.configStatus, '待应用')
})

test('legacy v0 tasks are migrated to pending application and enabled when scheduled', async t => {
  const server = await startTestServer()
  t.after(() => server.cleanup())
  const admin = await login(server)
  const accountId = await bootstrapAccountId(server)
  const created = await request(server, 'POST', '/api/v1/backup-tasks', {
    cookie: admin.cookie,
    csrf: admin.csrf,
    key: 'legacy-v0-task-repair',
    body: validTask(server, { name: '旧版待应用任务', manualOnly: false, targetAccountId: accountId }),
  })
  assert.equal(created.status, 201, created.text)
  const taskId = created.body.data.task.id
  const nodeId = created.body.data.task.nodeId
  // 模拟升级前创建、一直没有生成配置版本的旧任务。
  server.db.prepare("UPDATE backup_tasks SET apply_requested=0,desired_version=0,applied_version=0,enabled=0,next_run=NULL WHERE id=?").run(taskId)
  server.db.prepare('UPDATE nodes SET config_version=0 WHERE id=?').run(nodeId)
  const result = repairLegacyTaskActivation(server.db)
  assert.equal(result.repaired, 1)
  const task = server.db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(taskId)
  assert.equal(task.apply_requested, 1)
  assert.equal(task.desired_version, 1)
  assert.equal(task.enabled, 1)
  assert.ok(task.next_run)
  assert.equal(server.db.prepare('SELECT config_version FROM nodes WHERE id=?').get(nodeId).config_version, 1)
  assert.equal(repairLegacyTaskActivation(server.db).repaired, 0)
})

test('reapplying an enabled task preserves enablement and restores schedule after ACK', async t => {
  const server = await startTestServer()
  t.after(() => server.cleanup())
  const admin = await login(server)
  const accountId = await bootstrapAccountId(server)
  const created = await request(server, 'POST', '/api/v1/backup-tasks', {
    cookie: admin.cookie, csrf: admin.csrf, key: 'reapply-enabled-task',
    body: validTask(server, { name: '重新应用不暂停', manualOnly: false, targetAccountId: accountId }),
  })
  assert.equal(created.status, 201, created.text)
  const taskId = created.body.data.task.id
  const agentToken = await enrollAgent(server)
  // 模拟后续配置变更需要重新应用，验证不再把已启用任务永久留在暂停状态。
  server.db.prepare('UPDATE backup_tasks SET apply_requested=0 WHERE id=?').run(taskId)
  const applied = await request(server, 'POST', `/api/v1/backup-tasks/${taskId}/apply`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  assert.equal(applied.status, 202, applied.text)
  let task = server.db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(taskId)
  assert.equal(task.enabled, 1)
  assert.equal(task.next_run, null)
  const pulled = await request(server, 'POST', '/api/agent/v1/config/pull', { token: agentToken, body: { nodeId: 'mvp-agent' } })
  assert.equal(pulled.status, 200, pulled.text)
  const ack = await request(server, 'POST', '/api/agent/v1/config/ack', {
    token: agentToken,
    body: { nodeId: 'mvp-agent', taskId, configVersion: pulled.body.data.configVersion, status: 'APPLIED' },
  })
  assert.equal(ack.status, 200, ack.text)
  task = server.db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(taskId)
  assert.equal(task.enabled, 1)
  assert.equal(task.config_status, '已应用')
  assert.ok(task.next_run)
})
