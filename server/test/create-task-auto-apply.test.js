import test from 'node:test'
import assert from 'node:assert/strict'
import { bootstrapAccountId, login, request, startTestServer, validTask } from './helpers.js'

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
