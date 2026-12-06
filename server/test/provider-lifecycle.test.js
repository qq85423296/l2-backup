import test from 'node:test'
import assert from 'node:assert/strict'
import {
  bootstrapAccountId, login, request, startTestServer, validTask,
} from './helpers.js'
import { assertProviderEnabled } from '../src/services/provider-registry.js'
import { requireEnabledAccountProvider } from '../src/services/storage-common.js'

async function patchProvider(server, admin, body) {
  return request(server, 'PATCH', '/api/admin/v1/providers/local-fs', {
    cookie: admin.cookie, csrf: admin.csrf, body,
  })
}

test('local provider disable has separate new-account and existing-account semantics', async t => {
  const server = await startTestServer()
  t.after(() => server.cleanup())
  const admin = await login(server)
  const accountId = await bootstrapAccountId(server)
  const created = await request(server, 'POST', '/api/v1/backup-tasks', {
    cookie: admin.cookie, csrf: admin.csrf, key: 'provider-lifecycle-task',
    body: validTask(server, { targetAccountId: accountId, manualOnly: true }),
  })
  assert.equal(created.status, 201, created.text)
  const taskId = created.body.data.task.id
  server.db.prepare("UPDATE backup_tasks SET config_status='已应用',apply_requested=1,desired_version=revision,applied_version=revision WHERE id=?").run(taskId)
  const run = await request(server, 'POST', `/api/v1/backup-tasks/${taskId}/test-runs`, {
    cookie: admin.cookie, csrf: admin.csrf, key: 'provider-lifecycle-run', body: {},
  })
  assert.equal(run.status, 202, run.text)
  const runId = run.body.data.run.id
  server.db.prepare("UPDATE backup_runs SET status='运行中' WHERE id=?").run(runId)
  server.db.prepare("UPDATE commands SET status='RUNNING' WHERE run_id=?").run(runId)
  const accountBefore = server.db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(accountId)

  const hideNew = await patchProvider(server, admin, { enabled: false, invalidateExisting: false })
  assert.equal(hideNew.status, 200, hideNew.text)
  assert.equal(hideNew.body.data.provider.enabled, false)
  assert.equal(hideNew.body.data.provider.invalidateExisting, false)
  assert.equal(hideNew.body.data.provider.runtimeEnabled, true)
  assert.equal(hideNew.body.data.impact.accounts, 1)
  assert.equal(hideNew.body.data.impact.tasks, 1)
  assert.equal(server.db.prepare('SELECT provider_disabled_at FROM storage_accounts WHERE id=?').get(accountId).provider_disabled_at, null)
  assert.throws(() => assertProviderEnabled(server.db, 'local-fs'), { code: 'PROVIDER_DISABLED' })
  assert.equal(requireEnabledAccountProvider(server.db, server.db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(accountId)), 'local-fs')
  assert.equal((await request(server, 'GET', '/api/v1/providers', { cookie: admin.cookie })).body.data.items.some(item => item.id === 'local-fs'), false)

  const invalidate = await patchProvider(server, admin, { enabled: false, invalidateExisting: true })
  assert.equal(invalidate.status, 200, invalidate.text)
  assert.equal(invalidate.body.data.provider.invalidateExisting, true)
  assert.equal(invalidate.body.data.provider.runtimeEnabled, true) // local-fs code remains; account gate blocks work.
  const disabledAccount = server.db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(accountId)
  assert.ok(disabledAccount.provider_disabled_at)
  assert.equal(disabledAccount.credential_ciphertext, accountBefore.credential_ciphertext)
  assert.equal(disabledAccount.status, accountBefore.status)
  assert.throws(() => requireEnabledAccountProvider(server.db, disabledAccount), { code: 'PROVIDER_DISABLED' })
  assert.equal(server.db.prepare('SELECT status FROM backup_runs WHERE id=?').get(runId).status, '运行中')
  assert.equal(server.db.prepare('SELECT status FROM commands WHERE run_id=?').get(runId).status, 'RUNNING')

  const taskBeforeEnable = server.db.prepare('SELECT enabled,manual_only FROM backup_tasks WHERE id=?').get(taskId)
  const enabled = await patchProvider(server, admin, { enabled: true, invalidateExisting: false })
  assert.equal(enabled.status, 200, enabled.text)
  assert.equal(enabled.body.data.provider.enabled, true)
  assert.equal(server.db.prepare('SELECT provider_disabled_at FROM storage_accounts WHERE id=?').get(accountId).provider_disabled_at, null)
  assert.deepEqual(server.db.prepare('SELECT enabled,manual_only FROM backup_tasks WHERE id=?').get(taskId), taskBeforeEnable)
  assert.equal(requireEnabledAccountProvider(server.db, server.db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(accountId)), 'local-fs')
})
