import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { ADMIN_PASSWORD, bootstrapAccountId, enrollAgent, login, request, startTestServer, validTask } from './helpers.js'

let server, admin, agentToken, accountId, taskId, runId, restoreId

before(async () => {
  server = await startTestServer()
  admin = await login(server)
  accountId = await bootstrapAccountId(server)
  agentToken = await enrollAgent(server)
  const created = await request(server, 'POST', '/api/v1/backup-tasks', {
    cookie: admin.cookie, csrf: admin.csrf, body: validTask(server, { targetAccountId: accountId }), key: 'http-runtime-task',
  })
  taskId = created.body.data.task.id
  await request(server, 'POST', `/api/v1/backup-tasks/${taskId}/apply`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  const config = await request(server, 'POST', '/api/agent/v1/config/pull', { token: agentToken, body: { nodeId: 'mvp-agent' } })
  const task = config.body.data.tasks.find(item => item.id === taskId)
  await request(server, 'POST', '/api/agent/v1/config/ack', { token: agentToken, body: { nodeId: 'mvp-agent', taskId, configVersion: task.configVersion, status: 'APPLIED' } })
  await request(server, 'POST', `/api/v1/backup-tasks/${taskId}/enable`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  const run = await request(server, 'POST', `/api/v1/backup-tasks/${taskId}/runs`, { cookie: admin.cookie, csrf: admin.csrf, body: {}, key: 'http-runtime-run' })
  runId = run.body.data.run.id
  const succeeded = await request(server, 'POST', '/api/agent/v1/runs/events:batch', {
    token: agentToken,
    body: { nodeId: 'mvp-agent', batchId: 'http-runtime-success', events: [{ runId, sequence: 1, type: 'RUN_SUCCEEDED', occurredAt: new Date().toISOString(), payload: {
      versionId: runId, createdAt: new Date().toISOString(), sizeBytes: 1024, fileCount: 1,
      verification: '强核验', manifestDigest: `sha256:${'b'.repeat(64)}`, summary: 'HTTP 集成版本', manifest: [],
    } }] },
  })
  assert.equal(succeeded.status, 200, succeeded.text)
  const restored = await request(server, 'POST', `/api/v1/backup-sets/${runId}/restore-jobs`, {
    cookie: admin.cookie, csrf: admin.csrf, body: { targetPath: 'restore/http-evidence' }, key: 'http-runtime-restore',
  })
  assert.equal(restored.status, 202, restored.text)
  restoreId = restored.body.data.restoreJob.id
  const commands = await request(server, 'POST', '/api/agent/v1/commands/pull', { token: agentToken, body: { nodeId: 'mvp-agent' } })
  const restoreCommand = commands.body.data.commands.find(command => command.type === 'RESTORE' && command.payload.restoreJobId === restoreId)
  assert.ok(restoreCommand)
  await request(server, 'POST', `/api/agent/v1/commands/${restoreCommand.id}/ack`, { token: agentToken, body: { nodeId: 'mvp-agent', status: 'ACCEPTED', message: '恢复中' } })
  const completed = await request(server, 'POST', `/api/agent/v1/commands/${restoreCommand.id}/ack`, { token: agentToken, body: { nodeId: 'mvp-agent', status: 'COMPLETED', message: '暂存完成', payload: { status: 'PENDING_REVIEW' } } })
  assert.equal(completed.status, 200, completed.text)
})
after(async () => { await server.cleanup() })

test('扫描预览通过真实命令和ACK形成可查询结果', async () => {
  const created = await request(server, 'POST', '/api/v1/scan-previews', {
    cookie: admin.cookie, csrf: admin.csrf, body: { nodeId: 'mvp-agent', sourcePaths: [server.source], maxFiles: 10, maxBytes: 1000 },
  })
  assert.equal(created.status, 202, created.text)
  const previewId = created.body.data.preview.id
  const commands = await request(server, 'POST', '/api/agent/v1/commands/pull', { token: agentToken, body: { nodeId: 'mvp-agent' } })
  const command = commands.body.data.commands.find(item => item.type === 'SCAN_PREVIEW' && item.payload.previewId === previewId)
  assert.ok(command)
  const ack = await request(server, 'POST', `/api/agent/v1/commands/${command.id}/ack`, {
    token: agentToken,
    body: { nodeId: 'mvp-agent', status: 'COMPLETED', message: '扫描完成', payload: {
      previewId, type: 'scan-preview/1', fileCount: 1, directoryCount: 1, totalBytes: 5,
      limits: { maxFiles: 10, maxBytes: 1000 }, truncated: false,
      entries: [{ type: 'file', path: 'data/a.txt', sizeBytes: 5, mode: 420, mtimeMs: 1 }],
    } },
  })
  assert.equal(ack.status, 200, ack.text)
  const result = await request(server, 'GET', `/api/v1/scan-previews/${previewId}`, { cookie: admin.cookie })
  assert.equal(result.status, 200, result.text)
  assert.equal(result.body.data.preview.status, 'SUCCEEDED')
  assert.equal(result.body.data.preview.result.totalBytes, 5)
  assert.equal(result.body.data.preview.result.entries[0].path, 'data/a.txt')
})

test('恢复业务证据按坐标写入，不修改人工复核状态', async () => {
  const created = await request(server, 'POST', `/api/v1/restore-jobs/${restoreId}/evidence`, {
    cookie: admin.cookie, csrf: admin.csrf,
    body: { targetPath: 'restore/http-evidence', type: 'website-structure', files: ['index.html'] },
  })
  assert.equal(created.status, 202, created.text)
  const evidenceId = created.body.data.evidence.id
  const commands = await request(server, 'POST', '/api/agent/v1/commands/pull', { token: agentToken, body: { nodeId: 'mvp-agent' } })
  const command = commands.body.data.commands.find(item => item.type === 'RECOVERY_EVIDENCE' && item.payload.evidenceId === evidenceId)
  assert.ok(command)
  const ack = await request(server, 'POST', `/api/agent/v1/commands/${command.id}/ack`, {
    token: agentToken,
    body: { nodeId: 'mvp-agent', status: 'COMPLETED', message: '证据完成', payload: {
      evidenceId, restoreJobId: restoreId, result: 'PASS', finishedAt: new Date().toISOString(),
      report: { type: 'website-structure', files: [{ path: 'index.html', sizeBytes: 10, sha256: `sha256:${'c'.repeat(64)}` }] },
    } },
  })
  assert.equal(ack.status, 200, ack.text)
  const listed = await request(server, 'GET', `/api/v1/restore-jobs/${restoreId}/evidence`, { cookie: admin.cookie })
  assert.equal(listed.status, 200, listed.text)
  assert.equal(listed.body.data.items[0].result, 'PASS')
  assert.equal(listed.body.data.items[0].report.report.files[0].path, 'index.html')
  const restore = await request(server, 'GET', `/api/v1/restore-jobs/${restoreId}`, { cookie: admin.cookie })
  assert.equal(restore.body.data.restoreJob.reviewed, false)
})

test('告警静默、恢复和订阅保存反映到统一workspace', async () => {
  const failedRun = await request(server, 'POST', `/api/v1/backup-tasks/${taskId}/runs`, { cookie: admin.cookie, csrf: admin.csrf, body: {}, key: 'http-alert-failed-run' })
  const commands = await request(server, 'POST', '/api/agent/v1/commands/pull', { token: agentToken, body: { nodeId: 'mvp-agent' } })
  const command = commands.body.data.commands.find(item => item.type === 'BACKUP_RUN' && item.payload.runId === failedRun.body.data.run.id)
  await request(server, 'POST', `/api/agent/v1/commands/${command.id}/ack`, { token: agentToken, body: { nodeId: 'mvp-agent', status: 'FAILED', message: '真实失败告警' } })
  const alertId = `alert-${failedRun.body.data.run.id}`
  const silenced = await request(server, 'POST', `/api/v1/alerts/${alertId}/silence`, {
    cookie: admin.cookie, csrf: admin.csrf, body: { durationHours: 2, reason: '计划内维护静默' },
  })
  assert.equal(silenced.status, 200, silenced.text)
  let workspace = await request(server, 'GET', '/api/v1/workspace', { cookie: admin.cookie })
  assert.equal(workspace.body.data.alerts.find(alert => alert.id === alertId).status, '已静默')
  const saved = await request(server, 'PUT', '/api/v1/notification-subscriptions', {
    cookie: admin.cookie, csrf: admin.csrf,
    body: { success: true, failure: true, unknown: true, storage: false, recovery: true, quietStart: '21:30', quietEnd: '07:30' },
  })
  assert.equal(saved.status, 200, saved.text)
  const unsilenced = await request(server, 'DELETE', `/api/v1/alerts/${alertId}/silence`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  assert.equal(unsilenced.status, 200, unsilenced.text)
  workspace = await request(server, 'GET', '/api/v1/workspace', { cookie: admin.cookie })
  assert.equal(workspace.body.data.alerts.find(alert => alert.id === alertId).status, '未处理')
  assert.equal(workspace.body.data.subscriptions.quietStart, '21:30')
})

test('改密通过真实HTTP完成：仅校验当前密码，二次验证端点均已移除', async () => {
  // 恢复码与 MFA 端点已移除，携带有效会话也返回 404。
  for (const route of ['/api/v1/auth/recovery-codes', '/api/v1/auth/mfa', '/api/v1/auth/mfa/rotate']) {
    const removed = await request(server, 'POST', route, {
      cookie: admin.cookie, csrf: admin.csrf, body: { currentPassword: ADMIN_PASSWORD, ticket: 'legacy', code: '000000' },
    })
    assert.equal(removed.status, 404, route)
  }
  const nextPassword = 'new-admin-password-123456'
  const changed = await request(server, 'POST', '/api/v1/auth/password', {
    cookie: admin.cookie, csrf: admin.csrf, body: { currentPassword: ADMIN_PASSWORD, newPassword: nextPassword },
  })
  assert.equal(changed.status, 200, changed.text)
  assert.deepEqual(changed.body.data, { changed: true, requiresLogin: true })
  assert.match(changed.headers.get('set-cookie') || '', /control_session=;/)
  assert.equal((await request(server, 'GET', '/api/v1/auth/me', { cookie: admin.cookie })).status, 401)
  const oldLogin = await login(server, { password: ADMIN_PASSWORD })
  assert.equal(oldLogin.status, 401)
  const changedLogin = await login(server, { password: nextPassword })
  assert.equal(changedLogin.status, 200, changedLogin.text)
  const restored = await request(server, 'POST', '/api/v1/auth/password', {
    cookie: changedLogin.cookie, csrf: changedLogin.csrf, body: { currentPassword: nextPassword, newPassword: ADMIN_PASSWORD },
  })
  assert.equal(restored.status, 200, restored.text)
  const finalLogin = await login(server, { password: ADMIN_PASSWORD })
  assert.equal(finalLogin.status, 200, finalLogin.text)
})
