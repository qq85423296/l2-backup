import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { bootstrapAccountId, createUser, enrollAgent, login, request, startTestServer, validTask } from './helpers.js'

let server, admin, agentToken, runId
before(async () => {
  server = await startTestServer()
  admin = await login(server)
  const accountId = await bootstrapAccountId(server)
  agentToken = await enrollAgent(server)
  const created = await request(server, 'POST', '/api/v1/backup-tasks', { cookie: admin.cookie, csrf: admin.csrf, body: validTask(server, { targetAccountId: accountId }), key: 'sse-task' })
  const taskId = created.body.data.task.id
  await request(server, 'POST', `/api/v1/backup-tasks/${taskId}/apply`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  const config = await request(server, 'POST', '/api/agent/v1/config/pull', { token: agentToken, body: { nodeId: 'mvp-agent' } })
  const task = config.body.data.tasks.find(item => item.id === taskId)
  await request(server, 'POST', '/api/agent/v1/config/ack', { token: agentToken, body: { nodeId: 'mvp-agent', taskId, configVersion: task.configVersion, status: 'APPLIED' } })
  await request(server, 'POST', `/api/v1/backup-tasks/${taskId}/enable`, { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  const run = await request(server, 'POST', `/api/v1/backup-tasks/${taskId}/runs`, { cookie: admin.cookie, csrf: admin.csrf, body: {}, key: 'sse-run' })
  runId = run.body.data.run.id
  await request(server, 'POST', '/api/agent/v1/runs/events:batch', {
    token: agentToken,
    body: {
      nodeId: 'mvp-agent', batchId: 'sse-event',
      events: [{
        runId, sequence: 1, type: 'RUN_SUCCEEDED', occurredAt: new Date().toISOString(),
        payload: {
          versionId: runId, createdAt: new Date().toISOString(), sizeBytes: 100, fileCount: 1,
          verification: '强核验', manifestDigest: `sha256:${'e'.repeat(64)}`, summary: 'SSE 真实版本', manifest: [],
        },
      }],
    },
  })
})
after(async () => { await server.cleanup() })

test('SSE按scope发送真实运行事件，未授权用户不能订阅', async () => {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), 3000)
  try {
    const response = await fetch(`${server.baseUrl}/api/v1/backup-runs/${runId}/events/stream`, {
      headers: { cookie: admin.cookie }, signal: controller.signal,
    })
    assert.equal(response.status, 200)
    assert.match(response.headers.get('content-type') || '', /text\/event-stream/)
    const reader = response.body.getReader()
    const first = await reader.read()
    const text = new TextDecoder().decode(first.value)
    assert.ok(text.includes('event: run-event'))
    assert.ok(text.includes('RUN_SUCCEEDED'))
    assert.ok(text.includes(runId))
    await reader.cancel()
  } finally {
    clearTimeout(timer)
  }
  const viewer = await createUser(server, admin, { email: 'sse-viewer@example.test', role: 'viewer', nodeIds: [], accountIds: [] })
  const session = await login(server, { email: viewer.email, password: viewer.password })
  const denied = await fetch(`${server.baseUrl}/api/v1/backup-runs/${runId}/events/stream`, { headers: { cookie: session.cookie } })
  assert.ok([403, 404].includes(denied.status))
})
