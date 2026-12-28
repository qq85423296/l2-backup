import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { ControlClient } from '../src/control-client.js'
import { loadAgentConfig } from '../src/config.js'

test('ControlClient 使用显式 Unix 套接字访问控制面', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'l2-agent-sock-'))
  const socketPath = path.join(directory, 'c.sock')
  const seen = []
  const server = http.createServer(async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    seen.push({
      method: req.method,
      url: req.url,
      authorization: req.headers.authorization,
      body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
    })
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ code: 'OK', message: '操作成功', data: { accepted: true }, requestId: 'r1' }))
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(socketPath, resolve)
  })
  t.after(async () => {
    await new Promise(resolve => server.close(resolve))
    fs.rmSync(directory, { recursive: true, force: true })
  })
  const client = new ControlClient({
    baseUrl: 'http://localhost',
    getToken: () => 'agent-token-for-socket-test-123456',
    socketPath,
    timeoutMs: 2000,
  })
  const result = await client.heartbeat({ nodeId: 'node-a', protocolVersion: '1.0' })
  assert.equal(result.accepted, true)
  assert.deepEqual(seen, [{
    method: 'POST',
    url: '/api/agent/v1/heartbeat',
    authorization: 'Bearer agent-token-for-socket-test-123456',
    body: { nodeId: 'node-a', protocolVersion: '1.0' },
  }])
})

test('Agent 配置读取并校验 AGENT_CONTROL_SOCKET', () => {
  const baseEnv = {
    AGENT_STATE_DIR: path.join(process.cwd(), '.tmp-agent-state'),
    AGENT_SOURCE_ROOTS: process.cwd(),
    AGENT_REPOSITORY_ROOT: path.join(process.cwd(), '.tmp-repository'),
    AGENT_RESTORE_ROOT: path.join(process.cwd(), '.tmp-restore'),
    AGENT_CONTROL_URL: 'http://localhost',
    AGENT_NODE_ID: 'local-agent',
    AGENT_ENROLLMENT_TOKEN: 'a'.repeat(48),
    BACKUP_MASTER_KEY: 'base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
  }
  const config = loadAgentConfig({ ...baseEnv, AGENT_CONTROL_SOCKET: '/var/apps/l2-backup/target/app.sock' })
  assert.equal(config.controlSocket, '/var/apps/l2-backup/target/app.sock')
  assert.throws(() => loadAgentConfig({ ...baseEnv, AGENT_CONTROL_SOCKET: 'relative.sock' }), /绝对路径/)
})
