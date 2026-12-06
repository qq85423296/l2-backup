import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { execFile, spawn } from 'node:child_process'
import { promisify } from 'node:util'
import { fileURLToPath } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import { createUser, login, request, startTestServer, ADMIN_PASSWORD, AGENT_TOKEN } from './helpers.js'

const exec = promisify(execFile)
const cli = fileURLToPath(new URL('../src/cli.js', import.meta.url))
const index = fileURLToPath(new URL('../src/index.js', import.meta.url))
const BACKUP_KEY = '11'.repeat(32)

test('在线 VACUUM INTO 加密备份、全新目录恢复、完整性与防覆盖', async () => {
  const server = await startTestServer()
  try {
    const admin = await login(server)
    await createUser(server, admin, { email: 'backup-user@example.test', role: 'viewer' })
    const output = path.join(server.directory, 'backup.enc')
    const env = { ...process.env, CONTROL_DB_PATH: server.config.dbPath, CONTROL_BACKUP_KEY: BACKUP_KEY }
    const backed = await exec(process.execPath, [cli, 'backup', '--output', output], { env })
    assert.match(backed.stdout, /integrity_check=ok/)
    assert.equal(fs.readFileSync(output).subarray(0, 8).toString(), 'YDYCDBK1')
    assert.notEqual(fs.readFileSync(output).subarray(0, 16).toString(), 'SQLite format 3\u0000')
    await assert.rejects(() => exec(process.execPath, [cli, 'backup', '--output', output], { env }), /拒绝覆盖/)

    const target = path.join(server.directory, 'offline-restore')
    const restored = await exec(process.execPath, [cli, 'restore', '--input', output, '--target', target], { env })
    assert.match(restored.stdout, /integrity_check=ok/)
    const db = new DatabaseSync(path.join(target, 'control.db'), { readOnly: true })
    assert.equal(db.prepare('PRAGMA integrity_check').get().integrity_check, 'ok')
    assert.equal(db.prepare('SELECT COUNT(*) AS count FROM users').get().count, 2)
    db.close()
    await assert.rejects(() => exec(process.execPath, [cli, 'restore', '--input', output, '--target', target], { env }), /全新或空目录/)

    const tamperedPath = path.join(server.directory, 'tampered.enc')
    const tampered = fs.readFileSync(output)
    tampered[30] ^= 0xff
    fs.writeFileSync(tamperedPath, tampered)
    const tamperedTarget = path.join(server.directory, 'tampered-target')
    await assert.rejects(() => exec(process.execPath, [cli, 'restore', '--input', tamperedPath, '--target', tamperedTarget], { env }))
    assert.equal(fs.existsSync(path.join(tamperedTarget, 'control.db')), false)
    assert.deepEqual(fs.readdirSync(tamperedTarget), [])

    const wrongKeyTarget = path.join(server.directory, 'wrong-key-target')
    await assert.rejects(() => exec(process.execPath, [cli, 'restore', '--input', output, '--target', wrongKeyTarget], {
      env: { ...env, CONTROL_BACKUP_KEY: '22'.repeat(32) },
    }))
    assert.equal(fs.existsSync(path.join(wrongKeyTarget, 'control.db')), false)
    assert.deepEqual(fs.readdirSync(wrongKeyTarget), [])
  } finally { await server.cleanup() }
})

test('bootstrap 不再输出 TOTP；totp 子命令已移除；正式启动缺少秘密即失败且日志不泄密', async () => {
  // 二次验证已移除：bootstrap 只生成密码与注册令牌，totp 子命令不复存在。
  const generated = await exec(process.execPath, [cli, 'bootstrap'], { env: { ...process.env } })
  assert.match(generated.stdout, /^ADMIN_PASSWORD=.+$/m)
  assert.match(generated.stdout, /^BOOTSTRAP_AGENT_TOKEN=.+$/m)
  assert.equal(generated.stdout.includes('ADMIN_TOTP_SECRET'), false)
  await assert.rejects(() => exec(process.execPath, [cli, 'totp'], { env: { ...process.env, ADMIN_TOTP_SECRET: 'JBSWY3DPEHPK3PXP' } }), /命令必须是 bootstrap、backup 或 restore/)
  await assert.rejects(() => exec(process.execPath, [index], { env: { ...process.env, ADMIN_PASSWORD: '', BOOTSTRAP_AGENT_TOKEN: '' } }), /缺少环境变量/)

  const server = await startTestServer()
  const child = spawn(process.execPath, [index], {
    env: {
      ...process.env, NODE_ENV: 'pilot', CONTROL_DB_PATH: path.join(server.directory, 'index-control.db'),
      HOST: '127.0.0.1', PORT: '0', ADMIN_PASSWORD, BOOTSTRAP_AGENT_TOKEN: AGENT_TOKEN,
      BOOTSTRAP_SOURCE_ROOTS: server.source, BOOTSTRAP_REPOSITORY_ROOT: server.repository,
      SCHEDULER_INTERVAL_MS: '3600000', COOKIE_SECURE: 'false', CONTROL_BACKUP_KEY: BACKUP_KEY,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let output = ''
  child.stdout.on('data', chunk => { output += chunk })
  child.stderr.on('data', chunk => { output += chunk })
  let listeningPort = 0
  try {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`服务启动超时: ${output}`)), 10000)
      child.stderr.on('data', () => {
        const match = output.match(/控制面已监听 http:\/\/127\.0\.0\.1:(\d+)\r?\n/)
        if (match) { listeningPort = Number(match[1]); clearTimeout(timer); resolve() }
      })
      child.once('exit', code => {
        if (!listeningPort) { clearTimeout(timer); reject(new Error(`服务提前退出 ${code}: ${output}`)) }
      })
    })
    const health = await fetch(`http://127.0.0.1:${listeningPort}/health/live`)
    assert.equal(health.status, 200)
    assert.equal((await health.json()).data.status, 'ok')
    assert.equal(child.exitCode, null)
    assert.doesNotMatch(output, /TypeError|MODULE_NOT_FOUND/)
    assert.equal(output.includes(ADMIN_PASSWORD), false)
    assert.equal(output.includes(AGENT_TOKEN), false)
    assert.match(output, /BOOTSTRAP_NODE_ID=mvp-agent/)
  } finally {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = new Promise(resolve => child.once('exit', resolve))
      child.kill('SIGTERM')
      await exited
    }
    await server.cleanup()
  }
})

test('仅配置的 DSH 来源可嵌入静态页面，API 仍禁止 framing', async () => {
  const server = await startTestServer({ withPublic: true, env: { CONTROL_FRAME_ANCESTORS: 'http://192.168.0.154:3080' } })
  try {
    const page = await fetch(`${server.baseUrl}/app/tasks`, { headers: { accept: 'text/html' } })
    assert.equal(page.status, 200)
    assert.equal(page.headers.get('x-frame-options'), null)
    assert.equal(page.headers.get('content-security-policy'), "frame-ancestors 'self' http://192.168.0.154:3080")
    const api = await request(server, 'GET', '/health/live')
    assert.equal(api.headers.get('x-frame-options'), 'DENY')
  } finally { await server.cleanup() }
})

test('health/live、capabilities、静态安全路径与 SPA fallback', async () => {
  const server = await startTestServer({ withPublic: true })
  try {
    const live = await request(server, 'GET', '/health/live')
    assert.equal(live.status, 200)
    assert.equal(live.body.data.status, 'ok')
    const ready = await request(server, 'GET', '/health/ready')
    assert.equal(ready.body.data.database, 'ok')
    const capabilities = await request(server, 'GET', '/api/v1/system/capabilities')
    assert.deepEqual(capabilities.body.data, {
      realAuth: true, rbac: true, localFsProvider: true, cloudProvider: false,
      physicalDelete: true, productionOverwrite: false, remoteShell: false, remoteUpgrade: false,
    })
    const asset = await request(server, 'GET', '/assets/app.js')
    assert.equal(asset.status, 200)
    assert.match(asset.text, /real-static/)
    const fallback = await fetch(`${server.baseUrl}/app/tasks`, { headers: { accept: 'text/html' } })
    assert.equal(fallback.status, 200)
    assert.match(await fallback.text(), /Real control plane/)
    const traversal = await request(server, 'GET', '/%2e%2e/secret.txt', { headers: { accept: 'text/html' } })
    assert.notEqual(traversal.text, 'must-not-be-served')
    const symlink = await request(server, 'GET', '/escape.txt')
    assert.equal(symlink.status, 404)
    assert.equal(symlink.text.includes('must-not-be-served'), false)
    const api = await request(server, 'GET', '/api/not-found', { headers: { accept: 'text/html' } })
    assert.equal(api.status, 401)
    assert.equal(api.body.code, 'AUTH_REQUIRED')
  } finally { await server.cleanup() }
})
