import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawn } from 'node:child_process'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { pathToFileURL } from 'node:url'
import { openDatabase } from '../src/db.js'
import { acquirePluginWriteLock } from '../src/services/plugin-write-lock.js'
import { canonicalize } from '../src/lib/json.js'

// Minimal generic signed directory fixture; no vendor helper or ZIP is used.
function createGenericPluginFixture() {
  const id = 'process-lock-plugin'
  const version = '1.0.0'
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'generic-process-plugin-'))
  const pluginDir = path.join(base, 'plugins')
  const versionRoot = path.join(pluginDir, id, version)
  fs.mkdirSync(path.join(versionRoot, 'agent'), { recursive: true })
  fs.mkdirSync(path.join(versionRoot, 'server'), { recursive: true })
  const payload = new Map([
    ['agent/index.js', Buffer.from(`export const provider = { id: '${id}', version: '${version}', authMode: 'official-direct' };\nexport function createDirectProvider() { return {}; }\n`)],
    ['agent/package.json', Buffer.from('{"type":"module"}\n')],
    ['server/provider.json', Buffer.from(JSON.stringify({
      id, version, name: '通用进程竞争插件', authMode: 'official-direct',
      authSchema: { type: 'object', properties: {}, additionalProperties: false },
      capabilities: { cloudProvider: true, accountCreation: true },
    }))],
  ])
  for (const [name, content] of payload) fs.writeFileSync(path.join(versionRoot, name), content, { mode: 0o600 })
  const manifest = {
    app: 'l2-backup', kind: 'storage-plugin', apiVersion: 1, id, version,
    name: '通用进程竞争插件', entry: 'agent/index.js',
    files: Object.fromEntries([...payload].map(([name, content]) => [name, createHash('sha256').update(content).digest('hex')])),
  }
  fs.writeFileSync(path.join(versionRoot, 'manifest.json'), JSON.stringify(manifest), { mode: 0o600 })
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const signature = sign(null, Buffer.from(canonicalize(manifest)), privateKey).toString('base64')
  fs.writeFileSync(path.join(versionRoot, 'manifest.sig'), JSON.stringify({
    algorithm: 'ed25519', keyId: 'generic-process-test', signature,
  }), { mode: 0o600 })
  const timestamp = new Date().toISOString()
  fs.writeFileSync(path.join(pluginDir, id, 'current.json'), JSON.stringify({
    id, version, enabled: true, runtimeEnabled: true, installedAt: timestamp, updatedAt: timestamp, disabledAt: null,
  }), { mode: 0o600 })
  return {
    pluginDir,
    trustedKeys: JSON.stringify([{ keyId: 'generic-process-test', publicKey: publicKey.export({ type: 'spki', format: 'pem' }) }]),
    async cleanup() { fs.rmSync(base, { recursive: true, force: true }) },
  }
}

const SERVER_MODULE = pathToFileURL(path.resolve(import.meta.dirname, '../src/services/plugin-packages.js')).href
const AGENT_MODULE = pathToFileURL(path.resolve(import.meta.dirname, '../../agent/src/plugins/plugin-sync.js')).href
const REGISTRY_MODULE = pathToFileURL(path.resolve(import.meta.dirname, '../../agent/src/plugins/registry.js')).href
const SQLITE_MODULE = pathToFileURL(path.resolve(import.meta.dirname, '../src/db.js')).href

const CHILD_SCRIPT = `
import { setPluginPackageEnabled } from ${JSON.stringify(SERVER_MODULE)};
import { syncAgentPlugins } from ${JSON.stringify(AGENT_MODULE)};
import { CloudDrivePluginRegistry } from ${JSON.stringify(REGISTRY_MODULE)};
import { openDatabase } from ${JSON.stringify(SQLITE_MODULE)};
const mode = process.argv[1];
let running = false;
process.on('message', async message => {
  if (message.type === 'close') { process.exit(0); return; }
  if (message.type !== 'start' || running) return;
  running = true;
  const options = {
    timeoutMs: 10000,
    retryDelayMs: 5,
    onContention: () => { process.send({ type: 'contended', mode }); },
  };
  try {
    let outcome;
    if (mode === 'server') {
      const db = openDatabase(message.databasePath);
      try {
        const result = await setPluginPackageEnabled(db, {
          pluginDir: message.pluginDir,
          pluginTrustedPublicKeys: message.trustedKeys,
          pluginTrustedKeysPath: message.missingTrustedKeys,
          pluginWriteLockOptions: options,
        }, message.auth, message.id, false, { invalidateExisting: false }, 'req-real-server-child');
        outcome = { enabled: result.enabled, runtimeEnabled: result.runtimeEnabled };
      } finally { db.close(); }
    } else {
      const registry = new CloudDrivePluginRegistry({ includeBuiltins: false });
      const result = await syncAgentPlugins({
        pluginDir: message.pluginDir,
        controlUrl: 'http://127.0.0.1:37000',
        nodeId: 'process-lock-agent',
        getToken: () => 'process-lock-token-not-used',
        registry,
        trustedPublicKeys: message.trustedKeys,
        declaration: message.declaration,
        fetchImpl: async () => { throw new Error('真实竞争测试不得下载或访问云盘'); },
        writeLockOptions: options,
      });
      if (!result.ok) throw Object.assign(new Error('Agent 子进程同步失败'), { code: result.results[0]?.code || result.code });
      outcome = { action: result.results[0]?.action, registryHas: registry.has(message.id) };
    }
    process.send({ type: 'completed', mode, outcome });
  } catch (error) {
    process.send({ type: 'failed', mode, code: String(error?.code || 'ERROR'), message: String(error?.message || error) });
    process.exitCode = 1;
  }
});
process.send({ type: 'ready', mode });
`

function spawnOperation(t, mode, completionOrder) {
  const child = spawn(process.execPath, ['--input-type=module', '-e', CHILD_SCRIPT, mode], {
    env: { PATH: process.env.PATH }, stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
  })
  const record = { child, mode, messages: [], stderr: '', exited: null }
  child.stderr.on('data', chunk => { record.stderr += chunk })
  child.on('message', message => {
    record.messages.push(message)
    if (message.type === 'completed') completionOrder.push(mode)
  })
  record.exited = new Promise((resolve, reject) => {
    child.once('error', reject)
    child.once('exit', (code, signal) => resolve({ code, signal }))
  })
  t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL') })
  return record
}

function waitForMessage(record, type) {
  const existing = record.messages.find(message => message.type === type)
  if (existing) return Promise.resolve(existing)
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => finish(reject, new Error(`等待 ${record.mode} 的 ${type} 消息超时: ${record.stderr}`)), 15000)
    const onMessage = () => {
      const message = record.messages.find(candidate => candidate.type === type)
      if (message) finish(resolve, message)
    }
    const onExit = () => finish(reject, new Error(`${record.mode} 未发送 ${type} 即退出: ${record.stderr}`))
    function finish(settle, value) {
      clearTimeout(timer)
      record.child.off('message', onMessage)
      record.child.off('exit', onExit)
      settle(value)
    }
    record.child.on('message', onMessage)
    record.child.on('exit', onExit)
  })
}

async function closeChild(record) {
  if (record.child.connected) record.child.disconnect()
  const exit = await record.exited
  assert.equal(exit.code, 0, record.stderr)
  assert.equal(exit.signal, null)
}

test('真实 Server 子进程与 Agent 子进程竞争同一插件锁，最终状态匹配实际完成顺序', { timeout: 30000 }, async t => {
  const plugins = createGenericPluginFixture()
  const databaseDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'plugin-process-db-'))
  const databasePath = path.join(databaseDirectory, 'control.db')
  const db = openDatabase(databasePath)
  const timestamp = new Date().toISOString()
  db.prepare('INSERT INTO organizations(id,name,created_at) VALUES(?,?,?)').run('org-process-lock', '进程锁测试组织', timestamp)
  db.prepare(`INSERT INTO users(id,organization_id,email,name,role,status,password_hash,totp_secret,created_at,updated_at)
    VALUES(?,?,?,?,'admin','active','not-a-login-credential','',?,?)`)
    .run('admin-process-lock', 'org-process-lock', 'process-lock@example.test', '进程锁测试管理员', timestamp, timestamp)
  db.close()
  t.after(async () => {
    fs.rmSync(databaseDirectory, { recursive: true, force: true })
    await plugins.cleanup()
  })

  const pluginDir = plugins.pluginDir
  const id = 'process-lock-plugin'
  const pointerPath = path.join(pluginDir, id, 'current.json')
  const pointerBefore = JSON.parse(fs.readFileSync(pointerPath, 'utf8'))
  const manifestSha256 = createHash('sha256')
    .update(fs.readFileSync(path.join(pluginDir, id, pointerBefore.version, 'manifest.json'))).digest('hex')
  const beforeBytes = fs.readFileSync(pointerPath)
  const completionOrder = []
  const external = await acquirePluginWriteLock(pluginDir, id)
  const server = spawnOperation(t, 'server', completionOrder)
  const agent = spawnOperation(t, 'agent', completionOrder)
  const children = [server, agent]
  try {
    await Promise.all(children.map(child => waitForMessage(child, 'ready')))
    for (const child of children) {
      child.child.send({
        type: 'start', id, pluginDir, databasePath, trustedKeys: plugins.trustedKeys,
        missingTrustedKeys: path.join(databaseDirectory, 'missing-trusted-keys.json'),
        auth: { user: {
          id: 'admin-process-lock', organizationId: 'org-process-lock', email: 'process-lock@example.test',
          name: '进程锁测试管理员', role: 'admin', status: 'active',
        } },
        declaration: { generation: 'b'.repeat(64), items: [{
          id, version: pointerBefore.version, manifestSha256, enabled: false, runtimeEnabled: false,
          distributable: false, reason: 'RUNTIME_DISABLED', signatureStatus: 'SIGNED', signatureKeyId: 'test-release',
        }] },
      })
    }
    await Promise.all(children.map(child => waitForMessage(child, 'contended')))
    assert.deepEqual(fs.readFileSync(pointerPath), beforeBytes, '两个真实子进程在外部持锁期间均不得改指针')
    assert.deepEqual(completionOrder, [], '锁未释放前任何真实写事务都不得完成')

    await external()
    const [serverDone, agentDone] = await Promise.all([
      waitForMessage(server, 'completed'), waitForMessage(agent, 'completed'),
    ])
    assert.deepEqual(serverDone.outcome, { enabled: false, runtimeEnabled: true })
    assert.deepEqual(agentDone.outcome, { action: '已应用启停', registryHas: false })
    assert.deepEqual([...completionOrder].sort(), ['agent', 'server'])

    const pointer = JSON.parse(fs.readFileSync(pointerPath, 'utf8'))
    const last = completionOrder.at(-1)
    assert.equal(pointer.enabled, false)
    assert.equal(pointer.runtimeEnabled, last === 'server',
      'Server 最后完成时 runtimeEnabled=true；Agent 最后完成时为 false，不允许旧读改写覆盖新事务')
    assert.equal(pointer.version, pointerBefore.version)
    assert.equal(fs.statSync(path.join(pluginDir, id, '.write-lock.sqlite')).isFile(), true)
    await Promise.all(children.map(closeChild))
  } finally {
    await external()
    for (const child of children) {
      if (child.child.exitCode === null && child.child.signalCode === null) child.child.kill('SIGKILL')
    }
  }
})
