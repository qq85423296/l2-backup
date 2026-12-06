import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawn } from 'node:child_process'
import { pathToFileURL } from 'node:url'
import { acquirePluginWriteLock } from '../src/services/plugin-write-lock.js'
import { readExternalProviderDefinitions } from '../../agent/src/plugins/external-loader.js'

const MODULE_URL = pathToFileURL(path.resolve(import.meta.dirname, '../src/services/plugin-write-lock.js')).href
const LOCK_NAME = '.write-lock.sqlite'

function temporaryRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'plugin-write-lock-'))
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  return root
}

const CHILD_SCRIPT = `
import { acquirePluginWriteLock } from ${JSON.stringify(MODULE_URL)};
const [root, id] = process.argv.slice(1);
let release = null;
process.on('message', message => {
  if (message !== 'release' || !release) return;
  release().then(() => process.exit(0), error => {
    process.stderr.write(String(error?.code || error));
    process.exit(2);
  });
});
try {
  release = await acquirePluginWriteLock(root, id, {
    timeoutMs: 5000,
    retryDelayMs: 5,
    onContention: () => { process.send({ type: 'contended' }); },
  });
  process.send({ type: 'acquired', pid: process.pid });
} catch (error) {
  process.send({ type: 'error', code: String(error?.code || 'ERROR') });
  process.exit(1);
}
`

function spawnLockChild(t, root, id) {
  const child = spawn(process.execPath, ['--input-type=module', '-e', CHILD_SCRIPT, root, id], {
    env: { PATH: process.env.PATH }, stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
  })
  const record = { child, messages: [], stderr: '', exited: null }
  child.stderr.on('data', chunk => { record.stderr += chunk })
  child.on('message', message => record.messages.push(message))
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
    const timer = setTimeout(() => finish(reject, new Error(`等待子进程消息 ${type} 超时: ${record.stderr}`)), 10000)
    const onMessage = () => {
      const message = record.messages.find(candidate => candidate.type === type)
      if (message) finish(resolve, message)
    }
    const onExit = () => finish(reject, new Error(`子进程未发送 ${type} 即退出: ${record.stderr}`))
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

async function releaseChild(record) {
  record.child.send('release')
  const exit = await record.exited
  assert.equal(exit.code, 0, record.stderr)
  assert.equal(exit.signal, null)
}

test('同进程竞争真实等待并在释放后取得，等待超时有界且锁文件不删除', async t => {
  const root = temporaryRoot(t)
  const id = 'shared-plugin'
  const filename = path.join(root, id, LOCK_NAME)
  const first = await acquirePluginWriteLock(root, id)
  let notify
  const contended = new Promise(resolve => { notify = resolve })
  let acquired = false
  const waiting = acquirePluginWriteLock(root, id, {
    timeoutMs: 5000, retryDelayMs: 5, onContention: notify,
  }).then(release => { acquired = true; return release })
  await contended
  assert.equal(acquired, false, '外部持锁期间竞争者不得取得锁')
  assert.equal(fs.existsSync(filename), true)
  await first()
  const second = await waiting
  assert.equal(acquired, true)
  await second()
  await second()

  let timeoutNotify
  const timeoutContended = new Promise(resolve => { timeoutNotify = resolve })
  const held = await acquirePluginWriteLock(root, id)
  const timedOut = acquirePluginWriteLock(root, id, {
    timeoutMs: 40, retryDelayMs: 5, onContention: timeoutNotify,
  })
  await timeoutContended
  await assert.rejects(timedOut, error => error.code === 'PLUGIN_WRITE_LOCK_TIMEOUT')
  assert.equal(fs.existsSync(filename), true, '超时和正常释放均不得删除锁文件')
  await held()
  const after = await acquirePluginWriteLock(root, id)
  await after()
})

test('两个真实进程发生内核锁竞争，持有者释放后等待者才取得', async t => {
  const root = temporaryRoot(t)
  const id = 'multi-process'
  const holder = spawnLockChild(t, root, id)
  await waitForMessage(holder, 'acquired')
  const contender = spawnLockChild(t, root, id)
  await waitForMessage(contender, 'contended')
  assert.equal(contender.messages.some(message => message.type === 'acquired'), false)
  await releaseChild(holder)
  await waitForMessage(contender, 'acquired')
  const filename = path.join(root, id, LOCK_NAME)
  assert.equal(fs.statSync(filename).isFile(), true)
  await releaseChild(contender)
  assert.equal(fs.existsSync(filename), true)
})

test('真实 SIGKILL 由内核释放锁，固定文件保留且下一进程可立即取得', async t => {
  const root = temporaryRoot(t)
  const id = 'crash-plugin'
  const crashed = spawnLockChild(t, root, id)
  await waitForMessage(crashed, 'acquired')
  const filename = path.join(root, id, LOCK_NAME)
  const before = fs.statSync(filename)
  crashed.child.kill('SIGKILL')
  const exit = await crashed.exited
  assert.equal(exit.signal, 'SIGKILL', crashed.stderr)
  assert.equal(fs.existsSync(filename), true, '崩溃后不得误删固定锁文件')
  assert.equal(fs.statSync(filename).ino, before.ino)

  const next = spawnLockChild(t, root, id)
  await waitForMessage(next, 'acquired')
  await releaseChild(next)
  assert.equal(fs.existsSync(filename), true)
})

test('每插件固定锁元数据不破坏 loader 启动发现，也不伪造版本或指针', async t => {
  const root = temporaryRoot(t)
  const id = 'metadata-only'
  const release = await acquirePluginWriteLock(root, id)
  await release()
  assert.deepEqual(await readExternalProviderDefinitions(root), [])
  assert.deepEqual(fs.readdirSync(path.join(root, id)), [LOCK_NAME])
  assert.equal(fs.existsSync(path.join(root, id, 'current.json')), false)
})

test('锁路径创建失败映射为稳定的中文 PLUGIN_WRITE_LOCK 错误', async t => {
  const root = temporaryRoot(t)
  // The plugin id path already exists as a regular file: recursive mkdir raises
  // EEXIST, which must not leak as a raw filesystem error.
  const blocked = 'blocked-plugin'
  fs.writeFileSync(path.join(root, blocked), 'not-a-directory')
  await assert.rejects(acquirePluginWriteLock(root, blocked, { timeoutMs: 50 }),
    error => error.status === 503 && error.code === 'PLUGIN_WRITE_LOCK_UNAVAILABLE'
      && /无法建立插件跨进程写锁/.test(error.message))

  // The plugin root itself is a regular file: same stable mapping.
  const fileRoot = path.join(root, 'root-as-file')
  fs.writeFileSync(fileRoot, 'not-a-directory')
  await assert.rejects(acquirePluginWriteLock(fileRoot, 'any-plugin', { timeoutMs: 50 }),
    error => error.status === 503 && error.code === 'PLUGIN_WRITE_LOCK_UNAVAILABLE')

  // An unwritable parent maps to the same error instead of a raw EACCES.
  if (typeof process.getuid === 'function' && process.getuid() !== 0) {
    const readOnlyParent = path.join(root, 'read-only-parent')
    fs.mkdirSync(readOnlyParent, { recursive: true })
    fs.chmodSync(readOnlyParent, 0o500)
    try {
      await assert.rejects(acquirePluginWriteLock(path.join(readOnlyParent, 'plugins'), 'any-plugin', { timeoutMs: 50 }),
        error => error.status === 503 && error.code === 'PLUGIN_WRITE_LOCK_UNAVAILABLE')
    } finally {
      fs.chmodSync(readOnlyParent, 0o700)
    }
  }
})

test('符号链接插件根 realpath 到同一锁文件，插件 ID 目录仍拒绝符号链接', async t => {
  const base = temporaryRoot(t)
  const realRoot = path.join(base, 'real-plugins')
  const linkedRoot = path.join(base, 'linked-plugins')
  fs.mkdirSync(realRoot, { recursive: true })
  fs.symlinkSync(realRoot, linkedRoot)
  const id = 'shared-root'

  const viaLink = await acquirePluginWriteLock(linkedRoot, id)
  const lockFile = path.join(realRoot, id, LOCK_NAME)
  assert.equal(fs.existsSync(lockFile), true, '锁文件必须落在 realpath 后的真实根')

  let contended = false
  const viaRealRoot = acquirePluginWriteLock(realRoot, id, {
    timeoutMs: 3000, retryDelayMs: 5, onContention: () => { contended = true },
  })
  await new Promise(resolve => setTimeout(resolve, 50))
  assert.equal(contended, true, '同一真实根的符号链接路径与真实路径必须竞争同一把锁')
  await viaLink()
  const second = await viaRealRoot
  await second()

  // The plugin id directory itself stays a hard boundary: no symlink aliasing.
  const outside = path.join(base, 'outside')
  fs.mkdirSync(outside, { recursive: true })
  fs.symlinkSync(outside, path.join(realRoot, 'evil-plugin'))
  await assert.rejects(acquirePluginWriteLock(realRoot, 'evil-plugin', { timeoutMs: 50 }),
    error => error.status === 500 && error.code === 'PLUGIN_WRITE_LOCK_INVALID')
})
