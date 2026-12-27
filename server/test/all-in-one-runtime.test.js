import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import os from 'node:os'
import {
  chmod, copyFile, lstat, mkdtemp, mkdir, readFile, readdir, realpath, rm, stat, symlink, writeFile,
} from 'node:fs/promises'
import { execFile, spawn } from 'node:child_process'
import { promisify } from 'node:util'
import { fileURLToPath } from 'node:url'

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url))

const execFileAsync = promisify(execFile)

async function readRuntimeForTest(root) {
  const module = await import(`../../scripts/all-in-one.mjs?test=${encodeURIComponent(root)}`)
  return module._readRuntimeForTest()
}

const KEY_A = `base64:${Buffer.alloc(32, 17).toString('base64')}`
const KEY_B = `base64:${Buffer.alloc(32, 34).toString('base64')}`
const TOKEN = 'C'.repeat(64)
const RUNTIME = Object.freeze({
  CONTROL_BACKUP_KEY: KEY_A,
  BACKUP_MASTER_KEY: KEY_B,
  BOOTSTRAP_AGENT_TOKEN: TOKEN,
})
const HOST_ENVIRONMENT_NAMES = Object.freeze([
  'APP_ROOT', 'PORT', 'PLUGIN_TRUSTED_PUBLIC_KEYS', 'AGENT_DOWNLOAD_ROOT', 'AGENT_PROVIDER',
  'UPDATE_FEED_URL', 'UPDATE_TRUSTED_FEEDS', 'UPDATE_TRUSTED_ORIGINS',
  'UPDATE_PUBLIC_KEY', 'UPDATE_INSTALL_MODE', 'UPDATE_HOST_REQUEST_DIR',
  'UPDATE_STATE_DIR', 'UPDATE_HEALTH_TIMEOUT_MS', 'UPDATE_HEALTH_INTERVAL_MS',
  'UPDATE_MAX_FEED_BYTES', 'UPDATE_MAX_PACKAGE_BYTES', 'UPDATE_MAX_UNPACKED_BYTES',
  'UPDATE_MAX_FILES', 'UPDATE_TIMEOUT_MS', 'UNRELATED_HOST_SECRET',
])

function runtimeText() {
  return `CONTROL_BACKUP_KEY=${KEY_A}\nBACKUP_MASTER_KEY=${KEY_B}\nBOOTSTRAP_AGENT_TOKEN=${TOKEN}\n`
}

function isolateHostEnvironment(t, overrides = {}) {
  const saved = new Map(HOST_ENVIRONMENT_NAMES.map(name => [name, process.env[name]]))
  t.after(() => {
    for (const [name, value] of saved) {
      if (value === undefined) delete process.env[name]
      else process.env[name] = value
    }
  })
  for (const name of HOST_ENVIRONMENT_NAMES) delete process.env[name]
  for (const [name, value] of Object.entries(overrides)) process.env[name] = value
}

async function loadLauncher(t, appRoot, hostEnvironment = {}) {
  isolateHostEnvironment(t, { ...hostEnvironment, APP_ROOT: appRoot })
  return import(`../../scripts/all-in-one.mjs?test=${encodeURIComponent(appRoot)}`)
}

function assertOutside(target, root) {
  assert.notEqual(target, root)
  assert.equal(path.relative(root, target).startsWith('..'), true, `${target} 不得位于 ${root} 内`)
  assert.equal(path.relative(target, root).startsWith('..'), true, `${root} 不得位于 ${target} 内`)
}

test('runtime file permissions are tightened to 0600 instead of failing initialization', async t => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'l2-runtime-permission-'))
  const previousRoot = process.env.APP_ROOT
  process.env.APP_ROOT = base
  t.after(async () => {
    if (previousRoot === undefined) delete process.env.APP_ROOT
    else process.env.APP_ROOT = previousRoot
    await rm(base, { recursive: true, force: true })
  })
  const runtimeDir = path.join(base, 'data', 'control')
  await mkdir(runtimeDir, { recursive: true })
  const file = path.join(runtimeDir, '.runtime')
  await writeFile(file, runtimeText(), { mode: 0o644 })
  const value = await readRuntimeForTest(base)
  assert.equal(value.CONTROL_BACKUP_KEY, KEY_A)
  assert.equal(value.BACKUP_MASTER_KEY, KEY_B)
  assert.equal(value.BOOTSTRAP_AGENT_TOKEN, TOKEN)
  assert.equal((await stat(file)).mode & 0o777, 0o600)
  assert.equal(await readFile(file, 'utf8'), runtimeText())
})

test('runtime content and key material remain unchanged after permission recovery', async t => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'l2-runtime-content-'))
  const previousRoot = process.env.APP_ROOT
  process.env.APP_ROOT = base
  t.after(async () => {
    if (previousRoot === undefined) delete process.env.APP_ROOT
    else process.env.APP_ROOT = previousRoot
    await rm(base, { recursive: true, force: true })
  })
  const runtimeDir = path.join(base, 'data', 'control')
  await mkdir(runtimeDir, { recursive: true })
  const file = path.join(runtimeDir, '.runtime')
  await writeFile(file, runtimeText(), { mode: 0o600 })
  const before = await readFile(file, 'utf8')
  await chmod(file, 0o644)
  const value = await readRuntimeForTest(base)
  assert.deepEqual(Object.keys(value).sort(), ['BACKUP_MASTER_KEY', 'BOOTSTRAP_AGENT_TOKEN', 'CONTROL_BACKUP_KEY'])
  assert.equal(await readFile(file, 'utf8'), before)
  assert.equal((await stat(file)).mode & 0o777, 0o600)
})

test('start explicitly invokes the exported launcher main instead of relying on import.meta.main', async t => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'l2-start-entrypoint-'))
  t.after(() => rm(base, { recursive: true, force: true }))
  await mkdir(path.join(base, 'scripts'), { recursive: true })
  await copyFile(path.resolve(TEST_DIR, '../../start'), path.join(base, 'start'))
  await writeFile(path.join(base, 'scripts', 'all-in-one.mjs'), `
    import { writeFile } from 'node:fs/promises'
    export async function main() {
      await writeFile(process.env.APP_ROOT + '/started.txt', 'started')
    }
  `)
  await execFileAsync(process.execPath, ['start'], { cwd: base, env: { ...process.env, APP_ROOT: '' } })
  assert.equal(await readFile(path.join(base, 'started.txt'), 'utf8'), 'started')
})

test('all-in-one configures an isolated recovery download root for the local Agent', async t => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'l2-download-root-env-'))
  t.after(() => rm(base, { recursive: true, force: true }))
  const hostOverride = path.join(base, 'host-override-downloads')
  const launcher = await loadLauncher(t, base, {
    PORT: '47901',
    AGENT_DOWNLOAD_ROOT: hostOverride,
    UNRELATED_HOST_SECRET: 'placeholder-host-secret-never-forwarded',
  })
  const server = launcher.childEnvironment('server', RUNTIME)
  const agent = launcher.childEnvironment('agent', RUNTIME)
  const dataRoot = path.join(base, 'data')
  const downloadRoot = path.join(dataRoot, 'downloads')

  assert.equal(agent.AGENT_DOWNLOAD_ROOT, downloadRoot)
  assert.equal(agent.AGENT_PROVIDER, 'local-fs')
  assert.equal(Object.hasOwn(server, 'AGENT_DOWNLOAD_ROOT'), false)
  assert.equal(Object.hasOwn(agent, 'UNRELATED_HOST_SECRET'), false)
  assert.equal(Object.hasOwn(server, 'UNRELATED_HOST_SECRET'), false)
  assert.equal(server.PORT, '47901')
  assert.equal(agent.CONTROL_URL, 'http://127.0.0.1:47901')
  assert.equal(server.HOST, '0.0.0.0')
  assert.equal(server.BOOTSTRAP_SOURCE_ROOTS, agent.AGENT_SOURCE_ROOTS)
  assert.equal(server.BOOTSTRAP_REPOSITORY_ROOT, agent.AGENT_REPOSITORY_ROOT)
  assert.equal(server.CONTROL_BACKUP_KEY, RUNTIME.CONTROL_BACKUP_KEY)
  assert.equal(agent.BACKUP_MASTER_KEY, RUNTIME.BACKUP_MASTER_KEY)
  assert.equal(Object.hasOwn(server, 'BACKUP_MASTER_KEY'), false)
  assert.equal(Object.hasOwn(agent, 'CONTROL_BACKUP_KEY'), false)

  for (const root of [
    agent.AGENT_SOURCE_ROOTS,
    agent.AGENT_REPOSITORY_ROOT,
    agent.AGENT_STATE_DIR,
    agent.AGENT_RESTORE_ROOT,
  ]) {
    assertOutside(downloadRoot, root)
  }
})

test('all-in-one directory preparation creates a private downloads directory beside existing data', async t => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'l2-download-root-prepare-'))
  t.after(() => rm(base, { recursive: true, force: true }))
  const dataRoot = path.join(base, 'data')
  const sourceRoot = path.join(dataRoot, 'source')
  const agentStateDir = path.join(dataRoot, 'agent')
  await mkdir(sourceRoot, { recursive: true, mode: 0o700 })
  await mkdir(agentStateDir, { recursive: true, mode: 0o700 })
  const sourceMarker = path.join(sourceRoot, 'existing.txt')
  const stateMarker = path.join(agentStateDir, 'identity.json')
  await writeFile(sourceMarker, 'existing backup source marker')
  await writeFile(stateMarker, 'existing agent state marker')
  const launcher = await loadLauncher(t, base)

  await launcher._prepareDirectoriesForTest()
  const downloadRoot = path.join(dataRoot, 'downloads')
  const info = await lstat(downloadRoot)
  assert.equal(info.isDirectory(), true)
  assert.equal(info.isSymbolicLink(), false)
  assert.equal(info.mode & 0o777, 0o700)
  assert.equal(await realpath(downloadRoot), downloadRoot)
  assert.deepEqual(await readdir(downloadRoot), [])
  assert.equal(await readFile(sourceMarker, 'utf8'), 'existing backup source marker')
  assert.equal(await readFile(stateMarker, 'utf8'), 'existing agent state marker')

  await launcher._prepareDirectoriesForTest()
  assert.deepEqual(await readdir(downloadRoot), [])
  assert.equal(await readFile(sourceMarker, 'utf8'), 'existing backup source marker')
})

test('all-in-one directory preparation rejects a symlinked downloads directory', async t => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'l2-download-root-symlink-'))
  t.after(() => rm(base, { recursive: true, force: true }))
  const dataRoot = path.join(base, 'data')
  const outside = path.join(base, 'outside-downloads')
  await mkdir(dataRoot, { recursive: true, mode: 0o700 })
  await mkdir(outside, { recursive: true, mode: 0o700 })
  await symlink(outside, path.join(dataRoot, 'downloads'), 'dir')
  const launcher = await loadLauncher(t, base)

  await assert.rejects(() => launcher._prepareDirectoriesForTest(), /数据目录不得是符号链接/)
  assert.deepEqual(await readdir(outside), [])
})

// Copy the launcher entry with its own relative script imports (dependency
// following keeps the fixture tree minimal and vendor-neutral).
async function copyLauncherWithImports(base) {
  const scriptsSource = path.resolve(TEST_DIR, '../../scripts')
  const destination = path.join(base, 'scripts')
  await mkdir(destination, { recursive: true })
  const queue = ['all-in-one.mjs']
  const copied = new Set()
  while (queue.length) {
    const name = queue.shift()
    if (!name || copied.has(name)) continue
    copied.add(name)
    const file = path.join(scriptsSource, name)
    await copyFile(file, path.join(destination, name))
    const text = await readFile(file, 'utf8')
    for (const match of text.matchAll(/from\s+['"]\.\/([^'"]+)['"]/g)) queue.push(match[1])
  }
}

async function launcherChildStubs(base) {
  await mkdir(path.join(base, 'server', 'src'), { recursive: true })
  await mkdir(path.join(base, 'agent', 'src'), { recursive: true })
  await writeFile(path.join(base, 'server', 'src', 'index.js'),
    "process.on('SIGTERM', () => process.exit(0)); setInterval(() => {}, 1000)\n")
  await writeFile(path.join(base, 'agent', 'src', 'index.js'),
    "process.on('SIGTERM', () => process.exit(0)); setInterval(() => {}, 1000)\n")
}

test('agent provider resolution defaults local-first and never downgrades an explicit host provider', async t => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'l2-provider-resolution-'))
  t.after(() => rm(base, { recursive: true, force: true }))
  const pluginRoot = path.join(base, 'data', 'plugins', 'sample-plugin')
  const launcher = await loadLauncher(t, base)
  const writePointer = async value => {
    await mkdir(pluginRoot, { recursive: true })
    await writeFile(path.join(pluginRoot, 'current.json'), value)
  }
  const DETECTED = Object.freeze({ authKey: 'a'.repeat(32), dataKey: 'd'.repeat(16) })
  const resolve = options => launcher.resolveAgentProvider(DETECTED, { pluginDir: path.join(base, 'data', 'plugins'), ...options })

  // 未探测到云盘客户端：默认本地优先。
  assert.equal(await launcher.resolveAgentProvider(null, { pluginDir: path.join(base, 'data', 'plugins') }), 'local-fs')
  // 探测到客户端但插件缺失：不得切换到缺失插件导致默认启动失败。
  assert.equal(await resolve({ cloudProviderId: 'sample-plugin' }), 'local-fs')
  // 指针缺失、格式错误或不匹配均不触发自动选择（与 Agent 注册表同口径）：
  // 空对象、非布尔 enabled/runtimeEnabled、id 不匹配一律回退本地默认。
  for (const malformed of [
    '{}',
    '{broken',
    '[]',
    JSON.stringify({ id: 'sample-plugin' }),
    JSON.stringify({ enabled: 'yes' }),
    JSON.stringify({ enabled: true, runtimeEnabled: 'true' }),
    JSON.stringify({ enabled: true, id: 'other-plugin' }),
  ]) {
    await writePointer(malformed)
    assert.equal(await resolve({ cloudProviderId: 'sample-plugin' }), 'local-fs', malformed)
  }
  // 插件已安装且运行可加载（指针 id 匹配）：自动选择该插件。
  await writePointer(JSON.stringify({ id: 'sample-plugin', enabled: true, runtimeEnabled: true }))
  assert.equal(await resolve({ cloudProviderId: 'sample-plugin' }), 'sample-plugin')
  // runtimeEnabled 为 null 时视为未声明，回退 enabled。
  await writePointer(JSON.stringify({ id: 'sample-plugin', enabled: true, runtimeEnabled: null }))
  assert.equal(await resolve({ cloudProviderId: 'sample-plugin' }), 'sample-plugin')
  // 管理停用但显式运行可加载（runtimeEnabled=true，服务既有账号的在途操作）：仍可选。
  await writePointer(JSON.stringify({ enabled: false, runtimeEnabled: true }))
  assert.equal(await resolve({ cloudProviderId: 'sample-plugin' }), 'sample-plugin')
  // runtimeEnabled 缺省回退 enabled：管理停用即运行不可加载，退回本地默认。
  await writePointer(JSON.stringify({ enabled: false }))
  assert.equal(await resolve({ cloudProviderId: 'sample-plugin' }), 'local-fs')
  // invalidateExisting 置 runtimeEnabled=false：退回本地默认。
  await writePointer(JSON.stringify({ enabled: false, runtimeEnabled: false }))
  assert.equal(await resolve({ cloudProviderId: 'sample-plugin' }), 'local-fs')
  // 指针损坏或非对象：fail closed，保持本地默认。
  await writePointer('{broken')
  assert.equal(await resolve({ cloudProviderId: 'sample-plugin' }), 'local-fs')
  await writePointer('[]')
  assert.equal(await resolve({ cloudProviderId: 'sample-plugin' }), 'local-fs')
  // 宿主显式配置原样透传，绝不无声切回本地；显式优先于自动探测。
  assert.equal(await resolve({ explicitProvider: 'explicit-plugin' }), 'explicit-plugin')
  assert.equal(await launcher.resolveAgentProvider(null, { pluginDir: path.join(base, 'data', 'plugins'), explicitProvider: 'explicit-plugin' }), 'explicit-plugin')
})

test('explicit agent provider is forwarded to the agent child only', async t => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'l2-provider-env-'))
  t.after(() => rm(base, { recursive: true, force: true }))
  const launcher = await loadLauncher(t, base)
  const agent = launcher.childEnvironment('agent', RUNTIME)
  const explicit = launcher.childEnvironment('agent', RUNTIME, null, { agentProvider: 'explicit-plugin' })
  assert.equal(agent.AGENT_PROVIDER, 'local-fs')
  assert.equal(explicit.AGENT_PROVIDER, 'explicit-plugin')
  const server = launcher.childEnvironment('server', RUNTIME, null, { agentProvider: 'explicit-plugin' })
  assert.equal(Object.hasOwn(server, 'AGENT_PROVIDER'), false)
})

test('host-configured agent provider reaches the agent child verbatim and shutdown stays clean', async t => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'l2-provider-passthrough-'))
  t.after(() => rm(base, { recursive: true, force: true }))
  await copyFile(path.resolve(TEST_DIR, '../../start'), path.join(base, 'start'))
  await copyLauncherWithImports(base)
  await launcherChildStubs(base)
  const agentEntry = path.join(base, 'agent', 'src', 'index.js')
  await writeFile(agentEntry, "process.stderr.write(`AGENT_PROVIDER=${process.env.AGENT_PROVIDER}\\n`); process.on('SIGTERM', () => process.exit(0)); setInterval(() => {}, 1000)\n")
  const child = spawn(process.execPath, ['start'], {
    cwd: base,
    env: { ...process.env, APP_ROOT: '', AGENT_PROVIDER: 'sample-plugin' },
  })
  t.after(() => { child.kill('SIGKILL') })
  let output = ''
  for (const stream of [child.stdout, child.stderr]) stream.on('data', chunk => { output += String(chunk) })
  const deadline = Date.now() + 20_000
  while (!output.includes('AGENT_PROVIDER=sample-plugin') && Date.now() < deadline) {
    await new Promise(resolve => setTimeout(resolve, 100))
  }
  assert.match(output, /AGENT_PROVIDER=sample-plugin/, 'Agent 子进程必须收到原样透传的显式 Provider 配置')
  child.kill('SIGTERM')
  const exit = await new Promise(resolve => {
    const timer = setTimeout(() => { child.kill('SIGKILL'); resolve({ code: null, signal: 'TIMEOUT' }) }, 30_000)
    child.once('exit', (code, signal) => { clearTimeout(timer); resolve({ code, signal }) })
  })
  assert.equal(exit.code, 0, `一体机应干净退出：${JSON.stringify(exit)}\n${output}`)
  assert.match(output, /\[all-in-one\] 收到 SIGTERM/)
})

test('failing child stops the launcher with a non-zero exit and exit-code diagnostics', async t => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'l2-child-exit-'))
  t.after(() => rm(base, { recursive: true, force: true }))
  await copyFile(path.resolve(TEST_DIR, '../../start'), path.join(base, 'start'))
  await copyLauncherWithImports(base)
  await launcherChildStubs(base)
  await writeFile(path.join(base, 'server', 'src', 'index.js'), 'process.exitCode = 7\n')
  const result = await new Promise(resolve => {
    execFile(process.execPath, ['start'], {
      cwd: base, timeout: 60_000, env: { ...process.env, APP_ROOT: '', AGENT_PROVIDER: '' },
    }, (error, stdout, stderr) => {
      resolve({ code: error ? (error.code ?? 1) : 0, stderr: String(stderr) })
    })
  })
  assert.equal(result.code, 1, `子进程失败时一体机必须以非零码退出\n${result.stderr}`)
  assert.match(result.stderr, /\[all-in-one\] server 子进程意外退出 \(code=7\)/)
  assert.match(result.stderr, /\[all-in-one\] 一体机已停止：server 子进程退出（code=7）/)
})
