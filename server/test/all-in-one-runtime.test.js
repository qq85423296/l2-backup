import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import os from 'node:os'
import {
  chmod, copyFile, lstat, mkdtemp, mkdir, readFile, readdir, realpath, rm, stat, symlink, writeFile,
} from 'node:fs/promises'
import { execFile } from 'node:child_process'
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
  'APP_ROOT', 'PORT', 'PLUGIN_TRUSTED_PUBLIC_KEYS', 'AGENT_DOWNLOAD_ROOT',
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
