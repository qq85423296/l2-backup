#!/usr/bin/env node

import { constants } from 'node:fs'
import { chmod, mkdir, open, readFile, realpath, unlink } from 'node:fs/promises'
import { randomBytes } from 'node:crypto'
import path from 'node:path'
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
async function detectProtocolConstants() { return null }

const APP_ROOT = path.resolve(process.env.APP_ROOT || fileURLToPath(new URL('..', import.meta.url)))
const IS_CONTAINER = APP_ROOT === '/app'
const DATA_ROOT = IS_CONTAINER ? '/data' : path.join(APP_ROOT, 'data')
// PORT plus the allow-listed UPDATE_* settings below are the only inherited
// host settings, keeping child environments deterministic for isolated tests.
const PORT = process.env.PORT || String(IS_CONTAINER ? 8080 : 41008)
const RUNTIME_FILE = path.join(DATA_ROOT, 'control', '.runtime')
const SECRET_NAMES = Object.freeze([
  'CONTROL_BACKUP_KEY',
  'BACKUP_MASTER_KEY',
  'BOOTSTRAP_AGENT_TOKEN',
])
const DIRECTORIES = Object.freeze([
  'control',
  'agent',
  'source',
  'repository',
  'staging',
  // 本机节点恢复下载根与备份源、仓库、Agent 状态和暂存保持同级隔离。
  'downloads',
  'reference-auth',
  'plugins',
  'plugin-archives',
].map(name => path.join(DATA_ROOT, name)))
// Host update settings reach the server child only when the host defines them
// explicitly. The launcher itself never injects a feed, key, or any other
// update default, so the all-in-one cannot enable updates on its own; an
// unset or empty value keeps updates unconfigured exactly as before.
const UPDATE_ENV_NAMES = Object.freeze([
  'UPDATE_FEED_URL',
  'UPDATE_TRUSTED_FEEDS',
  'UPDATE_TRUSTED_ORIGINS',
  'UPDATE_PUBLIC_KEY',
  'UPDATE_INSTALL_MODE',
  'UPDATE_HOST_REQUEST_DIR',
  'UPDATE_STATE_DIR',
  'UPDATE_HEALTH_TIMEOUT_MS',
  'UPDATE_HEALTH_INTERVAL_MS',
  'UPDATE_MAX_FEED_BYTES',
  'UPDATE_MAX_PACKAGE_BYTES',
  'UPDATE_MAX_UNPACKED_BYTES',
  'UPDATE_MAX_FILES',
  'UPDATE_TIMEOUT_MS',
])

process.umask(0o077)

function generatedRuntime() {
  return {
    CONTROL_BACKUP_KEY: `base64:${randomBytes(32).toString('base64')}`,
    BACKUP_MASTER_KEY: `base64:${randomBytes(32).toString('base64')}`,
    BOOTSTRAP_AGENT_TOKEN: randomBytes(48).toString('base64url'),
  }
}

function validateRuntime(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('运行时凭据格式无效')
  }
  const keys = Object.keys(value).sort()
  if (keys.length !== SECRET_NAMES.length
    || keys.some((key, index) => key !== [...SECRET_NAMES].sort()[index])) {
    throw new Error('运行时凭据字段不完整')
  }
  for (const name of ['CONTROL_BACKUP_KEY', 'BACKUP_MASTER_KEY']) {
    const encoded = value[name]
    if (typeof encoded !== 'string' || !/^base64:[A-Za-z0-9+/]{43}=$/.test(encoded)) {
      throw new Error('运行时密钥编码无效')
    }
    const decoded = Buffer.from(encoded.slice(7), 'base64')
    if (decoded.length !== 32 || decoded.toString('base64') !== encoded.slice(7)) {
      throw new Error('运行时密钥长度无效')
    }
  }
  if (typeof value.BOOTSTRAP_AGENT_TOKEN !== 'string'
    || !/^[A-Za-z0-9_-]{64}$/.test(value.BOOTSTRAP_AGENT_TOKEN)) {
    throw new Error('运行时注册令牌格式无效')
  }
  return Object.fromEntries(SECRET_NAMES.map(name => [name, value[name]]))
}

function parseRuntime(text) {
  if (typeof text !== 'string' || text.length > 4096 || text.includes('\0')) {
    throw new Error('运行时凭据文件无效')
  }
  const value = Object.create(null)
  const lines = text.split('\n')
  if (lines.at(-1) === '') lines.pop()
  for (const line of lines) {
    const match = /^([A-Z_]+)=([A-Za-z0-9_+:\/=-]+)$/.exec(line)
    if (!match || Object.hasOwn(value, match[1])) throw new Error('运行时凭据文件格式无效')
    value[match[1]] = match[2]
  }
  return validateRuntime(value)
}

function serializeRuntime(value) {
  return `${SECRET_NAMES.map(name => `${name}=${value[name]}`).join('\n')}\n`
}

async function readRuntime() {
  let handle
  try {
    handle = await open(RUNTIME_FILE, constants.O_RDONLY | (constants.O_NOFOLLOW || 0))
    let stat = await handle.stat()
    if (!stat.isFile()) throw new Error('运行时凭据文件必须是普通文件')
    if ((stat.mode & 0o777) !== 0o600) {
      // 更新/解包可能把权限变成 0644 等。仅允许把权限收紧为 0600；
      // 属主不属于当前进程时 chmod 会失败，此时给出真实原因而不是笼统退出码。
      await chmod(RUNTIME_FILE, 0o600).catch(error => {
        throw new Error(`运行时凭据文件属主或权限不正确，无法收紧为 0600: ${error.message}`)
      })
      stat = await handle.stat()
      if ((stat.mode & 0o777) !== 0o600) {
        throw new Error('运行时凭据文件必须是权限 0600 的普通文件')
      }
    }
    return parseRuntime(await handle.readFile('utf8'))
  } finally {
    await handle?.close()
  }
}

export {
  prepareDirectories as _prepareDirectoriesForTest,
  readRuntime as _readRuntimeForTest,
}

async function createRuntime() {
  const value = generatedRuntime()
  let handle
  try {
    handle = await open(
      RUNTIME_FILE,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW || 0),
      0o600,
    )
    await handle.writeFile(serializeRuntime(value), 'utf8')
    await handle.sync()
    await handle.close()
    handle = undefined
    await chmod(RUNTIME_FILE, 0o600)
    return value
  } catch (error) {
    await handle?.close().catch(() => {})
    // A partially created file must never be reused as a stable key set. An
    // already-existing file belongs to another launcher and is left untouched.
    if (error?.code !== 'EEXIST') await unlink(RUNTIME_FILE).catch(() => {})
    throw error
  }
}

async function loadOrCreateRuntime() {
  try {
    return await readRuntime()
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error
  }
  try {
    return await createRuntime()
  } catch (error) {
    if (error?.code !== 'EEXIST') throw error
    return readRuntime()
  }
}

async function prepareDirectories() {
  for (const directory of DIRECTORIES) {
    await mkdir(directory, { recursive: true, mode: 0o700 })
    const resolved = await realpath(directory)
    if (resolved !== directory) throw new Error('数据目录不得是符号链接')
  }
  await mkdir(path.join(DATA_ROOT, 'control', 'backups'), { recursive: true, mode: 0o700 })
}

// Values are copied verbatim; the server child remains the single place that
// validates and interprets them, so an empty string still means "not set".
function explicitUpdateEnvironment() {
  const environment = {}
  for (const name of UPDATE_ENV_NAMES) {
    if (Object.hasOwn(process.env, name)) environment[name] = process.env[name]
  }
  return environment
}

// The host may explicitly configure the Agent provider. An explicit value is
// forwarded verbatim: the launcher never silently switches an explicit
// external configuration back to local, and the Agent reports the real
// validation error when that configuration is wrong.
function explicitAgentProvider() {
  const value = process.env.AGENT_PROVIDER
  return typeof value === 'string' && value.trim() ? value.trim() : null
}

// Auto-detection may select the detected client's provider only while its
// plugin is installed and runtime-loadable in the shared plugin directory. The
// current.json pointer is validated with the same contract as the Agent plugin
// registry: enabled must be boolean, runtimeEnabled only boolean or absent,
// and a mismatched id is rejected — a missing, malformed, or mismatched
// pointer never triggers auto-selection (the local default stays first).
// enabled=false with runtimeEnabled=true stays loadable so existing accounts
// keep running; signature verification and loading stay with the Agent and
// control plane.
async function installedPluginRuntimeLoadable(pluginDir, providerId) {
  try {
    const pointer = JSON.parse(await readFile(path.join(pluginDir, providerId, 'current.json'), 'utf8'))
    if (!pointer || typeof pointer !== 'object' || Array.isArray(pointer)) return false
    if (pointer.enabled !== true && pointer.enabled !== false) return false
    if (pointer.runtimeEnabled !== undefined && pointer.runtimeEnabled !== null
      && typeof pointer.runtimeEnabled !== 'boolean') return false
    if (pointer.id !== undefined && pointer.id !== providerId) return false
    const runtimeEnabled = pointer.runtimeEnabled ?? pointer.enabled
    return runtimeEnabled !== false
  } catch {
    return false
  }
}

export async function resolveAgentProvider(detected, {
  explicitProvider = explicitAgentProvider(),
  pluginDir = path.join(DATA_ROOT, 'plugins'),
  cloudProviderId,
} = {}) {
  if (explicitProvider) return explicitProvider
  if (!detected || !cloudProviderId) return 'local-fs'
  return (await installedPluginRuntimeLoadable(pluginDir, cloudProviderId)) ? cloudProviderId : 'local-fs'
}

export function childEnvironment(kind, runtime, protocol = null, { agentProvider } = {}) {
  const common = {
    PATH: '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
    LANG: 'C.UTF-8',
    TMPDIR: '/tmp',
    NODE_ENV: 'pilot',
    NODE_OPTIONS: '--enable-source-maps',
    L2_PLUGIN_DIR: path.join(DATA_ROOT, 'plugins'),
    ...(Object.hasOwn(process.env, 'PLUGIN_TRUSTED_PUBLIC_KEYS')
      ? { PLUGIN_TRUSTED_PUBLIC_KEYS: process.env.PLUGIN_TRUSTED_PUBLIC_KEYS } : {}),
  }
  const protocolEnvironment = {}
  if (kind === 'server') {
    return {
      ...common,
      ...protocolEnvironment,
      HOME: path.join(DATA_ROOT, 'control'),
      SETUP_MODE: 'true',
      HOST: '0.0.0.0',
      PORT,
      PUBLIC_DIR: path.join(APP_ROOT, 'public'),
      CONTROL_DB_PATH: path.join(DATA_ROOT, 'control', 'control.db'),
      L2_PLUGIN_ARCHIVE_DIR: path.join(DATA_ROOT, 'plugin-archives'),
      CONTROL_BACKUP_DIR: path.join(DATA_ROOT, 'control', 'backups'),
      CONTROL_BACKUP_KEY: runtime.CONTROL_BACKUP_KEY,
      BOOTSTRAP_AGENT_TOKEN: runtime.BOOTSTRAP_AGENT_TOKEN,
      BOOTSTRAP_NODE_ID: 'local-agent',
      BOOTSTRAP_SOURCE_ROOTS: path.join(DATA_ROOT, 'source'),
      BOOTSTRAP_REPOSITORY_ROOT: path.join(DATA_ROOT, 'repository'),
      REFERENCE_AUTH_DIR: path.join(DATA_ROOT, 'reference-auth'),
      COOKIE_SECURE: 'false',
      TRUST_PROXY: 'false',
      // Explicitly set host update settings are appended last and stay
      // server-only; the agent child keeps receiving none of them.
      ...explicitUpdateEnvironment(),
    }
  }
  return {
    ...common,
    ...protocolEnvironment,
    HOME: path.join(DATA_ROOT, 'agent'),
    CONTROL_URL: `http://127.0.0.1:${PORT}`,
    AGENT_CONTROL_URL: `http://127.0.0.1:${PORT}`,
    AGENT_NODE_ID: 'local-agent',
    AGENT_NODE_NAME: '本地 Agent',
    AGENT_ENROLLMENT_TOKEN: runtime.BOOTSTRAP_AGENT_TOKEN,
    AGENT_STATE_DIR: path.join(DATA_ROOT, 'agent'),
    AGENT_HEALTH_FILE: path.join(DATA_ROOT, 'agent', 'health.json'),
    AGENT_SOURCE_ROOTS: path.join(DATA_ROOT, 'source'),
    AGENT_PROVIDER: agentProvider ?? 'local-fs',
    AGENT_REPOSITORY_ROOT: path.join(DATA_ROOT, 'repository'),
    AGENT_RESTORE_ROOT: path.join(DATA_ROOT, 'staging'),
    AGENT_DOWNLOAD_ROOT: path.join(DATA_ROOT, 'downloads'),
    BACKUP_MASTER_KEY: runtime.BACKUP_MASTER_KEY,
  }
}

function supervise(runtime, protocol, agentProvider) {
  const records = new Set()
  let shuttingDown = false
  let status = 0
  let failure = null
  let terminateTimer
  let exitTimer

  const allClosed = () => records.size > 0 && [...records].every(record => record.closed)
  const maybeFinish = () => {
    if (!shuttingDown || !allClosed()) return
    clearTimeout(terminateTimer)
    clearTimeout(exitTimer)
    // 退出诊断只记录失败的子进程及其退出码或信号，不含路径、参数或
    // 凭据；首次部署仅凭容器日志即可定位是哪个子进程以何种方式退出。
    if (failure) process.stderr.write(`[all-in-one] 一体机已停止：${failure}\n`)
    process.exitCode = status
  }
  const signalChildren = signal => {
    for (const record of records) {
      if (!record.closed) record.child.kill(signal)
    }
  }
  const shutdown = failed => {
    if (failed) status = 1
    if (shuttingDown) return maybeFinish()
    shuttingDown = true
    signalChildren('SIGTERM')
    terminateTimer = setTimeout(() => signalChildren('SIGKILL'), 10_000)
    // A malformed child must not be able to keep a failed one-shot container
    // alive forever. Docker remains responsible for restarting the service.
    exitTimer = setTimeout(() => {
      process.stderr.write(`[all-in-one] 子进程未在 15 秒内退出，强制结束（${failure || '原因未知'}）\n`)
      process.exit(status)
    }, 15_000)
    maybeFinish()
  }

  function launch(name, entry, environment) {
    const child = spawn(process.execPath, [entry], {
      cwd: APP_ROOT,
      env: environment,
      stdio: ['ignore', 'inherit', 'inherit'],
    })
    const record = { child, closed: false }
    records.add(record)
    child.once('error', error => {
      const code = typeof error?.code === 'string' && /^[A-Z0-9_]+$/.test(error.code)
        ? error.code
        : 'SPAWN_ERROR'
      if (!shuttingDown) process.stderr.write(`[all-in-one] ${name} 子进程错误: ${code}\n`)
      failure ??= `${name} 子进程错误（${code}）`
      shutdown(true)
    })
    child.once('close', (code, signal) => {
      record.closed = true
      if (!shuttingDown) {
        const reason = signal ? `signal=${signal}` : `code=${Number(code)}`
        process.stderr.write(`[all-in-one] ${name} 子进程意外退出 (${reason})，正在停止一体机\n`)
        failure ??= `${name} 子进程退出（${reason}）`
        shutdown(true)
      } else {
        maybeFinish()
      }
    })
  }

  for (const signal of ['SIGTERM', 'SIGINT']) {
    process.on(signal, () => {
      if (shuttingDown) return signalChildren('SIGKILL')
      process.stderr.write(`[all-in-one] 收到 ${signal}，正在停止子进程\n`)
      shutdown(false)
    })
  }

  launch('server', path.join(APP_ROOT, 'server', 'src', 'index.js'), childEnvironment('server', runtime, protocol))
  launch('agent', path.join(APP_ROOT, 'agent', 'src', 'index.js'), childEnvironment('agent', runtime, protocol, { agentProvider }))
  process.stderr.write(`[all-in-one] 已发起控制面与 Agent；内部 HTTP 端口为 ${PORT}\n`)
}

export async function main() {
  await prepareDirectories()
  const runtime = await loadOrCreateRuntime()
  // Detection is read-only on every start. The established runtime file remains
  // the sole persisted secret state, so restarts retain exactly the same keys.
  const protocol = await detectProtocolConstants()
  supervise(runtime, protocol, await resolveAgentProvider(protocol))
}

if (import.meta.main) {
  try {
    await main()
  } catch (error) {
    const code = typeof error?.code === 'string' && /^[A-Z0-9_]+$/.test(error.code)
      ? error.code
      : 'INITIALIZATION_FAILED'
    process.stderr.write(`[all-in-one] 初始化失败: ${code}${error?.message ? `（${error.message}）` : ''}\n`)
    process.exitCode = 1
  }
}
