import fs from 'node:fs'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { ApiError } from '../lib/errors.js'

const SAFE_ID = /^[a-z][a-z0-9-]{0,63}$/
const DEFAULT_TIMEOUT_MS = 10_000
const DEFAULT_RETRY_MS = 10

function lockError(code, message, status = 503, options = {}) {
  const error = new ApiError(status, code, message)
  if (options.cause !== undefined) error.cause = options.cause
  return error
}

function invalid(message) {
  return lockError('PLUGIN_WRITE_LOCK_INVALID', message, 500)
}

function sqliteLocked(error) {
  return error?.errcode === 5 || error?.errcode === 6
    || /database (?:is|table is) locked/i.test(error?.message || '')
}

function lockOptions(options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options)) throw invalid('插件写锁参数无效')
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS
  const retryDelayMs = options.retryDelayMs ?? DEFAULT_RETRY_MS
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120_000
    || !Number.isSafeInteger(retryDelayMs) || retryDelayMs < 1 || retryDelayMs > 1_000
    || (options.onContention !== undefined && typeof options.onContention !== 'function')) {
    throw invalid('插件写锁等待参数无效')
  }
  return { timeoutMs, retryDelayMs, onContention: options.onContention }
}

function lockPath(pluginDir, id) {
  if (typeof pluginDir !== 'string' || !path.isAbsolute(pluginDir) || !SAFE_ID.test(id)) {
    throw invalid('插件写锁根目录或插件 ID 无效')
  }
  fs.mkdirSync(pluginDir, { recursive: true, mode: 0o700 })
  const rootStat = fs.lstatSync(pluginDir)
  // A symlinked data root (or a symlinked ancestor) is legal configuration: it
  // is resolved to the real directory so the Server and the Agent's
  // prepareRoot() contend on the same fixed lock file instead of being refused.
  if (!rootStat.isDirectory() && !rootStat.isSymbolicLink()) {
    throw invalid('插件写锁根目录必须是目录')
  }
  const canonicalRoot = fs.realpathSync(pluginDir)
  const canonicalStat = fs.lstatSync(canonicalRoot)
  if (!canonicalStat.isDirectory() || canonicalStat.isSymbolicLink()) {
    throw invalid('插件写锁根目录必须是规范化的非符号链接目录')
  }
  const directory = path.join(canonicalRoot, id)
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  const stat = fs.lstatSync(directory)
  if (!stat.isDirectory() || stat.isSymbolicLink() || fs.realpathSync(directory) !== directory) {
    throw invalid('插件写锁目录必须是规范化的非符号链接目录')
  }
  fs.chmodSync(directory, 0o700)
  return path.join(directory, '.write-lock.sqlite')
}

function closeAfterFailedAcquire(database) {
  if (!database) return
  try { database.exec('ROLLBACK') } catch { /* no transaction or already rolled back */ }
  try { database.close() } catch { /* preserve the acquisition error */ }
}

/**
 * Acquire one plugin's cross-process write mutex. The fixed SQLite file is
 * deliberately retained: a contender may still have it open after release.
 * No PID/JSON stale check participates in ownership; the kernel releases the
 * BEGIN IMMEDIATE lock on close, process exit, or SIGKILL.
 */
export async function acquirePluginWriteLock(pluginDir, id, options = {}) {
  const { timeoutMs, retryDelayMs, onContention } = lockOptions(options)
  let database
  try {
    // lockPath runs inside the try so mkdir/EEXIST/EACCES failures are mapped to
    // the stable Chinese PLUGIN_WRITE_LOCK_* errors instead of leaking raw
    // filesystem codes into unrelated business error handling.
    const filename = lockPath(pluginDir, id)
    database = new DatabaseSync(filename)
    database.exec('PRAGMA busy_timeout = 0')
    const deadline = Date.now() + timeoutMs
    let notified = false
    for (;;) {
      try {
        database.exec('BEGIN IMMEDIATE')
        fs.chmodSync(filename, 0o600)
        break
      } catch (error) {
        if (!sqliteLocked(error)) {
          throw lockError('PLUGIN_WRITE_LOCK_UNAVAILABLE', '无法建立插件跨进程写锁', 503, { cause: error })
        }
        if (!notified) {
          notified = true
          await onContention?.()
        }
        const remaining = deadline - Date.now()
        if (remaining <= 0) {
          throw lockError('PLUGIN_WRITE_LOCK_TIMEOUT', `等待插件 ${id} 的跨进程写锁超时`, 409, { cause: error })
        }
        await new Promise(resolve => setTimeout(resolve, Math.min(retryDelayMs, remaining)))
      }
    }
  } catch (error) {
    closeAfterFailedAcquire(database)
    if (error instanceof ApiError) throw error
    throw lockError('PLUGIN_WRITE_LOCK_UNAVAILABLE', '无法建立插件跨进程写锁', 503, { cause: error })
  }

  let released = false
  return async () => {
    if (released) return
    released = true
    let failure = null
    try { database.exec('ROLLBACK') } catch (error) { failure = error }
    try { database.close() } catch (error) { failure ||= error }
    if (failure) throw lockError('PLUGIN_WRITE_LOCK_UNAVAILABLE', '释放插件跨进程写锁失败', 503, { cause: failure })
  }
}

export async function withPluginWriteLock(pluginDir, id, operation, options = {}) {
  if (typeof operation !== 'function') throw invalid('插件写锁操作必须是函数')
  const release = await acquirePluginWriteLock(pluginDir, id, options)
  let operationError = null
  try {
    return await operation()
  } catch (error) {
    operationError = error
    throw error
  } finally {
    try { await release() } catch (error) { if (!operationError) throw error }
  }
}
