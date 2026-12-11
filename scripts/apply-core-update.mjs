#!/usr/bin/env node

import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { spawn } from 'node:child_process'
import { DatabaseSync, backup as backupSqlite } from 'node:sqlite'
import {
  UPDATE_APP,
  archCompatible,
  assertCorePluginCompatibility,
  assertCoreWritable,
  currentNodeArch,
  inspectCorePackage,
  parseUpdatePublicKey,
  releasePayload,
  verifySignedPayload,
  writeJsonAtomic,
} from '../server/src/services/updates.js'

function fail(code, message) {
  const error = new Error(message)
  error.code = code
  return error
}

function inside(parent, candidate) {
  const relative = path.relative(parent, candidate)
  return relative && relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative)
}

function assertRequest(request) {
  if (!request || request.format !== 'l2-backup-core-update/1' || typeof request.id !== 'string'
    || !/^[A-Za-z0-9-]{16,100}$/.test(request.id)) throw fail('UPDATE_REQUEST_INVALID', '核心更新请求格式无效')
  for (const key of ['coreRoot', 'workDir', 'archivePath', 'statusPath']) {
    if (typeof request[key] !== 'string' || !path.isAbsolute(request[key]) || request[key].includes('\0')) {
      throw fail('UPDATE_REQUEST_INVALID', `核心更新请求 ${key} 必须是绝对路径`)
    }
  }
  request.coreRoot = path.resolve(request.coreRoot)
  request.workDir = path.resolve(request.workDir)
  request.archivePath = path.resolve(request.archivePath)
  request.statusPath = path.resolve(request.statusPath)
  if (request.coreRoot === path.parse(request.coreRoot).root || request.workDir === path.parse(request.workDir).root
    || !inside(request.workDir, request.archivePath) || !inside(request.workDir, request.statusPath)) {
    throw fail('UPDATE_REQUEST_INVALID', '核心更新请求路径边界无效')
  }
  if (!request.release || request.release.app !== UPDATE_APP || typeof request.release.version !== 'string'
    || typeof request.release.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(request.release.sha256)) {
    throw fail('UPDATE_REQUEST_INVALID', '核心更新请求 release 无效')
  }
  if (request.pluginDir !== undefined && (typeof request.pluginDir !== 'string'
    || !path.isAbsolute(request.pluginDir) || request.pluginDir.includes('\0'))) {
    throw fail('UPDATE_REQUEST_INVALID', '核心更新请求插件目录无效')
  }
  if (request.pluginArchiveDir !== undefined && (typeof request.pluginArchiveDir !== 'string'
    || !path.isAbsolute(request.pluginArchiveDir) || request.pluginArchiveDir.includes('\0'))) {
    throw fail('UPDATE_REQUEST_INVALID', '核心更新请求插件归档目录无效')
  }
  if (request.pluginTrustedKeysPath !== undefined && (typeof request.pluginTrustedKeysPath !== 'string'
    || (request.pluginTrustedKeysPath && !path.isAbsolute(request.pluginTrustedKeysPath)) || request.pluginTrustedKeysPath.includes('\0'))) {
    throw fail('UPDATE_REQUEST_INVALID', '核心更新请求插件受信公钥路径无效')
  }
  if (request.databasePath !== undefined && (typeof request.databasePath !== 'string'
    || (request.databasePath && !path.isAbsolute(request.databasePath)) || request.databasePath.includes('\0'))) {
    throw fail('UPDATE_REQUEST_INVALID', '核心更新请求数据库路径无效')
  }
  for (const key of ['restartCommand', 'stopCommand']) {
    const command = request[key]
    if (command !== undefined && (!Array.isArray(command) || command.length > 32
      || (command.length && !path.isAbsolute(command[0]))
      || command.some(item => typeof item !== 'string' || !item || item.includes('\0')))) {
      throw fail('UPDATE_REQUEST_INVALID', `核心更新请求 ${key} 无效`)
    }
  }
  if (request.installMode === 'container') throw fail('UPDATE_HOST_REQUIRED', '容器部署不得直接覆盖只读程序目录')
  if (!archCompatible(request.release.arch) || request.currentArch !== currentNodeArch()) {
    throw fail('UPDATE_ARCH_MISMATCH', '核心更新包架构与当前 Node/CPU 不兼容')
  }
  if (typeof request.previousVersion !== 'string' || typeof request.healthUrl !== 'string'
    || !Number.isSafeInteger(request.serverPid) || request.serverPid <= 0 || request.serverPid === process.pid) {
    throw fail('UPDATE_REQUEST_INVALID', '核心更新请求健康检查或进程字段无效')
  }
  request.healthTimeoutMs = Number.isSafeInteger(request.healthTimeoutMs)
    ? Math.min(Math.max(request.healthTimeoutMs, 1), 600000) : 90000
  request.healthIntervalMs = Number.isSafeInteger(request.healthIntervalMs)
    ? Math.min(Math.max(request.healthIntervalMs, 1), 10000) : 1000
  return request
}

function readExistingStatus(file, request) {
  try {
    const status = JSON.parse(fs.readFileSync(file, 'utf8'))
    if (status.id === request.id && typeof status.startedAt === 'string') return status
  } catch { /* a missing/corrupt status is replaced by this owned operation */ }
  return null
}

function statusRecord(request, state, now, overrides = {}) {
  const previous = readExistingStatus(request.statusPath, request)
  return {
    id: request.id,
    state,
    status: state,
    currentVersion: state === 'SUCCEEDED' ? request.release.version : request.previousVersion,
    targetVersion: request.release.version,
    startedAt: previous?.startedAt || now(),
    updatedAt: now(),
    completedAt: ['SUCCEEDED', 'FAILED', 'ROLLED_BACK'].includes(state) ? now() : null,
    downloadedBytes: Number.isSafeInteger(previous?.downloadedBytes) ? previous.downloadedBytes : 0,
    error: null,
    rollback: { attempted: false, succeeded: false },
    preserved: { data: true, plugins: true },
    ...overrides,
    status: state,
  }
}

async function saveStatus(request, state, now, overrides) {
  await writeJsonAtomic(request.statusPath, statusRecord(request, state, now, overrides))
}

function assertCoreRoot(coreRoot) {
  const stat = fs.lstatSync(coreRoot)
  if (!stat.isDirectory() || stat.isSymbolicLink() || fs.realpathSync(coreRoot) !== coreRoot) {
    throw fail('CORE_ROOT_INVALID', '核心根目录必须是规范化的真实目录')
  }
}

function destinationFor(coreRoot, relativePath) {
  const destination = path.resolve(coreRoot, relativePath)
  if (!inside(coreRoot, destination)) throw fail('CORE_PATH_BLOCKED', '核心更新目标逃逸根目录')
  return destination
}

function assertSafeParents(coreRoot, destination, { create = false } = {}) {
  const relativeParent = path.dirname(path.relative(coreRoot, destination))
  let current = coreRoot
  for (const segment of relativeParent.split(path.sep).filter(item => item && item !== '.')) {
    current = path.join(current, segment)
    let stat = lstatIfExists(current)
    if (!stat) {
      if (!create) throw fail('CORE_PARENT_INVALID', '核心更新目标父目录不存在')
      fs.mkdirSync(current, { mode: 0o755 })
      stat = fs.lstatSync(current)
    }
    if (!stat.isDirectory() || stat.isSymbolicLink()) throw fail('CORE_PATH_BLOCKED', '核心更新目标父目录不得是符号链接或普通文件')
  }
  if (fs.realpathSync(path.dirname(destination)) !== path.dirname(destination)) {
    throw fail('CORE_PATH_BLOCKED', '核心更新目标父目录不是规范化路径')
  }
}

function hashFile(file) {
  return createHash('sha256').update(fs.readFileSync(file)).digest('hex')
}

function lstatIfExists(file) {
  try { return fs.lstatSync(file) } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

function writeAtomic(destination, data, mode, coreRoot) {
  assertSafeParents(coreRoot, destination, { create: true })
  const stat = lstatIfExists(destination)
  if (stat && (!stat.isFile() || stat.isSymbolicLink())) throw fail('CORE_PATH_BLOCKED', '核心更新只能替换普通文件')
  const temporary = path.join(path.dirname(destination), `.core-update-${process.pid}-${randomUUID()}.tmp`)
  let handle
  try {
    handle = fs.openSync(temporary, 'wx', mode || 0o644)
    fs.writeFileSync(handle, data)
    fs.fsyncSync(handle)
    fs.closeSync(handle)
    handle = undefined
    fs.renameSync(temporary, destination)
  } finally {
    if (handle !== undefined) fs.closeSync(handle)
    fs.rmSync(temporary, { force: true })
  }
}

async function backupDatabase(request, backupDirectory) {
  if (!request.databasePath) return null
  const stat = lstatIfExists(request.databasePath)
  if (!stat?.isFile() || stat.isSymbolicLink()) throw fail('UPDATE_DATABASE_INVALID', '控制面数据库不可备份')
  const destination = path.join(backupDirectory, 'control.db')
  const database = new DatabaseSync(request.databasePath, { readOnly: true })
  try { await backupSqlite(database, destination) } finally { database.close() }
  const backup = new DatabaseSync(destination, { readOnly: true })
  try {
    if (backup.prepare('PRAGMA integrity_check').get().integrity_check !== 'ok') {
      throw fail('BACKUP_VERIFY_FAILED', '控制面数据库备份完整性检查失败')
    }
  } finally { backup.close() }
  fs.chmodSync(destination, 0o600)
  return {
    source: request.databasePath,
    destination,
    sha256: hashFile(destination),
    mode: stat.mode & 0o777,
  }
}

function restoreDatabase(backup) {
  if (!backup) return
  if (hashFile(backup.destination) !== backup.sha256) throw fail('ROLLBACK_VERIFY_FAILED', '数据库备份 SHA-256 已变化')
  const directory = path.dirname(backup.source)
  const temporary = path.join(directory, `.control-rollback-${process.pid}-${randomUUID()}.tmp`)
  try {
    fs.copyFileSync(backup.destination, temporary, fs.constants.COPYFILE_EXCL)
    fs.chmodSync(temporary, backup.mode)
    if (hashFile(temporary) !== backup.sha256) throw fail('ROLLBACK_VERIFY_FAILED', '数据库回滚副本 SHA-256 不匹配')
    // The target process is stopped before this function. Remove stale journals
    // before exposing the snapshot so SQLite cannot replay a newer schema.
    fs.rmSync(`${backup.source}-wal`, { force: true })
    fs.rmSync(`${backup.source}-shm`, { force: true })
    fs.renameSync(temporary, backup.source)
  } finally {
    fs.rmSync(temporary, { force: true })
  }
  const restored = new DatabaseSync(backup.source, { readOnly: true })
  try {
    if (restored.prepare('PRAGMA integrity_check').get().integrity_check !== 'ok') {
      throw fail('ROLLBACK_VERIFY_FAILED', '回滚后的控制面数据库完整性检查失败')
    }
  } finally { restored.close() }
}

async function prepareBackup(request, files) {
  assertCoreRoot(request.coreRoot)
  const backupDirectory = path.join(request.workDir, 'backups', request.id)
  fs.mkdirSync(backupDirectory, { recursive: true, mode: 0o700 })
  if (fs.lstatSync(backupDirectory).isSymbolicLink()) throw fail('BACKUP_PATH_BLOCKED', '核心备份目录不得是符号链接')
  const plan = []
  for (const [relativePath, entry] of files) {
    const destination = destinationFor(request.coreRoot, relativePath)
    assertSafeParents(request.coreRoot, destination, { create: true })
    const stat = lstatIfExists(destination)
    if (stat && (!stat.isFile() || stat.isSymbolicLink())) throw fail('CORE_PATH_BLOCKED', '核心更新不得覆盖目录或符号链接')
    const backupPath = path.join(backupDirectory, 'files', relativePath)
    if (stat) {
      fs.mkdirSync(path.dirname(backupPath), { recursive: true, mode: 0o700 })
      fs.copyFileSync(destination, backupPath, fs.constants.COPYFILE_EXCL)
      if (hashFile(destination) !== hashFile(backupPath)) throw fail('BACKUP_VERIFY_FAILED', '核心文件备份 SHA-256 复核失败')
      fs.chmodSync(backupPath, 0o600)
    }
    plan.push({
      relativePath,
      destination,
      backupPath,
      existed: Boolean(stat),
      mode: stat ? stat.mode & 0o777 : (entry.mode & 0o111 ? 0o755 : 0o644),
    })
  }
  fs.writeFileSync(path.join(backupDirectory, 'plan.json'), `${JSON.stringify(plan.map(item => ({
    relativePath: item.relativePath, existed: item.existed, mode: item.mode,
  })), null, 2)}\n`, { mode: 0o600, flag: 'wx' })
  const database = await backupDatabase(request, backupDirectory)
  return { backupDirectory, plan, database }
}

function restoreBackup(request, backup) {
  for (const item of [...backup.plan].reverse()) {
    if (item.existed) {
      writeAtomic(item.destination, fs.readFileSync(item.backupPath), item.mode, request.coreRoot)
      if (hashFile(item.destination) !== hashFile(item.backupPath)) throw fail('ROLLBACK_VERIFY_FAILED', '核心文件回滚 SHA-256 复核失败')
    } else {
      const stat = lstatIfExists(item.destination)
      if (stat) {
        if (!stat.isFile() || stat.isSymbolicLink()) throw fail('ROLLBACK_PATH_BLOCKED', '回滚目标不是预期普通文件')
        fs.unlinkSync(item.destination)
      }
    }
  }
}

async function defaultHealth(request, expectedVersion) {
  const deadline = Date.now() + request.healthTimeoutMs
  while (Date.now() <= deadline) {
    try {
      const response = await fetch(request.healthUrl, {
        redirect: 'error',
        signal: AbortSignal.timeout(Math.min(5000, request.healthTimeoutMs)),
        headers: { accept: 'application/json' },
      })
      if (response.ok) {
        const body = await response.json()
        if (body?.data?.status === 'ok' && body?.data?.database === 'ok' && body?.data?.version === expectedVersion) return true
      }
    } catch { /* the old process may be stopping; keep polling until deadline */ }
    const remaining = deadline - Date.now()
    if (remaining > 0) await new Promise(resolve => setTimeout(resolve, Math.min(request.healthIntervalMs, remaining)))
  }
  return false
}

async function runConfiguredCommand(command, request, rollback = false) {
  await new Promise((resolve, reject) => {
    const child = spawn(command[0], command.slice(1), {
      cwd: request.coreRoot,
      shell: false,
      stdio: 'ignore',
      env: {
        PATH: process.env.PATH || '/usr/local/bin:/usr/bin:/bin',
        LANG: 'C.UTF-8',
        L2_UPDATE_EXPECTED_VERSION: rollback ? request.previousVersion : request.release.version,
        L2_UPDATE_ROLLBACK: rollback ? '1' : '0',
      },
    })
    child.once('error', reject)
    child.once('close', code => code === 0 ? resolve() : reject(fail('UPDATE_RESTART_FAILED', `受信启停命令退出码 ${code}`)))
  })
}

async function defaultRestart(request) {
  if (request.restartCommand?.length) return runConfiguredCommand(request.restartCommand, request, request.rollback === true)
  // 宝塔等管理器不一定会在进程退出后自动拉起。先启动一个无凭据的本地监督器，
  // 它等待旧进程退出；若管理器已恢复则退出，否则直接用当前 Node 启动新版本。
  const supervisorPath = path.join(request.coreRoot, 'scripts', 'restart-after-update.mjs')
  const child = spawn(process.execPath, [
    supervisorPath, request.coreRoot, request.healthUrl, request.release.version, String(request.serverPid),
  ], { cwd: request.coreRoot, detached: true, stdio: 'ignore' })
  await new Promise((resolve, reject) => {
    child.once('error', reject)
    child.once('spawn', resolve)
  })
  child.unref()
  try { process.kill(request.serverPid, 'SIGTERM') } catch (error) {
    if (error?.code !== 'ESRCH') throw error
  }
}

async function defaultStop(request) {
  if (request.stopCommand?.length) return runConfiguredCommand(request.stopCommand, request, true)
  try { process.kill(request.serverPid, 'SIGTERM') } catch (error) {
    if (error?.code !== 'ESRCH') return
  }
  const deadline = Date.now() + 30000
  while (Date.now() < deadline) {
    try { process.kill(request.serverPid, 0) } catch (error) {
      if (error?.code === 'ESRCH') return
      throw error
    }
    await new Promise(resolve => setTimeout(resolve, 100))
  }
  throw fail('UPDATE_STOP_FAILED', '目标进程未在时限内停止，数据库回滚未执行')
}

/**
 * Apply an already downloaded signed package to a caller-selected core root.
 * Tests inject restart/health adapters and use a temporary fixture, never a live server.
 */
export async function applyCoreUpdate(input, adapters = {}) {
  const request = assertRequest({ ...input })
  const now = adapters.now || (() => new Date().toISOString())
  const restart = adapters.restart || defaultRestart
  const stop = adapters.stop || defaultStop
  const waitForHealth = adapters.waitForHealth || defaultHealth
  const publicKey = parseUpdatePublicKey(adapters.publicKey || process.env.UPDATE_PUBLIC_KEY || '')
  let backup = null
  let replacementStarted = false
  let operationError = null
  try {
    await saveStatus(request, 'VERIFYING', now)
    const compressed = fs.readFileSync(request.archivePath)
    if (compressed.length > (request.limits?.maxPackageBytes || 64 * 1024 * 1024)) {
      throw fail('UPDATE_PACKAGE_TOO_LARGE', '核心更新包超过大小限制')
    }
    const actualHash = createHash('sha256').update(compressed).digest('hex')
    if (actualHash !== request.release.sha256) throw fail('UPDATE_HASH_MISMATCH', '暂存核心更新包 SHA-256 不匹配')
    let feedVerified = false
    if (request.release.signature) {
      verifySignedPayload(releasePayload(request.release), request.release.signature, publicKey)
      feedVerified = true
    }
    const inspected = inspectCorePackage(compressed, {
      release: { ...request.release, signatureVerified: feedVerified },
      publicKey,
      limits: request.limits,
    })
    if (request.pluginDir) {
      assertCorePluginCompatibility({
        pluginDir: request.pluginDir,
        pluginTrustedPublicKeys: request.pluginTrustedPublicKeys || '',
        pluginTrustedKeysPath: request.pluginTrustedKeysPath || '',
      }, request.release.version, inspected.manifest.pluginApiVersion ?? 1)
    }
    await saveStatus(request, 'APPLYING', now, { downloadedBytes: compressed.length })
    await assertCoreWritable(request.coreRoot)
    backup = await prepareBackup(request, inspected.files)
    for (const item of backup.plan) {
      replacementStarted = true
      writeAtomic(item.destination, inspected.files.get(item.relativePath).data, item.mode, request.coreRoot)
      if (hashFile(item.destination) !== inspected.manifest.files[item.relativePath]) {
        throw fail('CORE_WRITE_VERIFY_FAILED', '写入后的核心文件 SHA-256 复核失败')
      }
    }
    await saveStatus(request, 'RESTARTING', now, { downloadedBytes: compressed.length })
    await restart({ ...request, expectedVersion: request.release.version })
    if (!await waitForHealth(request, request.release.version)) {
      throw fail('HEALTH_CHECK_FAILED', '新版本未在时限内通过 ready/database/version 健康检查')
    }
    await saveStatus(request, 'SUCCEEDED', now, { downloadedBytes: compressed.length })
    return {
      state: 'SUCCEEDED', rolledBack: false, preserved: inspected.preserved,
      databaseBackup: backup?.database ? { sha256: backup.database.sha256 } : null,
    }
  } catch (error) {
    operationError = error?.code ? error : fail('UPDATE_APPLY_FAILED', '核心更新执行失败')
    if (!replacementStarted || !backup) {
      await saveStatus(request, 'FAILED', now, {
        error: { code: operationError.code, message: operationError.message },
      })
      return { state: 'FAILED', rolledBack: false, error: operationError }
    }
    const rollback = { attempted: true, succeeded: false }
    try {
      await saveStatus(request, 'APPLYING', now, {
        rollback,
        error: { code: operationError.code, message: operationError.message },
      })
      if (backup.database) await stop({ ...request, rollback: true })
      restoreBackup(request, backup)
      restoreDatabase(backup.database)
      rollback.succeeded = true
      await saveStatus(request, 'RESTARTING', now, {
        rollback,
        error: { code: operationError.code, message: operationError.message },
      })
      await restart({ ...request, expectedVersion: request.previousVersion, rollback: true })
      if (!await waitForHealth(request, request.previousVersion)) {
        const healthError = fail('ROLLBACK_HEALTH_FAILED', '核心文件已回滚，但旧版本健康检查未通过')
        await saveStatus(request, 'FAILED', now, {
          rollback,
          error: { code: healthError.code, message: healthError.message },
        })
        return { state: 'FAILED', rolledBack: true, error: healthError }
      }
      await saveStatus(request, 'ROLLED_BACK', now, {
        rollback,
        error: { code: operationError.code, message: operationError.message },
      })
      return { state: 'ROLLED_BACK', rolledBack: true, error: operationError }
    } catch (rollbackFailure) {
      const errorRecord = fail('ROLLBACK_FAILED', `核心更新失败且回滚未完成: ${rollbackFailure?.code || 'UNKNOWN'}`)
      await saveStatus(request, 'FAILED', now, {
        rollback,
        error: { code: errorRecord.code, message: errorRecord.message },
      })
      return { state: 'FAILED', rolledBack: false, error: errorRecord }
    }
  }
}

async function main() {
  const args = process.argv.slice(2)
  if (args.length !== 2 || args[0] !== '--request') throw fail('UPDATE_REQUEST_INVALID', '用法: apply-core-update.mjs --request FILE')
  const requestPath = path.resolve(args[1])
  const stat = fs.lstatSync(requestPath)
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 1024 * 1024) throw fail('UPDATE_REQUEST_INVALID', '核心更新请求必须是有大小限制的普通文件')
  const request = JSON.parse(fs.readFileSync(requestPath, 'utf8'))
  const stageDirectory = path.dirname(requestPath)
  const expectedWorkDir = path.resolve(stageDirectory, '..', '..')
  if (path.resolve(request.workDir) !== expectedWorkDir
    || path.resolve(request.statusPath) !== path.join(expectedWorkDir, 'status.json')
    || path.resolve(request.archivePath) !== path.join(stageDirectory, 'package.tar.gz')) {
    throw fail('UPDATE_REQUEST_INVALID', '核心更新请求、状态文件和暂存包位置不匹配')
  }
  const result = await applyCoreUpdate(request)
  if (result.state !== 'SUCCEEDED') process.exitCode = 1
}

if (import.meta.main) {
  try { await main() } catch (error) {
    process.stderr.write(`[core-updater] ${String(error?.code || 'UPDATE_FAILED').slice(0, 100)}\n`)
    process.exitCode = 1
  }
}
