#!/usr/bin/env node

import fs from 'node:fs'
import path from 'node:path'
import { spawn } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { DatabaseSync, backup as backupSqlite } from 'node:sqlite'
import {
  UPDATE_APP, assertCorePluginCompatibility, inspectCorePackage, parseUpdatePublicKey,
  archCompatible, currentNodeArch, compareVersions,
  releasePayload, verifySignedPayload, writeJsonAtomic,
} from '../server/src/services/updates.js'

const sha256 = value => createHash('sha256').update(value).digest('hex')

function fail(code, message) {
  const error = new Error(message)
  error.code = code
  return error
}

function usage() {
  return `Host-side L2 backup updater (run outside Docker, never inside the read-only container).

Once:
  node scripts/host-core-updater.mjs --request /host/control/updates/staging/ID/request.json \
    --compose-file /path/to/compose.yaml --database /host/control/control.db \
    --plugins-dir /host/plugins --plugin-archive-dir /host/plugin-archives \
    --update-public-key /secure/core-public.pem \
    [--plugin-trusted-keys /host/control/plugin-trusted-public-keys.json]

Watch a shared update directory:
  node scripts/host-core-updater.mjs --watch /host/control/updates [same options except --request]

Options:
  --image-repository NAME  Image repository (default: localhost/l2-backup)
  --service NAME          Compose control service (default: control-plane)
  --agent-service NAME    Compose Agent service (default: agent)
  --compose-env-file PATH  Explicit Compose environment file; omitted means Compose's existing .env behavior
  --health-timeout-ms N   Health timeout (default: 90000)

Single all-in-one container deployments pass --service app --agent-service app; the
adapter then accepts one /data bind that carries /data/control, /data/plugins and /data/plugin-archives.

The Compose adapter never logs environment contents. It preserves the selected existing
configuration source and refuses to stop containers when rendered/running volume or
database/plugin mappings differ. No private signing key is read. The tool rebuilds
control-plane and Agent from the verified core package and keeps the original database,
plugin volume and previous image for rollback.`
}

function parseArgs(argv) {
  const options = {}
  const valueOptions = new Map([
    ['--request', 'request'], ['--watch', 'watch'], ['--compose-file', 'composeFile'],
    ['--compose-env-file', 'composeEnvFile'],
    ['--database', 'database'], ['--plugins-dir', 'pluginsDir'], ['--plugin-archive-dir', 'pluginArchiveDir'],
    ['--update-public-key', 'publicKey'],
    ['--plugin-trusted-keys', 'pluginTrustedKeys'], ['--image-repository', 'imageRepository'],
    ['--service', 'service'], ['--agent-service', 'agentService'], ['--health-timeout-ms', 'healthTimeoutMs'],
  ])
  for (let index = 0; index < argv.length; index += 1) {
    if (argv[index] === '--help' || argv[index] === '-h') return { help: true }
    const key = valueOptions.get(argv[index])
    if (!key || !argv[index + 1] || argv[index + 1].startsWith('--')) throw fail('UPDATE_ARGUMENT_INVALID', `参数无效: ${argv[index]}`)
    options[key] = argv[++index]
  }
  return options
}

function assertRequest(request, requestPath) {
  if (!request || request.format !== 'l2-backup-container-update/1'
    || typeof request.id !== 'string' || !/^[A-Za-z0-9-]{16,100}$/.test(request.id)
    || request.release?.app !== UPDATE_APP || typeof request.release.version !== 'string'
    || typeof request.previousVersion !== 'string' || typeof request.release.sha256 !== 'string'
    || !/^[0-9a-f]{64}$/.test(request.release.sha256)) throw fail('UPDATE_REQUEST_INVALID', '宿主更新请求格式无效')
  if (!archCompatible(request.release.arch) || request.currentArch !== currentNodeArch()) {
    throw fail('UPDATE_ARCH_MISMATCH', '核心更新包与宿主 Node/CPU 架构不兼容')
  }
  if (request.pluginArchiveDir !== undefined && (typeof request.pluginArchiveDir !== 'string'
    || !path.posix.isAbsolute(request.pluginArchiveDir) || request.pluginArchiveDir.includes('\0'))) {
    throw fail('UPDATE_REQUEST_INVALID', '宿主更新请求插件归档目录无效')
  }
  const stage = path.dirname(requestPath)
  const workDir = path.resolve(stage, '..', '..')
  if (path.basename(stage) !== request.id || path.basename(path.dirname(stage)) !== 'staging') {
    throw fail('UPDATE_REQUEST_INVALID', '宿主更新请求必须位于 updates/staging/ID/request.json')
  }
  return {
    ...request,
    hostStage: stage,
    hostWorkDir: workDir,
    hostArchive: path.join(stage, 'package.tar.gz'),
    hostStatus: path.join(workDir, 'status.json'),
  }
}

async function saveStatus(request, state, now, overrides = {}) {
  let previous = null
  try { previous = JSON.parse(await fs.promises.readFile(request.hostStatus, 'utf8')) } catch { /* owned operation replaces invalid state */ }
  await writeJsonAtomic(request.hostStatus, {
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
    hostOrchestration: true,
    ...overrides,
    status: state,
  })
}

async function treeManifest(root) {
  const files = []
  let bytes = 0
  async function walk(directory, relative = '') {
    for (const entry of await fs.promises.readdir(directory, { withFileTypes: true })) {
      const name = relative ? `${relative}/${entry.name}` : entry.name
      const absolute = path.join(directory, entry.name)
      const stat = await fs.promises.lstat(absolute)
      if (stat.isSymbolicLink() || (!stat.isDirectory() && !stat.isFile())) throw fail('PLUGIN_STATE_INVALID', '插件持久目录包含链接或特殊文件')
      if (stat.isDirectory()) await walk(absolute, name)
      else {
        bytes += stat.size
        if (files.length >= 10000 || bytes > 1024 * 1024 * 1024) throw fail('PLUGIN_STATE_TOO_LARGE', '插件备份超过安全限制')
        files.push([name, sha256(await fs.promises.readFile(absolute))])
      }
    }
  }
  await walk(root)
  files.sort(([left], [right]) => left.localeCompare(right))
  return { files, bytes, sha256: createHash('sha256').update(JSON.stringify(files)).digest('hex') }
}

async function copyVerifiedTree(source, destination) {
  const before = await treeManifest(source)
  await fs.promises.mkdir(path.dirname(destination), { recursive: true, mode: 0o700 })
  await fs.promises.cp(source, destination, { recursive: true, dereference: false, verbatimSymlinks: true, force: false })
  const after = await treeManifest(destination)
  if (before.sha256 !== after.sha256) throw fail('BACKUP_VERIFY_FAILED', '插件备份摘要不一致')
  return before
}

async function copyVerifiedTreeIfPresent(source, destination) {
  const stat = await fs.promises.lstat(source).catch(error => error?.code === 'ENOENT' ? null : Promise.reject(error))
  if (!stat) return null
  return copyVerifiedTree(source, destination)
}

async function backupDatabase(source, destination) {
  if (!source) return null
  const stat = await fs.promises.lstat(source).catch(() => null)
  if (!stat) return null
  if (!stat.isFile() || stat.isSymbolicLink()) throw fail('UPDATE_DATABASE_INVALID', '数据库路径不是普通文件')
  const database = new DatabaseSync(source, { readOnly: true })
  try { await backupSqlite(database, destination) } finally { database.close() }
  const backup = new DatabaseSync(destination, { readOnly: true })
  try {
    if (backup.prepare('PRAGMA integrity_check').get().integrity_check !== 'ok') throw fail('BACKUP_VERIFY_FAILED', '数据库备份完整性检查失败')
  } finally { backup.close() }
  await fs.promises.chmod(destination, 0o600)
  return { source, destination, sha256: sha256(await fs.promises.readFile(destination)), mode: stat.mode & 0o777 }
}

async function restoreDatabase(backup) {
  if (!backup) return
  if (sha256(await fs.promises.readFile(backup.destination)) !== backup.sha256) throw fail('ROLLBACK_VERIFY_FAILED', '数据库备份摘要不一致')
  const temporary = path.join(path.dirname(backup.source), `.host-rollback-${randomUUID()}.tmp`)
  try {
    await fs.promises.copyFile(backup.destination, temporary, fs.constants.COPYFILE_EXCL)
    await fs.promises.chmod(temporary, backup.mode)
    await fs.promises.rm(`${backup.source}-wal`, { force: true })
    await fs.promises.rm(`${backup.source}-shm`, { force: true })
    await fs.promises.rename(temporary, backup.source)
  } finally { await fs.promises.rm(temporary, { force: true }) }
  const database = new DatabaseSync(backup.source, { readOnly: true })
  try {
    if (database.prepare('PRAGMA integrity_check').get().integrity_check !== 'ok') throw fail('ROLLBACK_VERIFY_FAILED', '数据库回滚完整性检查失败')
  } finally { database.close() }
}

async function restorePlugins(backup) {
  if (!backup?.manifest) return
  const root = path.resolve(backup.source)
  if (root === path.parse(root).root) throw fail('ROLLBACK_PATH_BLOCKED', '插件回滚目录不得为根目录')
  const stat = await fs.promises.lstat(root).catch(() => null)
  if (!stat?.isDirectory() || stat.isSymbolicLink()) throw fail('ROLLBACK_PATH_BLOCKED', '插件回滚目录无效')
  for (const entry of await fs.promises.readdir(root)) await fs.promises.rm(path.join(root, entry), { recursive: true, force: true })
  for (const entry of await fs.promises.readdir(backup.destination)) {
    await fs.promises.cp(path.join(backup.destination, entry), path.join(root, entry), {
      recursive: true, dereference: false, verbatimSymlinks: true, force: true,
    })
  }
  const restored = await treeManifest(root)
  if (restored.sha256 !== backup.manifest.sha256) throw fail('ROLLBACK_VERIFY_FAILED', '插件回滚摘要不一致')
}

async function writeBuildContext(request, inspected, baseImage) {
  const context = path.join(request.hostStage, 'image-context')
  await fs.promises.mkdir(context, { recursive: true, mode: 0o700 })
  for (const [relative, entry] of inspected.files) {
    if (!/^[a-zA-Z0-9@:._/-]+$/.test(baseImage)) throw fail('UPDATE_IMAGE_INVALID', '原镜像标识无效')
    const destination = path.resolve(context, relative)
    if (!path.relative(context, destination) || path.relative(context, destination).startsWith('..')) throw fail('CORE_PATH_BLOCKED', '镜像构建路径逃逸')
    await fs.promises.mkdir(path.dirname(destination), { recursive: true, mode: 0o700 })
    await fs.promises.writeFile(destination, entry.data, { mode: entry.mode & 0o111 ? 0o755 : 0o644, flag: 'wx' })
  }
  const dockerfile = ['agent', 'public', 'scripts', 'server'].map(directory => `COPY ${directory} /app/${directory}`).join('\n')
  const packageCopies = ['package.json', 'package-lock.json', 'npm-shrinkwrap.json']
    .filter(filename => inspected.files.has(filename)).map(filename => `COPY ${filename} /app/${filename}`).join('\n')
  await fs.promises.writeFile(path.join(context, 'Dockerfile.host-update'),
    `FROM ${baseImage}\n${dockerfile}\n${packageCopies}\nRUN chmod -R a+rX /app/server /app/agent /app/public /app/scripts\n`, { mode: 0o600 })
  return context
}

function runProcess(command, args, { env = process.env, cwd } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd, env, shell: false, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', chunk => { stdout += chunk })
    child.stderr.on('data', chunk => { stderr += chunk })
    child.once('error', reject)
    child.once('close', code => code === 0 ? resolve(stdout.trim()) : reject(fail('HOST_DOCKER_FAILED', `宿主容器命令失败 (${code}): ${stderr.slice(-500)}`)))
  })
}

function pathFromMounts(containerPath, mounts) {
  if (typeof containerPath !== 'string' || !path.posix.isAbsolute(containerPath)) return null
  const candidates = mounts.map(mount => {
    const destination = path.posix.normalize(mount.Destination)
    const relative = path.posix.relative(destination, containerPath)
    return relative === '' || (!relative.startsWith('../') && relative !== '..' && !path.posix.isAbsolute(relative))
      ? { mount, relative, length: destination.length } : null
  }).filter(Boolean).sort((left, right) => right.length - left.length)
  if (!candidates.length) return null
  const { mount, relative } = candidates[0]
  return path.resolve(mount.Source, relative)
}

async function canonical(filename) {
  // Resolve the nearest existing ancestor, then append missing segments. This
  // covers both existing symlink aliases and not-yet-created archive/work dirs.
  const missing = []
  let current = path.resolve(filename)
  for (;;) {
    try {
      const resolved = await fs.promises.realpath(current)
      return missing.length ? path.join(resolved, ...missing) : resolved
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error
      const parent = path.dirname(current)
      if (parent === current) throw error
      missing.unshift(path.basename(current))
      current = parent
    }
  }
}

export function dockerComposeAdapter({ composeFile, composeEnvFile, service, agentService, imageRepository, healthTimeoutMs, dockerCommand = 'docker' }) {
  const prefix = composeEnvFile ? ['compose', '--env-file', composeEnvFile] : ['compose']
  const compose = (args, options = {}) => runProcess(dockerCommand, [...prefix, '-f', composeFile, ...args], options)
  // 单容器形态以 --service app --agent-service app 指向同一服务；重建与停止
  // 每个服务名只能出现一次，重复服务名会让 Compose 命令失败。
  const managedServices = [...new Set([service, agentService])]
  const serviceId = async () => (await compose(['ps', '-q', service])).split('\n')[0]
  const currentVersion = async () => compose(['exec', '-T', service, 'node', '-p', "JSON.parse(require('node:fs').readFileSync('/app/package.json','utf8')).version"])
  return {
    async current() {
      const id = await serviceId()
      if (!id) throw fail('UPDATE_CONTAINER_MISSING', '当前控制面容器不存在')
      const image = await runProcess(dockerCommand, ['inspect', '--format', '{{.Image}}', id])
      return { image, version: await currentVersion() }
    },
    async verifyConfiguration(request, { database, pluginsDir, pluginArchiveDir }) {
      const id = await serviceId()
      const [renderedText, inspectedText] = await Promise.all([
        compose(['config', '--format', 'json']), runProcess(dockerCommand, ['inspect', id]),
      ])
      const rendered = JSON.parse(renderedText)
      const inspected = JSON.parse(inspectedText)[0]
      const mounts = inspected?.Mounts || []
      const renderedVolumes = [
        ...(rendered.services?.[service]?.volumes || []),
        ...(rendered.services?.[agentService]?.volumes || []),
      ].filter(volume => volume.type === 'bind')
      // 单容器形态以一个 /data bind 同时承载控制面、插件与原始 ZIP 归档。
      const persistentDestinations = ['/data/control', '/data/plugins', '/data/plugin-archives', '/data']
      for (const mount of mounts) {
        if (!persistentDestinations.includes(mount.Destination)) continue
        const volume = renderedVolumes.find(candidate => candidate.target === mount.Destination)
        if (!volume || await canonical(volume.source) !== await canonical(mount.Source)) {
          throw fail('UPDATE_CONFIG_MISMATCH', 'Compose 渲染挂载与当前运行容器不一致，已拒绝停止容器')
        }
      }
      const environment = new Map((inspected.Config?.Env || []).map(item => {
        const index = item.indexOf('=')
        return [item.slice(0, index), item.slice(index + 1)]
      }))
      const requestedArchiveDir = request.pluginArchiveDir || (typeof request.pluginDir === 'string'
        ? path.posix.join(path.posix.dirname(request.pluginDir), 'plugin-archives') : '')
      for (const [name, expected] of [
        ['CONTROL_DB_PATH', request.databasePath], ['L2_PLUGIN_DIR', request.pluginDir],
        ['L2_PLUGIN_ARCHIVE_DIR', requestedArchiveDir],
      ]) {
        if (expected && environment.get(name) && environment.get(name) !== expected) {
          throw fail('UPDATE_CONFIG_MISMATCH', `运行容器 ${name} 与更新请求不一致`)
        }
      }
      const expectedWork = pathFromMounts(request.workDir, mounts)
      const expectedPlugins = pathFromMounts(request.pluginDir, mounts)
      const expectedArchives = pathFromMounts(requestedArchiveDir, mounts)
      const expectedDatabase = request.databasePath ? pathFromMounts(request.databasePath, mounts) : null
      if (!expectedWork || await canonical(expectedWork) !== await canonical(request.hostWorkDir)
        || !expectedPlugins || await canonical(expectedPlugins) !== await canonical(pluginsDir)
        || !expectedArchives || await canonical(expectedArchives) !== await canonical(pluginArchiveDir)
        || (request.databasePath && (!expectedDatabase || await canonical(expectedDatabase) !== await canonical(database)))) {
        throw fail('UPDATE_CONFIG_MISMATCH', '请求目录、数据库、插件或原始归档路径与当前持久卷不一致，已拒绝更新')
      }
      return true
    },
    async tagRollback(image, rollbackImage) { await runProcess(dockerCommand, ['tag', image, rollbackImage]) },
    async build({ context, image }) {
      await runProcess(dockerCommand, ['build', '--pull=false', '-t', image, '-f', path.join(context, 'Dockerfile.host-update'), context])
    },
    async start(image) {
      await compose(['up', '-d', '--no-deps', '--force-recreate', ...managedServices], { env: { ...process.env, MVP_IMAGE: image } })
    },
    async stop() { await compose(['stop', ...managedServices]) },
    async waitForHealth(expectedVersion) {
      const deadline = Date.now() + healthTimeoutMs
      while (Date.now() < deadline) {
        try {
          const id = await serviceId()
          const state = await runProcess(dockerCommand, ['inspect', '--format', '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}', id])
          if (state === 'healthy' && await currentVersion() === expectedVersion) return true
        } catch { /* container may be recreating */ }
        await new Promise(resolve => setTimeout(resolve, 1000))
      }
      return false
    },
  }
}

async function acquireWorkLock(workDir, requestId) {
  await fs.promises.mkdir(workDir, { recursive: true, mode: 0o700 })
  const filename = path.join(workDir, '.host-updater.lock')
  const token = randomUUID()
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const handle = await fs.promises.open(filename, 'wx', 0o600)
      await handle.writeFile(`${JSON.stringify({ pid: process.pid, requestId, token })}\n`, 'utf8')
      await handle.sync()
      await handle.close()
      return async () => {
        try {
          const current = JSON.parse(await fs.promises.readFile(filename, 'utf8'))
          if (current.token === token) await fs.promises.unlink(filename)
        } catch { /* process exit also makes the lock stale-checkable */ }
      }
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error
      let owner = null
      try { owner = JSON.parse(await fs.promises.readFile(filename, 'utf8')) } catch { /* invalid lock is not safe to steal */ }
      if (owner?.requestId === requestId && Number.isInteger(owner?.pid) && owner.pid === process.pid) {
        throw fail('UPDATE_IN_PROGRESS', '同一宿主更新请求已在处理中')
      }
      if (Number.isInteger(owner?.pid) && owner.pid > 0) {
        let alive = true
        try { process.kill(owner.pid, 0) } catch (probe) { if (probe?.code === 'ESRCH') alive = false }
        if (alive) throw fail('UPDATE_IN_PROGRESS', '另一宿主更新进程正在处理该工作目录')
        await fs.promises.unlink(filename)
        continue
      }
      throw fail('UPDATE_IN_PROGRESS', '宿主更新锁仍被其他进程持有')
    }
  }
  throw fail('UPDATE_IN_PROGRESS', '无法取得宿主更新工作目录锁')
}

function pathContains(parent, candidate) {
  const relative = path.relative(path.resolve(parent), path.resolve(candidate))
  return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative))
}

async function assertSafePersistentPaths({ pluginsDir, pluginArchiveDir, database, workDir }) {
  const [safePlugins, safeArchives, safeDatabase, safeWorkDir] = await Promise.all([
    canonical(pluginsDir), canonical(pluginArchiveDir),
    database ? canonical(database) : Promise.resolve(''), canonical(workDir),
  ])
  if (pathContains(safePlugins, safeArchives) || pathContains(safeArchives, safePlugins)) {
    throw fail('UPDATE_PATH_OVERLAP', '插件目录与原始归档目录不得相同或互为父子目录')
  }
  for (const [label, root] of [['插件', safePlugins], ['原始归档', safeArchives]]) {
    if (path.resolve(root) === path.parse(path.resolve(root)).root) {
      throw fail('UPDATE_PATH_OVERLAP', `${label}目录不得为文件系统根目录`)
    }
    for (const [targetLabel, target] of [['数据库', safeDatabase], ['更新工作目录', safeWorkDir]]) {
      if (target && pathContains(root, target)) {
        throw fail('UPDATE_PATH_OVERLAP', `${label}目录不得包含${targetLabel}，避免回滚清空数据库或备份`)
      }
    }
  }
}

export async function applyHostCoreUpdate(requestPath, options) {
  const resolvedRequest = path.resolve(requestPath)
  const stat = await fs.promises.lstat(resolvedRequest)
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 1024 * 1024) throw fail('UPDATE_REQUEST_INVALID', '宿主请求必须是普通文件')
  const request = assertRequest(JSON.parse(await fs.promises.readFile(resolvedRequest, 'utf8')), resolvedRequest)
  const now = options.now || (() => new Date().toISOString())
  const publicKey = parseUpdatePublicKey(options.publicKey)
  const pluginsDir = path.resolve(options.pluginsDir)
  const pluginArchiveDir = path.resolve(options.pluginArchiveDir || path.join(path.dirname(pluginsDir), 'plugin-archives'))
  await assertSafePersistentPaths({
    pluginsDir, pluginArchiveDir, database: options.database, workDir: request.hostWorkDir,
  })
  const container = options.container
  const releaseLock = await acquireWorkLock(request.hostWorkDir, request.id)
  let current = null
  let started = false
  let backup = null
  let operationError = null
  try {
    await saveStatus(request, 'VERIFYING', now)
    const compressed = await fs.promises.readFile(request.hostArchive)
    if (sha256(compressed) !== request.release.sha256) throw fail('UPDATE_HASH_MISMATCH', '宿主暂存包 SHA-256 不匹配')
    let feedVerified = false
    if (request.release.signature) {
      verifySignedPayload(releasePayload(request.release), request.release.signature, publicKey)
      feedVerified = true
    }
    const inspected = inspectCorePackage(compressed, {
      release: { ...request.release, signatureVerified: feedVerified }, publicKey,
    })
    assertCorePluginCompatibility({
      pluginDir: pluginsDir,
      pluginTrustedPublicKeys: '',
      pluginTrustedKeysPath: options.pluginTrustedKeys || '',
    }, request.release.version, inspected.manifest.pluginApiVersion ?? 1)
    current = await container.current()
    if (current.version !== request.previousVersion) throw fail('UPDATE_VERSION_MISMATCH', '当前容器版本与更新请求不一致')
    if (compareVersions(request.release.version, current.version) <= 0) throw fail('UPDATE_NOT_NEWER', '宿主拒绝安装不高于当前版本的旧核心包')
    if (container.verifyConfiguration) {
      await container.verifyConfiguration(request, {
        database: options.database, pluginsDir, pluginArchiveDir,
      })
    }
    const backupDirectory = path.join(request.hostWorkDir, 'backups', request.id)
    await fs.promises.mkdir(backupDirectory, { recursive: true, mode: 0o700 })
    const database = await backupDatabase(options.database, path.join(backupDirectory, 'control.db'))
    const pluginManifest = await copyVerifiedTree(pluginsDir, path.join(backupDirectory, 'plugins'))
    const archiveDestination = path.join(backupDirectory, 'plugin-archives')
    const pluginArchiveManifest = await copyVerifiedTreeIfPresent(pluginArchiveDir, archiveDestination)
    backup = {
      database,
      plugins: { source: pluginsDir, destination: path.join(backupDirectory, 'plugins'), manifest: pluginManifest },
      pluginArchives: { source: pluginArchiveDir, destination: archiveDestination, manifest: pluginArchiveManifest },
    }
    await saveStatus(request, 'APPLYING', now, { downloadedBytes: compressed.length })
    const rollbackImage = `${options.imageRepository}-rollback:${request.previousVersion}-${request.id.slice(0, 12)}`
    await container.tagRollback(current.image, rollbackImage)
    const context = await writeBuildContext(request, inspected, current.image)
    const targetImage = `${options.imageRepository}:${request.release.version}`
    await container.build({ context, image: targetImage, baseImage: current.image })
    started = true
    await container.start(targetImage)
    await saveStatus(request, 'RESTARTING', now, { downloadedBytes: compressed.length })
    if (!await container.waitForHealth(request.release.version)) throw fail('HEALTH_CHECK_FAILED', '新容器未在时限内通过版本与健康检查')
    await saveStatus(request, 'SUCCEEDED', now, { downloadedBytes: compressed.length })
    return { state: 'SUCCEEDED', rolledBack: false, preserved: inspected.preserved }
  } catch (error) {
    operationError = error?.code ? error : fail('UPDATE_APPLY_FAILED', '宿主更新失败')
    if (!started || !current || !backup) {
      await saveStatus(request, 'FAILED', now, { error: { code: operationError.code, message: operationError.message } })
      return { state: 'FAILED', rolledBack: false, error: operationError }
    }
    const rollback = { attempted: true, succeeded: false }
    try {
      await container.stop()
      await restoreDatabase(backup.database)
      await restorePlugins(backup.plugins)
      await restorePlugins(backup.pluginArchives)
      const rollbackImage = `${options.imageRepository}-rollback:${request.previousVersion}-${request.id.slice(0, 12)}`
      await container.start(rollbackImage)
      if (!await container.waitForHealth(request.previousVersion)) {
        const healthError = fail('ROLLBACK_HEALTH_FAILED', '旧镜像已恢复但健康检查失败')
        await saveStatus(request, 'FAILED', now, { rollback, error: { code: healthError.code, message: healthError.message } })
        return { state: 'FAILED', rolledBack: true, error: healthError }
      }
      rollback.succeeded = true
      await saveStatus(request, 'ROLLED_BACK', now, {
        rollback, error: { code: operationError.code, message: operationError.message },
      })
      return { state: 'ROLLED_BACK', rolledBack: true, error: operationError }
    } catch (rollbackError) {
      const normalized = fail('ROLLBACK_FAILED', `宿主回滚未完成: ${rollbackError?.code || 'UNKNOWN'}`)
      await saveStatus(request, 'FAILED', now, { rollback, error: { code: normalized.code, message: normalized.message } })
      return { state: 'FAILED', rolledBack: false, error: normalized }
    }
  } finally {
    await releaseLock()
  }
}

async function optionsFromArgs(args) {
  if (!args.composeFile || !args.database || !args.pluginsDir || !args.publicKey) {
    throw fail('UPDATE_ARGUMENT_INVALID', usage())
  }
  const healthTimeoutMs = Number(args.healthTimeoutMs || 90000)
  if (!Number.isSafeInteger(healthTimeoutMs) || healthTimeoutMs < 1 || healthTimeoutMs > 600000) throw fail('UPDATE_ARGUMENT_INVALID', '健康超时无效')
  const imageRepository = args.imageRepository || 'localhost/l2-backup'
  if (!/^[a-z0-9][a-z0-9._/-]{0,200}$/.test(imageRepository)) throw fail('UPDATE_IMAGE_INVALID', '镜像仓库名称无效')
  const container = dockerComposeAdapter({
    composeFile: path.resolve(args.composeFile),
    composeEnvFile: args.composeEnvFile ? path.resolve(args.composeEnvFile) : '', service: args.service || 'control-plane',
    agentService: args.agentService || 'agent', imageRepository, healthTimeoutMs,
  })
  const pluginsDir = path.resolve(args.pluginsDir)
  return {
    container,
    publicKey: await fs.promises.readFile(path.resolve(args.publicKey), 'utf8'),
    database: path.resolve(args.database), pluginsDir,
    pluginArchiveDir: path.resolve(args.pluginArchiveDir || path.join(path.dirname(pluginsDir), 'plugin-archives')),
    pluginTrustedKeys: args.pluginTrustedKeys ? path.resolve(args.pluginTrustedKeys) : '',
    imageRepository,
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2))
  if (args.help) { process.stdout.write(`${usage()}\n`); return }
  if (Boolean(args.request) === Boolean(args.watch)) throw fail('UPDATE_ARGUMENT_INVALID', '必须且只能指定 --request 或 --watch')
  const options = await optionsFromArgs(args)
  if (args.request) {
    const result = await applyHostCoreUpdate(args.request, options)
    if (result.state !== 'SUCCEEDED') process.exitCode = 1
    return
  }
  const watch = path.resolve(args.watch)
  let running = false
  const poll = async () => {
    if (running) return
    running = true
    try {
      const staging = path.join(watch, 'staging')
      for (const entry of await fs.promises.readdir(staging, { withFileTypes: true }).catch(() => [])) {
        if (!entry.isDirectory()) continue
        const request = path.join(staging, entry.name, 'request.json')
        if (!await fs.promises.lstat(request).catch(() => null)) continue
        const result = await applyHostCoreUpdate(request, options)
        await fs.promises.rename(request, path.join(path.dirname(request), 'handled-request.json'))
        if (result.state !== 'SUCCEEDED') process.exitCode = 1
      }
    } catch (error) {
      process.stderr.write(`[host-updater] ${String(error?.code || 'UPDATE_FAILED').slice(0, 100)}\n`)
      process.exitCode = 1
    } finally { running = false }
  }
  await poll()
  const timer = setInterval(poll, 1000)
  const stop = () => { clearInterval(timer); process.exitCode = process.exitCode || 0 }
  process.once('SIGTERM', stop)
  process.once('SIGINT', stop)
}

if (import.meta.main) {
  main().catch(error => {
    process.stderr.write(`[host-updater] ${String(error?.code || 'UPDATE_FAILED').slice(0, 100)}\n`)
    process.exitCode = 1
  })
}
