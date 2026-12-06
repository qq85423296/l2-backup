import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { ApiError } from '../lib/errors.js'
import { canonicalize } from '../lib/json.js'

// Runtime Agent plugin distribution. This module owns the private archive of
// the exact ZIP bytes each admin import delivered, the heartbeat pluginSync
// declaration derived from installed plugin state, and the strictly scoped
// Agent-Bearer package download. It is deliberately a leaf module (no service
// imports) so the installer can bundle it alongside plugin-packages.js.
//
// Archive layout (never inside the loader plugin root, never web-served):
//   <pluginArchiveDir>/<pluginId>/<version>.zip   exact imported ZIP bytes
//   <pluginArchiveDir>/<pluginId>/<version>.json  sidecar integrity metadata
//
// Protocol (Agent side):
//   heartbeat response gains
//     pluginSync: {
//       generation: <64-hex sha256 over canonicalize(items)>,
//       items: [{
//         id, version,                  // version = current.json pointer version
//         enabled,                      // pointer.enabled (management switch)
//         runtimeEnabled,               // pointer.runtimeEnabled ?? enabled
//         manifestSha256,               // sha256 of installed manifest.json bytes
//         signatureStatus,              // 'SIGNED' | 'LOCAL_UNSIGNED'
//         signatureKeyId,               // key id when SIGNED, null otherwise
//         distributable,                // whether this node may download it
//         reason,                       // when !distributable:
//                                       // 'RUNTIME_DISABLED' | 'ARCHIVE_MISSING'
//                                       // | 'ARCHIVE_CORRUPT' | 'ARCHIVE_STATE_INVALID'
//         downloadPath,                 // when distributable, same-origin,
//                                       // node-bound and percent-encoded per
//                                       // path segment (encodeURIComponent):
//                                       // '/api/agent/v1/plugins/
//                                       // <encoded nodeId>/<encoded id>/
//                                       // <encoded version>/package'
//         packageSha256,                // sha256 of the original imported ZIP bytes
//         packageSizeBytes,             // exact byte length of the download
//       }]
//     }
//   download: GET /api/agent/v1/plugins/<nodeId>/<id>/<version>/package
//     - Raw binary GET (no JSON envelope, so the control client's JSON body
//       limit never applies). Authorization: Bearer <agentToken>; the nodeId
//       path segment must equal the authenticated node (same binding
//       invariant as body.nodeId on every other agent call).
//     - 200 streams the archived original ZIP (application/zip, no-store,
//       X-Plugin-Package-Sha256 / X-Plugin-Manifest-Sha256 headers).
//     - Only the current pointer version of plugins the control plane currently
//       declares distributable is served. Unknown, stale, runtime-disabled and
//       archive-missing packages are rejected; a package installed without its
//       original ZIP is explicitly not distributable and is never rebuilt from
//       the installed directory.

// Must stay in sync with MAX_PLUGIN_ZIP_BYTES in plugin-packages.js; imports
// already enforce this cap, so an archive larger than it can only be tampering.
const MAX_ARCHIVED_PACKAGE_BYTES = 32 * 1024 * 1024
const MAX_ARCHIVE_METADATA_BYTES = 16 * 1024
const SAFE_ID = /^[a-z][a-z0-9-]{0,63}$/
const SAFE_VERSION = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const SAFE_NODE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/
const SHA256_HEX = /^[a-f0-9]{64}$/
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f-\u009f]/
const SIGNATURE_STATUSES = new Set(['SIGNED', 'LOCAL_UNSIGNED'])

function error(status, code, message) {
  return new ApiError(status, code, message)
}

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function hasOnlyKeys(value, keys) {
  const actual = Object.keys(value).sort()
  return actual.length === keys.length && actual.every((key, index) => key === keys[index])
}

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex')
}

function lstatOrNull(filename) {
  try { return fs.lstatSync(filename) } catch (cause) {
    if (cause.code === 'ENOENT') return null
    throw cause
  }
}

function assertRealDirectory(filename, allowMissing = false) {
  const stat = lstatOrNull(filename)
  if (!stat) {
    if (allowMissing) return false
    throw error(409, 'PLUGIN_ARCHIVE_STATE_INVALID', '插件归档目录状态无效')
  }
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    throw error(409, 'PLUGIN_ARCHIVE_STATE_INVALID', '插件归档目录状态无效')
  }
  return stat
}

const PLUGIN_ARCHIVE_DIR_INVALID_MESSAGE = '插件归档目录不得位于插件根目录或静态公开目录内'

// Canonicalize a path even when its tail has not been created yet: the longest
// existing ancestor is resolved through realpath() so a symlinked data root
// cannot hide an escape, and the missing remainder is re-appended. Any other
// filesystem error is treated as an invalid archive configuration (fail closed).
function canonicalPath(filename) {
  const resolved = path.resolve(filename)
  try {
    return fs.realpathSync(resolved)
  } catch (cause) {
    if (cause.code !== 'ENOENT' && cause.code !== 'ENOTDIR') {
      throw error(500, 'PLUGIN_ARCHIVE_DIR_INVALID', '插件归档目录配置无效')
    }
    const parent = path.dirname(resolved)
    if (parent === resolved) return resolved
    return path.join(canonicalPath(parent), path.basename(resolved))
  }
}

function canonicalConfigRoot(config, key) {
  const value = config?.[key]
  if (typeof value !== 'string' || !value || value.includes('\0')) return null
  if (!path.isAbsolute(value)) throw error(500, 'PLUGIN_ARCHIVE_DIR_INVALID', '插件归档目录配置无效')
  return canonicalPath(value)
}

// Both containment directions are forbidden: an archive root inside the plugin
// root/public root leaks private bytes, and an archive root that is a PARENT of
// either root lets <archiveRoot>/<id>/<version>.zip resolve back inside the
// plugin root (id === basename(pluginDir)) or the web-served public root
// (id === basename(publicDir)), where static serving would expose the original
// private ZIP anonymously.
function archiveForbiddenRoots(config) {
  const roots = []
  for (const key of ['pluginDir', 'publicDir']) {
    const root = canonicalConfigRoot(config, key)
    if (root) roots.push(root)
  }
  return roots
}

function assertArchivePathAllowed(config, candidate) {
  const canonical = canonicalPath(candidate)
  for (const forbidden of archiveForbiddenRoots(config)) {
    if (canonical === forbidden || isInside(forbidden, canonical) || isInside(canonical, forbidden)) {
      throw error(500, 'PLUGIN_ARCHIVE_DIR_INVALID', PLUGIN_ARCHIVE_DIR_INVALID_MESSAGE)
    }
  }
}

// The archive root must be a private directory outside both the loader plugin
// root (the loader owns that namespace) and any web-served public directory.
function archiveRoot(config) {
  const root = canonicalConfigRoot(config, 'pluginArchiveDir')
  if (!root) throw error(500, 'PLUGIN_ARCHIVE_DIR_INVALID', '插件归档目录配置无效')
  for (const forbidden of archiveForbiddenRoots(config)) {
    if (root === forbidden || isInside(forbidden, root) || isInside(root, forbidden)) {
      throw error(500, 'PLUGIN_ARCHIVE_DIR_INVALID', PLUGIN_ARCHIVE_DIR_INVALID_MESSAGE)
    }
  }
  return root
}

function isInside(parent, child) {
  const relative = path.relative(path.resolve(parent), path.resolve(child))
  return relative !== '' && !relative.startsWith('..') && !path.isAbsolute(relative)
}

function safeArchiveId(id) {
  if (typeof id !== 'string' || !SAFE_ID.test(id)) {
    throw error(400, 'PLUGIN_ID_INVALID', '插件 ID 无效')
  }
  return id
}

function safeArchiveVersion(version) {
  if (typeof version !== 'string' || !SAFE_VERSION.test(version)) {
    throw error(400, 'PLUGIN_VERSION_INVALID', '插件版本无效')
  }
  return version
}

/** Path-segment node id validation shared by the download route and the declaration. */
export function safeAgentNodeId(nodeId) {
  if (typeof nodeId !== 'string' || !SAFE_NODE_ID.test(nodeId)) {
    throw error(400, 'NODE_ID_INVALID', '节点 ID 格式无效')
  }
  return nodeId
}

function archivePaths(config, id, version) {
  const root = archiveRoot(config)
  const idDirectory = path.resolve(root, id)
  const zipPath = path.resolve(idDirectory, `${version}.zip`)
  const metadataPath = path.resolve(idDirectory, `${version}.json`)
  // Defense in depth: even with validated id/version the resolved archive
  // paths must stay inside the archive root.
  if (!isInside(root, zipPath) || !isInside(root, metadataPath)) {
    throw error(400, 'PLUGIN_PATH_INVALID', '插件归档路径越界')
  }
  // Re-check the FINAL paths after resolving symlinked ancestors, so a
  // symlinked <archiveRoot>/<id> directory can never redirect the original ZIP
  // or its sidecar into the loader plugin root or a web-served directory.
  assertArchivePathAllowed(config, zipPath)
  assertArchivePathAllowed(config, metadataPath)
  // Confinement to the canonical archive root must survive symlink resolution:
  // otherwise <archiveRoot>/<id> -> elsewhere would let the heartbeat read and
  // the download endpoint serve bytes that never lived in the archive root.
  if (!isInside(root, canonicalPath(zipPath)) || !isInside(root, canonicalPath(metadataPath))) {
    throw error(409, 'PLUGIN_ARCHIVE_STATE_INVALID', '插件归档路径经符号链接解析后越出归档目录')
  }
  // The id directory itself must be a real directory (no symlink), matching the
  // installed-plugin state rules; missing is allowed so ARCHIVE_MISSING still
  // reports the legacy/absent-archive case instead of a hard failure.
  assertRealDirectory(idDirectory, true)
  return { root, idDirectory, zipPath, metadataPath }
}

function safeOriginalFilename(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 255
    && !value.includes('/') && !value.includes('\\') && !CONTROL_CHARACTERS.test(value)
}

function writeAtomicFile(directory, filename, bytes, mode) {
  const temporary = path.join(directory, `.${path.basename(filename)}-${randomUUID()}.tmp`)
  let descriptor
  try {
    descriptor = fs.openSync(temporary, 'wx', mode)
    fs.writeFileSync(descriptor, bytes)
    fs.fsyncSync(descriptor)
    fs.closeSync(descriptor)
    descriptor = undefined
    fs.renameSync(temporary, path.join(directory, filename))
  } finally {
    if (descriptor !== undefined) fs.closeSync(descriptor)
    const remaining = lstatOrNull(temporary)
    if (remaining?.isFile() && !remaining.isSymbolicLink()) fs.unlinkSync(temporary)
  }
}

function readBoundedJson(filename, maxBytes) {
  const stat = lstatOrNull(filename)
  if (!stat?.isFile() || stat.isSymbolicLink() || stat.size > maxBytes) {
    throw error(409, 'PLUGIN_ARCHIVE_STATE_INVALID', '插件归档元数据无效')
  }
  try { return JSON.parse(fs.readFileSync(filename, 'utf8')) } catch {
    throw error(409, 'PLUGIN_ARCHIVE_STATE_INVALID', '插件归档元数据无效')
  }
}

function archiveMetadata(value, id, version) {
  if (!isObject(value) || !hasOnlyKeys(value, ['archivedAt', 'id', 'originalFilename', 'sizeBytes', 'version', 'zipSha256'])
    || value.id !== id || !SAFE_ID.test(value.id)
    || value.version !== version || !SAFE_VERSION.test(value.version)
    || typeof value.zipSha256 !== 'string' || !SHA256_HEX.test(value.zipSha256)
    || !Number.isSafeInteger(value.sizeBytes) || value.sizeBytes <= 0 || value.sizeBytes > MAX_ARCHIVED_PACKAGE_BYTES
    || typeof value.archivedAt !== 'string' || value.archivedAt.length > 64 || !Number.isFinite(Date.parse(value.archivedAt))
    || !safeOriginalFilename(value.originalFilename)) {
    throw error(409, 'PLUGIN_ARCHIVE_STATE_INVALID', '插件归档元数据无效')
  }
  return { id: value.id, version: value.version, zipSha256: value.zipSha256, sizeBytes: value.sizeBytes }
}

/** Archive the exact imported ZIP bytes before the version becomes current. */
export function archiveOriginalPluginZip(config, { id, version, zip, originalFilename }) {
  safeArchiveId(id)
  safeArchiveVersion(version)
  if (!(zip instanceof Uint8Array) || zip.length === 0 || zip.length > MAX_ARCHIVED_PACKAGE_BYTES) {
    throw error(500, 'PLUGIN_ARCHIVE_WRITE_FAILED', '插件归档内容必须是 32 MiB 以内的非空 ZIP 字节')
  }
  if (!safeOriginalFilename(originalFilename)) {
    throw error(500, 'PLUGIN_ARCHIVE_WRITE_FAILED', '插件归档原始文件名无效')
  }
  const { root, idDirectory, zipPath, metadataPath } = archivePaths(config, id, version)
  try {
    fs.mkdirSync(root, { recursive: true, mode: 0o700 })
    fs.mkdirSync(idDirectory, { recursive: true, mode: 0o700 })
    assertRealDirectory(root)
    assertRealDirectory(idDirectory)
    const zipSha256 = sha256(zip)
    const metadata = JSON.stringify({
      id, version, zipSha256, sizeBytes: zip.length,
      archivedAt: new Date().toISOString(), originalFilename,
    })
    writeAtomicFile(idDirectory, path.basename(zipPath), zip, 0o600)
    writeAtomicFile(idDirectory, path.basename(metadataPath), Buffer.from(`${metadata}\n`, 'utf8'), 0o600)
    return { zipPath, metadataPath, zipSha256, sizeBytes: zip.length }
  } catch (cause) {
    if (cause instanceof ApiError) throw cause
    throw error(500, 'PLUGIN_ARCHIVE_WRITE_FAILED', '写入插件原始 ZIP 归档失败')
  }
}

/** Best-effort rollback cleanup of the archive written for a failed import. */
export function removeArchivedPluginZip(config, { id, version }) {
  if (typeof id !== 'string' || typeof version !== 'string') return
  if (!SAFE_ID.test(id) || !SAFE_VERSION.test(version)) return
  try {
    const { root, idDirectory, zipPath, metadataPath } = archivePaths(config, id, version)
    for (const filename of [zipPath, metadataPath]) {
      const stat = lstatOrNull(filename)
      if (stat?.isFile() && !stat.isSymbolicLink()) fs.unlinkSync(filename)
    }
    const directoryStat = lstatOrNull(idDirectory)
    if (directoryStat?.isDirectory() && !directoryStat.isSymbolicLink()
      && fs.readdirSync(idDirectory).length === 0 && isInside(root, idDirectory)) {
      fs.rmdirSync(idDirectory)
    }
  } catch { /* Rollback cleanup is best-effort and must never mask the original error. */ }
}

function readArchiveStatus(config, id, version) {
  const { zipPath, metadataPath } = archivePaths(config, id, version)
  // A missing ZIP (legacy import or absent archive) is reported first; a ZIP
  // present without verifiable sidecar metadata is an invalid archive state.
  const zipStat = lstatOrNull(zipPath)
  if (!zipStat) return { available: false, reason: 'ARCHIVE_MISSING' }
  let metadata
  try {
    metadata = archiveMetadata(readBoundedJson(metadataPath, MAX_ARCHIVE_METADATA_BYTES), id, version)
  } catch {
    return { available: false, reason: 'ARCHIVE_STATE_INVALID' }
  }
  if (!zipStat.isFile() || zipStat.isSymbolicLink() || zipStat.size !== metadata.sizeBytes
    || zipStat.size > MAX_ARCHIVED_PACKAGE_BYTES) {
    return { available: false, reason: 'ARCHIVE_CORRUPT' }
  }
  return { available: true, zipPath, zipSha256: metadata.zipSha256, sizeBytes: metadata.sizeBytes }
}

function summaryEntry(summary) {
  if (!isObject(summary) || typeof summary.id !== 'string' || !SAFE_ID.test(summary.id)
    || typeof summary.currentVersion !== 'string' || !SAFE_VERSION.test(summary.currentVersion)
    || typeof summary.enabled !== 'boolean' || typeof summary.runtimeEnabled !== 'boolean'
    || typeof summary.manifestSha256 !== 'string' || !SHA256_HEX.test(summary.manifestSha256)
    || !SIGNATURE_STATUSES.has(summary.signatureStatus)
    || !(summary.signatureKeyId === null || typeof summary.signatureKeyId === 'string')) {
    return null
  }
  return {
    id: summary.id,
    version: summary.currentVersion,
    enabled: summary.enabled,
    runtimeEnabled: summary.runtimeEnabled,
    manifestSha256: summary.manifestSha256,
    signatureStatus: summary.signatureStatus,
    signatureKeyId: summary.signatureKeyId,
  }
}

/**
 * Build the heartbeat pluginSync declaration from installed plugin summaries.
 * The cheap availability probe checks archive existence and size; the download
 * endpoint is the strict gate and re-verifies the full SHA-256 before serving.
 * downloadPath is node-bound so the Agent can use it verbatim.
 */
export function pluginSyncDeclaration(config, summaries, nodeId) {
  archiveRoot(config)
  safeAgentNodeId(nodeId)
  if (!Array.isArray(summaries)) throw error(500, 'PLUGIN_SYNC_INVALID', '插件声明输入无效')
  const byId = new Map()
  for (const candidate of summaries) {
    const entry = summaryEntry(candidate)
    // A defective summary (unreadable plugin state) is skipped rather than
    // breaking the heartbeat for every node.
    if (entry) byId.set(entry.id, entry)
  }
  const items = [...byId.values()].sort((left, right) => left.id.localeCompare(right.id)).map(entry => {
    const base = {
      id: entry.id,
      version: entry.version,
      enabled: entry.enabled,
      runtimeEnabled: entry.runtimeEnabled,
      manifestSha256: entry.manifestSha256,
      signatureStatus: entry.signatureStatus,
      signatureKeyId: entry.signatureKeyId,
    }
    if (!entry.runtimeEnabled) return { ...base, distributable: false, reason: 'RUNTIME_DISABLED' }
    const status = readArchiveStatus(config, entry.id, entry.version)
    if (!status.available) return { ...base, distributable: false, reason: status.reason }
    return {
      ...base,
      distributable: true,
      // Encode every path segment so a legal nodeId (SAFE_NODE_ID allows ':'
      // and '.') matches the Agent's encodeURIComponent construction exactly;
      // the route decodes each segment back before validation.
      downloadPath: `/api/agent/v1/plugins/${encodeURIComponent(nodeId)}`
        + `/${encodeURIComponent(entry.id)}/${encodeURIComponent(entry.version)}/package`,
      packageSha256: status.zipSha256,
      packageSizeBytes: status.sizeBytes,
    }
  })
  return { generation: sha256(Buffer.from(canonicalize(items), 'utf8')), items }
}

async function digestFile(filename) {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256')
    const stream = fs.createReadStream(filename)
    stream.on('data', chunk => hash.update(chunk))
    stream.on('error', reject)
    stream.on('end', () => resolve(hash.digest('hex')))
  })
}

/**
 * Serve the archived original package to an authenticated Agent. Every denial
 * fails closed with a specific code; success streams the exact imported bytes.
 * The admin import identity is never accepted here: only a node Bearer within
 * the currently declared set scope and current pointer version is served.
 */
export async function serveAgentPluginPackage(res, requestId, config, summaries, { pluginId, version }) {
  safeArchiveId(pluginId)
  safeArchiveVersion(version)
  if (!Array.isArray(summaries)) throw error(500, 'PLUGIN_SYNC_INVALID', '插件声明输入无效')
  const entry = summaryEntry(summaries.find(summary => isObject(summary) && summary.id === pluginId))
  if (!entry) throw error(404, 'PLUGIN_NOT_FOUND', '插件不存在')
  if (version !== entry.version) {
    throw error(409, 'PLUGIN_VERSION_NOT_CURRENT', '仅允许下载当前指针版本的插件包，未知或过时版本被拒绝')
  }
  if (!entry.runtimeEnabled) {
    throw error(409, 'PLUGIN_NOT_DISTRIBUTABLE', '插件运行态已失效，不可分发')
  }
  const status = readArchiveStatus(config, pluginId, version)
  if (!status.available) {
    const messages = {
      ARCHIVE_MISSING: '插件缺少导入时的原始 ZIP 归档，不可分发；不会从已安装目录重构 ZIP',
      ARCHIVE_CORRUPT: '插件原始 ZIP 归档与导入记录不一致，不可分发',
      ARCHIVE_STATE_INVALID: '插件归档元数据无效，不可分发',
    }
    const codes = {
      ARCHIVE_MISSING: 'PLUGIN_ARCHIVE_MISSING',
      ARCHIVE_CORRUPT: 'PLUGIN_ARCHIVE_CORRUPT',
      ARCHIVE_STATE_INVALID: 'PLUGIN_ARCHIVE_STATE_INVALID',
    }
    throw error(409, codes[status.reason], messages[status.reason])
  }
  let digest
  try {
    digest = await digestFile(status.zipPath)
  } catch {
    // The archive vanished between the status probe and the strict gate.
    throw error(409, 'PLUGIN_ARCHIVE_MISSING', '插件缺少导入时的原始 ZIP 归档，不可分发；不会从已安装目录重构 ZIP')
  }
  if (digest !== status.zipSha256) {
    throw error(409, 'PLUGIN_ARCHIVE_CORRUPT', '插件原始 ZIP 归档校验失败，不可分发')
  }
  res.writeHead(200, {
    'Content-Type': 'application/zip',
    'Content-Length': String(status.sizeBytes),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Plugin-Package-Sha256': status.zipSha256,
    'X-Plugin-Manifest-Sha256': entry.manifestSha256,
    'Content-Disposition': `attachment; filename="${pluginId}-${version}.zip"`,
    'X-Request-Id': requestId,
  })
  const stream = fs.createReadStream(status.zipPath)
  await new Promise((resolve, reject) => {
    // Client disconnects and successful completion both settle the response.
    res.once('close', () => { stream.destroy(); resolve() })
    stream.once('error', reject)
    stream.pipe(res)
  })
}
