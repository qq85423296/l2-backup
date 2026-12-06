import fs from 'node:fs'
import path from 'node:path'
import { createHash, createPublicKey, randomUUID, verify as verifyEd25519 } from 'node:crypto'
import { gunzipSync } from 'node:zlib'
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { ApiError } from '../lib/errors.js'
import { canonicalize } from '../lib/json.js'
import { installedPluginCompatibility } from './plugin-packages.js'
import {
  CORE_PLUGIN_API_VERSION, SEMVER_PATTERN, comparePluginVersions, pluginCompatibility,
} from './plugin-compatibility.js'

export const UPDATE_APP = 'l2-backup'
export const UPDATE_MANIFEST = 'update-manifest.json'
export const ACTIVE_UPDATE_STATES = Object.freeze(['CHECKING', 'DOWNLOADING', 'VERIFYING', 'STAGED', 'APPLYING', 'RESTARTING'])
export const CORE_UPDATE_DEFAULTS = Object.freeze({
  maxFeedBytes: 256 * 1024,
  maxPackageBytes: 64 * 1024 * 1024,
  maxUnpackedBytes: 128 * 1024 * 1024,
  maxFiles: 4096,
  timeoutMs: 20000,
  healthTimeoutMs: 90000,
  healthIntervalMs: 1000,
})

const serverRoot = fileURLToPath(new URL('..', import.meta.url))
const DEFAULT_CORE_ROOT = path.resolve(serverRoot, '..')
const DEFAULT_UPDATER = path.join(DEFAULT_CORE_ROOT, 'scripts', 'apply-core-update.mjs')
const KNOWN_HTTPS_HOSTS = new Set([
  'github.com', 'api.github.com', 'raw.githubusercontent.com', 'objects.githubusercontent.com',
  'release-assets.githubusercontent.com', 'github-releases.githubusercontent.com',
  'gitee.com', 'gitee.io', 'raw.giteeusercontent.com',
])
const ROOT_PACKAGE_FILES = new Set(['package.json', 'package-lock.json', 'npm-shrinkwrap.json'])
const CORE_ROOTS = new Set(['server', 'agent', 'public', 'scripts'])
const SEMVER = SEMVER_PATTERN
const HEX_SHA256 = /^[0-9a-f]{64}$/
const utf8 = new TextDecoder('utf-8', { fatal: true })

function fail(status, code, message) {
  throw new ApiError(status, code, message)
}

function isRecord(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

function safeNow(now) {
  return typeof now === 'function' ? now() : new Date().toISOString()
}

export function currentNodeArch() {
  return `node${process.versions.node.split('.')[0]}-${process.arch}`
}

export function archCompatible(arch, current = currentNodeArch()) {
  const [node, cpu] = current.split('-')
  return arch === current || arch === `${node}-any` || (cpu === 'x64' && arch === `${node}-universal`)
}

export function compareVersions(left, right) {
  return comparePluginVersions(left, right)
}

export function releasePayload(release) {
  return {
    app: release.app,
    version: release.version,
    arch: release.arch,
    url: release.url,
    sha256: release.sha256,
    ...(release.pluginApiVersion !== undefined ? { pluginApiVersion: release.pluginApiVersion } : {}),
  }
}

export function manifestPayload(manifest) {
  return {
    app: manifest.app,
    version: manifest.version,
    arch: manifest.arch,
    files: manifest.files,
    ...(manifest.pluginApiVersion !== undefined ? { pluginApiVersion: manifest.pluginApiVersion } : {}),
  }
}

export function parseUpdatePublicKey(value) {
  if (typeof value !== 'string' || !value.trim()) fail(503, 'UPDATE_PUBLIC_KEY_REQUIRED', '未配置核心更新 Ed25519 公钥')
  const text = value.trim().replaceAll('\\n', '\n')
  try {
    if (text.includes('BEGIN PUBLIC KEY')) return createPublicKey(text)
    const decoded = Buffer.from(text, 'base64')
    if (decoded.length === 32) {
      const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex')
      return createPublicKey({ key: Buffer.concat([spkiPrefix, decoded]), format: 'der', type: 'spki' })
    }
    return createPublicKey({ key: decoded, format: 'der', type: 'spki' })
  } catch {
    fail(500, 'UPDATE_PUBLIC_KEY_INVALID', '核心更新 Ed25519 公钥格式无效')
  }
}

function decodeSignature(signature) {
  if (typeof signature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(signature)) {
    fail(502, 'UPDATE_SIGNATURE_INVALID', '更新签名必须是严格的 base64 Ed25519 签名')
  }
  const decoded = Buffer.from(signature, 'base64')
  if (decoded.length !== 64 || decoded.toString('base64') !== signature) {
    fail(502, 'UPDATE_SIGNATURE_INVALID', '更新 Ed25519 签名长度无效')
  }
  return decoded
}

export function verifySignedPayload(payload, signature, publicKey) {
  try {
    if (!verifyEd25519(null, Buffer.from(canonicalize(payload)), publicKey, decodeSignature(signature))) {
      fail(502, 'UPDATE_SIGNATURE_INVALID', '更新 Ed25519 签名校验失败')
    }
  } catch (error) {
    if (error instanceof ApiError) throw error
    fail(502, 'UPDATE_SIGNATURE_INVALID', '更新 Ed25519 签名校验失败')
  }
  return true
}

function normalizeOrigin(value) {
  try {
    const url = new URL(String(value))
    if (url.username || url.password || url.pathname !== '/' || url.search || url.hash) return null
    if (!['https:', 'http:'].includes(url.protocol)) return null
    return url.origin
  } catch { return null }
}

function loopback(hostname) {
  return ['127.0.0.1', 'localhost', '::1'].includes(hostname.toLowerCase())
}

function validateRemoteUrl(value, { trustedOrigins = [], trustedFeeds = [], feed = false } = {}) {
  if (typeof value !== 'string' || value.length > 4096) fail(502, 'UPDATE_URL_INVALID', '更新 URL 无效')
  let url
  try { url = new URL(value) } catch { fail(502, 'UPDATE_URL_INVALID', '更新 URL 无效') }
  if (url.username || url.password || url.hash) fail(403, 'UPDATE_URL_BLOCKED', '更新 URL 不得包含凭据或 fragment')
  const known = KNOWN_HTTPS_HOSTS.has(url.hostname.toLowerCase()) && url.protocol === 'https:'
    && (!url.port || url.port === '443')
  const origins = new Set(trustedOrigins.map(normalizeOrigin).filter(Boolean))
  const trustedFeedOrigins = new Set(trustedFeeds.map(item => {
    try { return new URL(item).origin } catch { return null }
  }).filter(Boolean))
  const trusted = origins.has(url.origin) || (!feed && trustedFeedOrigins.has(url.origin))
  const exactTrustedFeed = feed && trustedFeeds.some(item => String(item) === url.href)
  if (!known && !trusted && !exactTrustedFeed) fail(403, 'UPDATE_HOST_BLOCKED', '更新 URL 不在 GitHub/Gitee 或显式受信源内')
  if (url.protocol !== 'https:' && !(trusted && loopback(url.hostname) && url.protocol === 'http:')) {
    fail(403, 'UPDATE_HTTPS_REQUIRED', '更新下载必须使用 HTTPS；仅显式受信本机 fixture 可使用 HTTP')
  }
  return url
}

function publicRelease(release) {
  return {
    app: release.app,
    version: release.version,
    arch: release.arch,
    url: release.url,
    sha256: release.sha256,
    signature: release.signature || null,
    signatureVerified: release.signatureVerified === true,
    signatureSource: release.signatureSource || 'none',
    ...(release.pluginApiVersion !== undefined ? { pluginApiVersion: release.pluginApiVersion } : {}),
  }
}

function validateRelease(release, { publicKey, currentArch, trustedOrigins, trustedFeeds }) {
  if (!isRecord(release) || release.app !== UPDATE_APP || typeof release.version !== 'string'
    || typeof release.arch !== 'string' || typeof release.url !== 'string'
    || typeof release.sha256 !== 'string' || !HEX_SHA256.test(release.sha256.toLowerCase())) {
    fail(502, 'UPDATE_FEED_INVALID', '更新源缺少有效的 app/version/arch/url/sha256')
  }
  if (release.version.length > 128 || release.arch.length > 64) fail(502, 'UPDATE_FEED_INVALID', '更新版本或架构字段过长')
  if (release.pluginApiVersion !== undefined && (!Number.isSafeInteger(release.pluginApiVersion)
    || release.pluginApiVersion < 1 || release.pluginApiVersion > 1000)) {
    fail(502, 'UPDATE_FEED_INVALID', '更新源 pluginApiVersion 无效')
  }
  try { compareVersions(release.version, '0.0.0') } catch { fail(502, 'UPDATE_FEED_INVALID', '更新版本必须是语义化版本') }
  validateRemoteUrl(release.url, { trustedOrigins, trustedFeeds })
  const normalized = {
    ...releasePayload(release),
    sha256: release.sha256.toLowerCase(),
    signature: null,
    signatureVerified: false,
    signatureSource: 'none',
    compatible: archCompatible(release.arch, currentArch),
  }
  if (release.signature !== undefined && release.signature !== null && release.signature !== '') {
    verifySignedPayload(releasePayload(normalized), release.signature, publicKey)
    normalized.signature = release.signature
    normalized.signatureVerified = true
    normalized.signatureSource = 'feed'
  } else if (release.signature !== undefined && release.signature !== null && typeof release.signature !== 'string') {
    fail(502, 'UPDATE_SIGNATURE_INVALID', '更新签名字段无效')
  }
  return normalized
}

function extractReleases(document) {
  if (!isRecord(document)) fail(502, 'UPDATE_FEED_INVALID', '更新源必须是 JSON 对象')
  if (Array.isArray(document.releases)) return document.releases
  if (isRecord(document.release)) {
    return [{ ...document.release, signature: document.release.signature ?? document.signature }]
  }
  return [document]
}

export function readCurrentVersion(coreRoot = DEFAULT_CORE_ROOT) {
  try {
    const document = JSON.parse(fs.readFileSync(path.join(coreRoot, 'package.json'), 'utf8'))
    if (typeof document.version !== 'string' || !SEMVER.test(document.version)) throw new Error('invalid')
    return document.version
  } catch {
    throw new Error('核心 package.json 缺少有效 version')
  }
}

async function ensurePrivateDirectory(directory) {
  if (!path.isAbsolute(directory) || directory === path.parse(directory).root) throw new Error('更新状态目录必须是非根绝对路径')
  await fs.promises.mkdir(directory, { recursive: true, mode: 0o700 })
  const stat = await fs.promises.lstat(directory)
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('更新状态目录不得是符号链接')
  await fs.promises.chmod(directory, 0o700)
  const resolved = await fs.promises.realpath(directory)
  if (resolved !== directory) throw new Error('更新状态目录路径必须规范化')
}

export async function assertCoreWritable(coreRoot) {
  const root = path.resolve(coreRoot)
  const stat = await fs.promises.lstat(root).catch(() => null)
  if (!stat?.isDirectory() || stat.isSymbolicLink() || await fs.promises.realpath(root) !== root) {
    fail(409, 'UPDATE_CORE_ROOT_INVALID', '核心目录必须是规范化的真实目录')
  }
  for (const directory of [root, ...[...CORE_ROOTS].map(name => path.join(root, name))]) {
    const current = await fs.promises.lstat(directory).catch(() => null)
    if (!current) continue
    if (!current.isDirectory() || current.isSymbolicLink()) fail(409, 'UPDATE_CORE_ROOT_INVALID', '核心管理目录不得是符号链接')
    const probe = path.join(directory, `.update-write-probe-${process.pid}-${randomUUID()}`)
    try {
      const handle = await fs.promises.open(probe, 'wx', 0o600)
      await handle.close()
    } catch {
      fail(409, 'UPDATE_READONLY_DEPLOYMENT', '当前核心目录不可写；容器/read_only 部署必须使用宿主更新器')
    } finally {
      await fs.promises.rm(probe, { force: true }).catch(() => {})
    }
  }
  return true
}

export async function assertCoreUpdateCapability(config, {
  coreRoot = config.updateCoreRoot,
  updaterPath = config.updateUpdaterPath,
  requireUpdater = true,
} = {}) {
  const mode = config.updateInstallMode || 'source'
  if (mode === 'container') {
    if (config.updateHostRequestDir) {
      if (!path.isAbsolute(config.updateHostRequestDir)) fail(409, 'UPDATE_HOST_CONFIG_INVALID', '宿主更新请求目录必须是绝对路径')
      if (path.resolve(config.updateHostRequestDir) !== path.resolve(config.updateStateDir)) {
        fail(409, 'UPDATE_HOST_CONFIG_INVALID', '宿主更新请求目录必须与 UPDATE_STATE_DIR 共享同一持久卷目录')
      }
      return { installMode: mode, databaseBackup: false, hostOrchestration: true }
    }
    fail(409, 'UPDATE_HOST_REQUIRED', '当前为容器/read_only 部署；一键自更新已阻止，请使用宿主更新器或已验证的编排更新')
  }
  if (!['source', 'systemd'].includes(mode)) fail(409, 'UPDATE_INSTALL_MODE_INVALID', '核心更新安装形态无效')
  if (requireUpdater) {
    const stat = await fs.promises.lstat(updaterPath).catch(() => null)
    if (!stat?.isFile() || stat.isSymbolicLink()) fail(409, 'UPDATE_UPDATER_MISSING', '核心更新执行器不存在或不是普通文件')
  }
  if (mode === 'systemd' && (!(config.updateRestartCommand || []).length || !(config.updateStopCommand || []).length)) {
    fail(409, 'UPDATE_RESTART_COMMAND_REQUIRED', 'systemd 更新必须配置受信启动/停止命令 JSON')
  }
  for (const command of [config.updateRestartCommand, config.updateStopCommand]) {
    if (command?.length) await fs.promises.access(command[0], fs.constants.X_OK).catch(() => {
      fail(409, 'UPDATE_RESTART_COMMAND_INVALID', '核心更新启停命令不可执行')
    })
  }
  if (config.dbPath && config.dbPath !== ':memory:') {
    const stat = await fs.promises.lstat(config.dbPath).catch(() => null)
    if (stat && (!stat.isFile() || stat.isSymbolicLink())) fail(409, 'UPDATE_DATABASE_INVALID', '控制面数据库必须是可备份的普通文件')
  }
  await assertCoreWritable(coreRoot)
  return { installMode: mode, databaseBackup: Boolean(config.dbPath && config.dbPath !== ':memory:') }
}

export async function writeJsonAtomic(file, value) {
  await ensurePrivateDirectory(path.dirname(file))
  const temporary = `${file}.${process.pid}.${randomUUID()}.tmp`
  let handle
  try {
    handle = await fs.promises.open(temporary, 'wx', 0o600)
    await handle.writeFile(`${JSON.stringify(value, null, 2)}\n`, 'utf8')
    await handle.sync()
    await handle.close()
    handle = undefined
    await fs.promises.rename(temporary, file)
  } finally {
    await handle?.close().catch(() => {})
    await fs.promises.unlink(temporary).catch(() => {})
  }
}

function readJsonSafe(file) {
  try {
    const stat = fs.lstatSync(file)
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 1024 * 1024) return null
    return JSON.parse(fs.readFileSync(file, 'utf8'))
  } catch { return null }
}

function normalizeApiError(error, fallbackCode = 'UPDATE_REQUEST_FAILED') {
  if (error instanceof ApiError) return error
  if (error?.name === 'TimeoutError' || error?.name === 'AbortError') return new ApiError(504, 'UPDATE_TIMEOUT', '更新源请求超时')
  return new ApiError(502, fallbackCode, '更新源请求失败')
}

async function responseBuffer(response, maxBytes) {
  const length = Number(response.headers.get('content-length') || 0)
  if (Number.isFinite(length) && length > maxBytes) fail(502, 'UPDATE_FEED_TOO_LARGE', '更新源响应超过大小限制')
  if (!response.body) fail(502, 'UPDATE_EMPTY_RESPONSE', '更新源响应为空')
  const chunks = []
  let size = 0
  for await (const chunk of response.body) {
    size += chunk.length
    if (size > maxBytes) {
      await response.body.cancel().catch(() => {})
      fail(502, 'UPDATE_FEED_TOO_LARGE', '更新源响应超过大小限制')
    }
    chunks.push(Buffer.from(chunk))
  }
  return Buffer.concat(chunks, size)
}

async function fetchAllowed(startUrl, options, fetchImpl, timeoutMs) {
  let url = validateRemoteUrl(startUrl, options)
  for (let redirects = 0; redirects <= 3; redirects += 1) {
    let response
    try {
      response = await fetchImpl(url, {
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
        headers: { accept: options.feed ? 'application/json' : 'application/gzip, application/octet-stream', 'user-agent': 'l2-backup-updater/1' },
      })
    } catch (error) { throw normalizeApiError(error) }
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get('location')
      await response.body?.cancel().catch(() => {})
      if (!location || redirects === 3) fail(502, 'UPDATE_REDIRECT_BLOCKED', '更新源重定向过多或缺少 Location')
      url = validateRemoteUrl(new URL(location, url).href, options)
      continue
    }
    if (response.status < 200 || response.status >= 300) {
      await response.body?.cancel().catch(() => {})
      fail(502, 'UPDATE_HTTP_ERROR', `更新源返回 HTTP ${response.status}`)
    }
    return { response, url }
  }
  fail(502, 'UPDATE_REDIRECT_BLOCKED', '更新源重定向被拒绝')
}

// Public repositories carry signed packages as base64 text files (`*.b64`) so
// that the boundary scanner never has to accept a non-UTF8 git object. A
// release is transferred as base64 when its URL ends in .b64 or the response is
// announced as text/plain; the decoded bytes (not the encoded text) are what
// gets hashed and validated afterwards.
function isBase64Transfer(release, response) {
  let pathname = ''
  try { pathname = new URL(release.url).pathname } catch { pathname = String(release.url || '') }
  if (pathname.toLowerCase().endsWith('.b64')) return true
  return String(response.headers.get('content-type') || '').toLowerCase().startsWith('text/plain')
}

function decodeBase64Package(text) {
  const cleaned = text.replace(/[\s]+/g, '')
  if (!cleaned) fail(502, 'UPDATE_PACKAGE_INVALID', '核心更新包 base64 内容为空')
  if (!/^[A-Za-z0-9+/=]*$/.test(cleaned)) fail(502, 'UPDATE_PACKAGE_INVALID', '核心更新包 base64 字符无效')
  if (cleaned.length % 4 === 1) fail(502, 'UPDATE_PACKAGE_INVALID', '核心更新包 base64 长度无效')
  const padded = cleaned.length % 4 === 0 ? cleaned : `${cleaned}${'='.repeat(4 - (cleaned.length % 4))}`
  if (!/^[A-Za-z0-9+/]*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(padded)) {
    fail(502, 'UPDATE_PACKAGE_INVALID', '核心更新包 base64 填充无效')
  }
  const decoded = Buffer.from(padded, 'base64')
  if (!decoded.length) fail(502, 'UPDATE_PACKAGE_INVALID', '核心更新包 base64 解码为空')
  // Buffer.from silently drops invalid characters, so re-encode and compare.
  if (decoded.toString('base64').replace(/=+$/, '') !== padded.replace(/=+$/, '')) {
    fail(502, 'UPDATE_PACKAGE_INVALID', '核心更新包 base64 解码结果不一致')
  }
  return decoded
}

async function downloadBase64Package(response, file, release, maxBytes) {
  const chunks = []
  let encodedSize = 0
  for await (const chunk of response.body) {
    encodedSize += chunk.length
    if (encodedSize > maxBytes) {
      await response.body.cancel().catch(() => {})
      fail(502, 'UPDATE_PACKAGE_TOO_LARGE', '核心更新包 base64 文本超过大小限制')
    }
    chunks.push(Buffer.from(chunk))
  }
  const decoded = decodeBase64Package(Buffer.concat(chunks, encodedSize).toString('utf8'))
  if (decoded.length > maxBytes) fail(502, 'UPDATE_PACKAGE_TOO_LARGE', '核心更新包解码后超过大小限制')
  const digest = createHash('sha256').update(decoded).digest('hex')
  let handle
  try {
    handle = await fs.promises.open(file, 'wx', 0o600)
    await handle.write(decoded)
    await handle.sync()
  } finally {
    await handle?.close()
  }
  if (digest !== release.sha256) fail(502, 'UPDATE_HASH_MISMATCH', '核心更新包 SHA-256 不匹配')
  return decoded.length
}

async function downloadPackage(release, file, options, fetchImpl, timeoutMs, maxBytes) {
  const { response } = await fetchAllowed(release.url, options, fetchImpl, timeoutMs)
  const announced = Number(response.headers.get('content-length') || 0)
  if (Number.isFinite(announced) && announced > maxBytes) {
    await response.body?.cancel().catch(() => {})
    fail(502, 'UPDATE_PACKAGE_TOO_LARGE', '核心更新包超过大小限制')
  }
  if (!response.body) fail(502, 'UPDATE_PACKAGE_EMPTY', '核心更新包为空')
  if (isBase64Transfer(release, response)) return downloadBase64Package(response, file, release, maxBytes)
  const hash = createHash('sha256')
  let size = 0
  let handle
  try {
    handle = await fs.promises.open(file, 'wx', 0o600)
    for await (const chunk of response.body) {
      size += chunk.length
      if (size > maxBytes) {
        await response.body.cancel().catch(() => {})
        fail(502, 'UPDATE_PACKAGE_TOO_LARGE', '核心更新包超过大小限制')
      }
      const buffer = Buffer.from(chunk)
      hash.update(buffer)
      await handle.write(buffer)
    }
    await handle.sync()
  } finally {
    await handle?.close()
  }
  if (!size) fail(502, 'UPDATE_PACKAGE_EMPTY', '核心更新包为空')
  if (hash.digest('hex') !== release.sha256) fail(502, 'UPDATE_HASH_MISMATCH', '核心更新包 SHA-256 不匹配')
  return size
}

function tarString(block, start, length) {
  const bytes = block.subarray(start, start + length)
  const nul = bytes.indexOf(0)
  try { return utf8.decode(bytes.subarray(0, nul < 0 ? length : nul)) } catch {
    fail(502, 'UPDATE_PACKAGE_INVALID', '核心更新包包含无效 UTF-8 路径')
  }
}

function tarOctal(block, start, length) {
  const text = tarString(block, start, length).trim().replace(/^0+(?=\d)/, '')
  if (!text) return 0
  if (!/^[0-7]+$/.test(text)) fail(502, 'UPDATE_PACKAGE_INVALID', '核心更新包 tar 数值字段无效')
  const value = Number.parseInt(text, 8)
  if (!Number.isSafeInteger(value)) fail(502, 'UPDATE_PACKAGE_TOO_LARGE', '核心更新包条目过大')
  return value
}

function normalizeTarPath(name) {
  let normalized = name.replace(/^\.\//, '')
  if (!normalized || normalized === '.') return ''
  if (normalized.includes('\\') || normalized.includes('\0') || normalized.startsWith('/')) {
    fail(502, 'UPDATE_PACKAGE_PATH_BLOCKED', '核心更新包包含不安全路径')
  }
  const segments = normalized.split('/')
  if (segments.some(segment => !segment || segment === '.' || segment === '..' || /[\u0000-\u001f\u007f]/.test(segment))) {
    fail(502, 'UPDATE_PACKAGE_PATH_BLOCKED', '核心更新包包含不安全路径')
  }
  normalized = segments.join('/')
  if (Buffer.byteLength(normalized) > 1024) fail(502, 'UPDATE_PACKAGE_PATH_BLOCKED', '核心更新包路径过长')
  return normalized
}

export function assertCorePath(relativePath) {
  const normalized = normalizeTarPath(relativePath)
  if (!normalized) fail(502, 'CORE_PATH_BLOCKED', '核心更新文件路径为空')
  const segments = normalized.split('/')
  const lowered = segments.map(segment => segment.toLowerCase())
  const lowerPath = lowered.join('/')
  const persistent = [
    'data', 'plugins', 'plugin-archives',
    'server/data', 'server/plugins', 'server/plugin-archives',
    'agent/data', 'agent/plugins', 'agent/plugin-archives',
  ].some(root => lowerPath === root || lowerPath.startsWith(`${root}/`))
  if (persistent
    || lowered.some(segment => ['node_modules', '.git'].includes(segment))
    || lowered.some(segment => segment === '.env' || segment.startsWith('.env.'))) {
    fail(502, 'CORE_PATH_BLOCKED', '核心更新不得修改独立 data/plugins/plugin-archives 持久目录、依赖目录或环境文件')
  }
  if (!(ROOT_PACKAGE_FILES.has(normalized) || CORE_ROOTS.has(segments[0]))) {
    fail(502, 'CORE_PATH_BLOCKED', '核心更新只允许 server/agent/public/scripts 与根 package 文件')
  }
  return normalized
}

export function parseTarGzPackage(compressed, { maxUnpackedBytes = CORE_UPDATE_DEFAULTS.maxUnpackedBytes, maxFiles = CORE_UPDATE_DEFAULTS.maxFiles } = {}) {
  let unpacked
  try { unpacked = gunzipSync(compressed, { maxOutputLength: maxUnpackedBytes }) } catch {
    fail(502, 'UPDATE_PACKAGE_TOO_LARGE', '核心更新包不是有效 gzip 或解压后超过限制')
  }
  if (unpacked.length % 512) fail(502, 'UPDATE_PACKAGE_INVALID', '核心更新包 tar 长度无效')
  const files = new Map()
  const directories = new Set()
  let totalBytes = 0
  for (let offset = 0; offset < unpacked.length;) {
    const header = unpacked.subarray(offset, offset + 512)
    offset += 512
    if (header.every(byte => byte === 0)) {
      if (unpacked.subarray(offset).some(byte => byte !== 0)) fail(502, 'UPDATE_PACKAGE_INVALID', '核心更新包 tar 结束块后存在数据')
      break
    }
    const expectedChecksum = tarOctal(header, 148, 8)
    let actualChecksum = 0
    for (let index = 0; index < 512; index += 1) actualChecksum += index >= 148 && index < 156 ? 32 : header[index]
    if (expectedChecksum !== actualChecksum) fail(502, 'UPDATE_PACKAGE_INVALID', '核心更新包 tar 校验和无效')
    const name = tarString(header, 0, 100)
    const prefix = tarString(header, 345, 155)
    const relativePath = normalizeTarPath(prefix ? `${prefix}/${name}` : name)
    const size = tarOctal(header, 124, 12)
    const type = tarString(header, 156, 1) || '0'
    if (!['0', '5'].includes(type)) fail(502, 'UPDATE_PACKAGE_INVALID', '核心更新包只允许普通文件和目录，不允许链接或扩展头')
    if (offset + size > unpacked.length) fail(502, 'UPDATE_PACKAGE_INVALID', '核心更新包条目被截断')
    if (!relativePath) {
      if (type !== '5' || size) fail(502, 'UPDATE_PACKAGE_INVALID', '核心更新包根条目无效')
    } else if (type === '5') {
      if (size || directories.has(relativePath) || files.has(relativePath)) fail(502, 'UPDATE_PACKAGE_INVALID', '核心更新包目录条目无效或重复')
      directories.add(relativePath)
    } else {
      if (files.has(relativePath) || directories.has(relativePath)) fail(502, 'UPDATE_PACKAGE_INVALID', '核心更新包文件条目重复')
      totalBytes += size
      if (files.size >= maxFiles || totalBytes > maxUnpackedBytes) fail(502, 'UPDATE_PACKAGE_TOO_LARGE', '核心更新包文件数或总大小超过限制')
      files.set(relativePath, {
        data: Buffer.from(unpacked.subarray(offset, offset + size)),
        mode: tarOctal(header, 100, 8) & 0o777,
      })
    }
    offset += Math.ceil(size / 512) * 512
  }
  return files
}

export function inspectCorePackage(compressed, { release, publicKey, limits = {} } = {}) {
  const files = parseTarGzPackage(compressed, limits)
  const manifestEntry = files.get(UPDATE_MANIFEST)
  files.delete(UPDATE_MANIFEST)
  if (!manifestEntry || manifestEntry.data.length > 256 * 1024) fail(502, 'UPDATE_MANIFEST_INVALID', '核心更新包缺少有大小限制的 update-manifest.json')
  let manifest
  try { manifest = JSON.parse(manifestEntry.data.toString('utf8')) } catch { fail(502, 'UPDATE_MANIFEST_INVALID', '核心更新 manifest 不是有效 JSON') }
  if (!isRecord(manifest) || manifest.app !== release?.app || manifest.version !== release?.version || manifest.arch !== release?.arch
    || !isRecord(manifest.files)
    || (release?.pluginApiVersion !== undefined
      && (manifest.pluginApiVersion ?? CORE_PLUGIN_API_VERSION) !== release.pluginApiVersion)
    || (manifest.pluginApiVersion !== undefined && (!Number.isSafeInteger(manifest.pluginApiVersion)
      || manifest.pluginApiVersion < 1 || manifest.pluginApiVersion > 1000))) {
    fail(502, 'UPDATE_MANIFEST_MISMATCH', '核心更新 manifest 的 app/version/arch/files 不匹配')
  }
  const manifestPaths = Object.keys(manifest.files)
  if (manifestPaths.length !== files.size || manifestPaths.length > (limits.maxFiles || CORE_UPDATE_DEFAULTS.maxFiles)) {
    fail(502, 'UPDATE_MANIFEST_MISMATCH', '核心更新 manifest 文件清单与包内容不一致')
  }
  for (const [relativePath, entry] of files) {
    const safePath = assertCorePath(relativePath)
    if (safePath !== relativePath || !HEX_SHA256.test(String(manifest.files[relativePath] || ''))) {
      fail(502, 'UPDATE_MANIFEST_MISMATCH', '核心更新 manifest 包含无效路径或摘要')
    }
    const actual = createHash('sha256').update(entry.data).digest('hex')
    if (actual !== manifest.files[relativePath]) fail(502, 'UPDATE_HASH_MISMATCH', `核心文件 SHA-256 不匹配: ${safePath}`)
  }
  const rootPackage = files.get('package.json')
  if (!rootPackage) fail(502, 'UPDATE_PACKAGE_INVALID', '核心更新包必须包含根 package.json')
  try {
    const parsed = JSON.parse(rootPackage.data.toString('utf8'))
    if (parsed.version !== release.version) fail(502, 'UPDATE_MANIFEST_MISMATCH', '根 package.json version 必须等于目标版本')
  } catch (error) {
    if (error instanceof ApiError) throw error
    fail(502, 'UPDATE_PACKAGE_INVALID', '核心更新包根 package.json 无效')
  }
  const feedVerified = release.signatureVerified === true
  let packageVerified = false
  if (manifest.signature !== undefined && manifest.signature !== null && manifest.signature !== '') {
    verifySignedPayload(manifestPayload(manifest), manifest.signature, publicKey)
    packageVerified = true
  }
  if (!feedVerified && !packageVerified) fail(502, 'UPDATE_SIGNATURE_REQUIRED', '更新源或包 manifest 必须具有有效 Ed25519 签名')
  return {
    files,
    manifest,
    signatureSource: feedVerified ? 'feed' : 'package',
    preserved: { data: true, plugins: true },
  }
}

export function corePluginCompatibility(config, targetVersion, targetApiVersion = CORE_PLUGIN_API_VERSION) {
  let installed
  try { installed = installedPluginCompatibility(config) } catch (cause) {
    if (cause instanceof ApiError) throw cause
    fail(409, 'PLUGIN_COMPATIBILITY_CHECK_FAILED', '已安装插件状态无法完整校验，核心更新未执行')
  }
  const items = installed.map(plugin => {
    const checked = pluginCompatibility({ apiVersion: plugin.apiVersion, compatibility: plugin.compatibility }, {
      coreVersion: targetVersion, providerApiVersion: targetApiVersion,
    })
    return {
      id: plugin.id,
      version: plugin.version,
      enabled: plugin.enabled,
      runtimeEnabled: plugin.runtimeEnabled,
      compatible: checked.compatible,
      reasons: checked.reasons,
    }
  })
  return { compatible: items.every(item => item.compatible), targetVersion, targetApiVersion, items }
}

export function assertCorePluginCompatibility(config, targetVersion, targetApiVersion = CORE_PLUGIN_API_VERSION) {
  const checked = corePluginCompatibility(config, targetVersion, targetApiVersion)
  if (!checked.compatible) {
    const blocked = checked.items.filter(item => !item.compatible)
    throw new ApiError(409, 'PLUGIN_INCOMPATIBLE',
      `目标核心与已安装插件不兼容：${blocked.map(item => `${item.id} ${item.version}（${item.reasons.map(reason => reason.message).join('；')}）`).join('，')}`,
      { plugins: blocked })
  }
  return checked
}

function defaultStatus(currentVersion) {
  return {
    id: null,
    state: 'IDLE',
    status: 'IDLE',
    currentVersion,
    targetVersion: null,
    startedAt: null,
    updatedAt: null,
    completedAt: null,
    downloadedBytes: 0,
    error: null,
    rollback: { attempted: false, succeeded: false },
    preserved: { data: true, plugins: true },
  }
}

function normalizeStatus(value, currentVersion) {
  const fallback = defaultStatus(currentVersion)
  if (!isRecord(value) || typeof value.state !== 'string') return fallback
  const states = new Set(['IDLE', ...ACTIVE_UPDATE_STATES, 'SUCCEEDED', 'FAILED', 'ROLLED_BACK'])
  if (!states.has(value.state)) return fallback
  return {
    ...fallback,
    id: typeof value.id === 'string' ? value.id : null,
    state: value.state,
    status: value.state,
    targetVersion: typeof value.targetVersion === 'string' ? value.targetVersion : null,
    startedAt: typeof value.startedAt === 'string' ? value.startedAt : null,
    updatedAt: typeof value.updatedAt === 'string' ? value.updatedAt : null,
    completedAt: typeof value.completedAt === 'string' ? value.completedAt : null,
    downloadedBytes: Number.isSafeInteger(value.downloadedBytes) && value.downloadedBytes >= 0 ? value.downloadedBytes : 0,
    error: isRecord(value.error) ? {
      code: String(value.error.code || 'UPDATE_FAILED').slice(0, 100),
      message: String(value.error.message || '核心更新失败').slice(0, 500),
    } : null,
    rollback: {
      attempted: value.rollback?.attempted === true,
      succeeded: value.rollback?.succeeded === true,
    },
    preserved: { data: true, plugins: true },
  }
}

function defaultCheck(currentVersion, feedUrl, githubUrl, configured, giteeUrl = '') {
  return {
    currentVersion,
    latest: null,
    updateAvailable: false,
    feedUrl,
    githubUrl,
    giteeUrl,
    reason: configured ? 'NOT_CHECKED' : 'NOT_CONFIGURED',
    checkedAt: null,
    canApply: false,
    pluginCompatibility: null,
  }
}

export function createUpdateService(config, adapters = {}) {
  const coreRoot = path.resolve(config.updateCoreRoot || DEFAULT_CORE_ROOT)
  const workDir = path.resolve(config.updateStateDir || path.join(path.dirname(config.dbPath || path.join(serverRoot, 'data', 'control.db')), 'updates'))
  const updaterPath = path.resolve(config.updateUpdaterPath || path.join(coreRoot, 'scripts', 'apply-core-update.mjs'))
  const feedUrl = String(config.updateFeedUrl || '')
  const githubUrl = String(config.updateGithubUrl || '')
  const giteeUrl = String(config.updateGiteeUrl || '')
  const trustedOrigins = Array.isArray(config.updateTrustedOrigins) ? config.updateTrustedOrigins : []
  const trustedFeeds = Array.isArray(config.updateTrustedFeeds) ? config.updateTrustedFeeds : []
  const publicKeyText = String(config.updatePublicKey || '')
  const publicKey = publicKeyText ? parseUpdatePublicKey(publicKeyText) : null
  const currentVersion = readCurrentVersion(coreRoot)
  const currentArch = config.updateArch || currentNodeArch()
  const fetchImpl = adapters.fetch || globalThis.fetch
  const now = adapters.now || (() => new Date().toISOString())
  const limits = {
    maxFeedBytes: config.updateMaxFeedBytes || CORE_UPDATE_DEFAULTS.maxFeedBytes,
    maxPackageBytes: config.updateMaxPackageBytes || CORE_UPDATE_DEFAULTS.maxPackageBytes,
    maxUnpackedBytes: config.updateMaxUnpackedBytes || CORE_UPDATE_DEFAULTS.maxUnpackedBytes,
    maxFiles: config.updateMaxFiles || CORE_UPDATE_DEFAULTS.maxFiles,
  }
  const timeoutMs = config.updateTimeoutMs || CORE_UPDATE_DEFAULTS.timeoutMs
  const checkFile = path.join(workDir, 'check.json')
  const statusFile = path.join(workDir, 'status.json')
  let applyActive = false

  function configured() {
    return Boolean(feedUrl && publicKey)
  }

  function getUpdates() {
    const fallback = defaultCheck(currentVersion, feedUrl, githubUrl, configured(), giteeUrl)
    const cached = readJsonSafe(checkFile)
    if (!cached) return fallback
    if (!isRecord(cached)) return { ...fallback, reason: 'STATE_INVALID' }
    let latest = null
    if (isRecord(cached.latest) && cached.latest.app === UPDATE_APP && typeof cached.latest.version === 'string') {
      latest = publicRelease(cached.latest)
    }
    let updateAvailable = false
    let reason = typeof cached.reason === 'string' ? cached.reason : 'NOT_CHECKED'
    if (latest) {
      try {
        updateAvailable = archCompatible(latest.arch, currentArch) && compareVersions(latest.version, currentVersion) > 0 && reason !== 'CHECK_FAILED'
        if (!updateAvailable && !['CHECK_FAILED', 'PACKAGE_SIGNATURE_REQUIRED'].includes(reason)) {
          reason = archCompatible(latest.arch, currentArch) ? (compareVersions(latest.version, currentVersion) === 0 ? 'CURRENT_VERSION' : 'NO_NEWER_VERSION') : 'NO_COMPATIBLE_RELEASE'
        }
      } catch {
        latest = null
        reason = 'STATE_INVALID'
      }
    }
    return {
      ...fallback,
      latest,
      updateAvailable,
      reason,
      checkedAt: typeof cached.checkedAt === 'string' ? cached.checkedAt : null,
      canApply: updateAvailable && (config.updateInstallMode !== 'container' || Boolean(config.updateHostRequestDir)) && cached.pluginCompatibility?.compatible !== false && configured() && !applyActive && !ACTIVE_UPDATE_STATES.includes(status().state),
      pluginCompatibility: isRecord(cached.pluginCompatibility) ? cached.pluginCompatibility : null,
    }
  }

  function status() {
    return normalizeStatus(readJsonSafe(statusFile), currentVersion)
  }

  async function saveStatus(value) {
    await writeJsonAtomic(statusFile, normalizeStatus(value, currentVersion))
  }

  async function saveCheck(value) {
    await writeJsonAtomic(checkFile, value)
  }

  async function fetchCheck() {
    if (!configured()) return { response: getUpdates(), releases: [] }
    validateRemoteUrl(feedUrl, { feed: true, trustedOrigins, trustedFeeds })
    const { response } = await fetchAllowed(feedUrl, { feed: true, trustedOrigins, trustedFeeds }, fetchImpl, timeoutMs)
    const bytes = await responseBuffer(response, limits.maxFeedBytes)
    let document
    try { document = JSON.parse(bytes.toString('utf8')) } catch { fail(502, 'UPDATE_FEED_INVALID', '更新源不是有效 JSON') }
    const releases = extractReleases(document).map(item => validateRelease(item, {
      publicKey, currentArch, trustedOrigins, trustedFeeds,
    }))
    const compatible = releases.filter(item => item.compatible).sort((a, b) => compareVersions(b.version, a.version))
    const latest = compatible[0] || null
    const updateAvailable = Boolean(latest && compareVersions(latest.version, currentVersion) > 0)
    const pluginState = latest && updateAvailable
      ? corePluginCompatibility(config, latest.version, latest.pluginApiVersion ?? CORE_PLUGIN_API_VERSION)
      : null
    let reason = 'NO_COMPATIBLE_RELEASE'
    if (latest) {
      const comparison = compareVersions(latest.version, currentVersion)
      reason = comparison === 0 ? 'CURRENT_VERSION' : comparison < 0 ? 'NO_NEWER_VERSION'
        : config.updateInstallMode === 'container' && !config.updateHostRequestDir ? 'UPDATE_HOST_REQUIRED'
          : pluginState?.compatible === false ? 'PLUGIN_INCOMPATIBLE'
          : latest.signatureVerified ? 'UPDATE_AVAILABLE' : 'PACKAGE_SIGNATURE_REQUIRED'
    }
    const result = {
      currentVersion,
      latest: latest ? publicRelease(latest) : null,
      updateAvailable,
      feedUrl,
      githubUrl,
      giteeUrl,
      reason,
      checkedAt: safeNow(now),
      canApply: updateAvailable && (config.updateInstallMode !== 'container' || Boolean(config.updateHostRequestDir)) && pluginState?.compatible !== false,
      pluginCompatibility: pluginState,
    }
    return { response: result, releases }
  }

  async function check({ fromApply = false } = {}) {
    if (!fromApply && (applyActive || ACTIVE_UPDATE_STATES.includes(status().state))) fail(409, 'UPDATE_IN_PROGRESS', '已有核心更新正在执行')
    try {
      const result = await fetchCheck()
      if (configured()) await saveCheck(result.response)
      return result.response
    } catch (error) {
      const normalized = normalizeApiError(error, 'UPDATE_CHECK_FAILED')
      if (configured()) {
        const previous = getUpdates()
        await saveCheck({
          ...previous,
          updateAvailable: false,
          canApply: false,
          reason: 'CHECK_FAILED',
          checkedAt: safeNow(now),
        })
      }
      throw normalized
    }
  }

  async function defaultSpawn({ requestPath, request }) {
    if (request.format === 'l2-backup-container-update/1') return { pid: null }
    const child = spawn(process.execPath, [updaterPath, '--request', requestPath], {
      cwd: coreRoot,
      detached: true,
      stdio: 'ignore',
      env: {
        PATH: process.env.PATH || '/usr/local/bin:/usr/bin:/bin',
        LANG: 'C.UTF-8',
        UPDATE_PUBLIC_KEY: publicKeyText,
      },
    })
    await new Promise((resolve, reject) => {
      child.once('spawn', resolve)
      child.once('error', reject)
    })
    child.unref()
    return { pid: child.pid }
  }

  async function apply(body) {
    if (applyActive || ACTIVE_UPDATE_STATES.includes(status().state)) fail(409, 'UPDATE_IN_PROGRESS', '已有核心更新正在执行')
    if (!configured()) fail(503, 'UPDATE_NOT_CONFIGURED', '未配置受信更新源和 Ed25519 公钥')
    if (!isRecord(body) || typeof body.version !== 'string' || body.version.length > 128) fail(400, 'UPDATE_VERSION_INVALID', '必须提供目标 version')
    applyActive = true
    const id = randomUUID()
    const startedAt = safeNow(now)
    let stageDirectory = ''
    let handedOff = false
    const base = {
      ...defaultStatus(currentVersion),
      id,
      targetVersion: body.version,
      startedAt,
      updatedAt: startedAt,
    }
    try {
      await saveStatus({ ...base, state: 'CHECKING' })
      const { releases } = await fetchCheck()
      const release = releases.find(item => item.version === body.version && item.compatible)
      if (!release) fail(409, 'UPDATE_VERSION_NOT_FOUND', '目标版本不在当前受信兼容更新源内')
      if (compareVersions(release.version, currentVersion) <= 0) fail(409, 'UPDATE_NOT_NEWER', '核心更新目标版本必须高于当前版本')
      await assertCoreUpdateCapability(config, {
        coreRoot, updaterPath, requireUpdater: !adapters.spawnUpdater,
      })

      stageDirectory = path.join(workDir, 'staging', id)
      await ensurePrivateDirectory(stageDirectory)
      const archivePath = path.join(stageDirectory, 'package.tar.gz')
      await saveStatus({ ...base, state: 'DOWNLOADING', updatedAt: safeNow(now) })
      const downloadedBytes = await downloadPackage(release, archivePath, { trustedOrigins, trustedFeeds }, fetchImpl, timeoutMs, limits.maxPackageBytes)
      await saveStatus({ ...base, state: 'VERIFYING', downloadedBytes, updatedAt: safeNow(now) })
      const compressed = fs.readFileSync(archivePath)
      if (compressed.length > limits.maxPackageBytes) fail(502, 'UPDATE_PACKAGE_TOO_LARGE', '核心更新包超过大小限制')
      const inspected = inspectCorePackage(compressed, { release, publicKey, limits })
      release.signatureVerified = true
      release.signatureSource = inspected.signatureSource
      const compatiblePlugins = assertCorePluginCompatibility(
        config, release.version, inspected.manifest.pluginApiVersion ?? CORE_PLUGIN_API_VERSION,
      )
      const checked = stagedCheck(release, compatiblePlugins)
      await saveCheck(checked)
      await saveStatus({ ...base, state: 'STAGED', downloadedBytes, updatedAt: safeNow(now) })

      const healthUrl = String(config.updateHealthUrl || (Number(config.port) > 0 ? `http://127.0.0.1:${config.port}/health/ready` : ''))
      if (!healthUrl) fail(503, 'UPDATE_HEALTH_URL_REQUIRED', '核心更新需要明确的本地 health URL')
      const requestPath = path.join(stageDirectory, 'request.json')
      const request = {
        format: config.updateInstallMode === 'container' ? 'l2-backup-container-update/1' : 'l2-backup-core-update/1',
        id,
        coreRoot,
        workDir,
        archivePath,
        statusPath: statusFile,
        release: publicRelease(release),
        previousVersion: currentVersion,
        currentArch,
        healthUrl,
        healthTimeoutMs: config.updateHealthTimeoutMs || CORE_UPDATE_DEFAULTS.healthTimeoutMs,
        healthIntervalMs: config.updateHealthIntervalMs || CORE_UPDATE_DEFAULTS.healthIntervalMs,
        serverPid: process.pid,
        installMode: config.updateInstallMode || 'source',
        restartCommand: config.updateRestartCommand || [],
        stopCommand: config.updateStopCommand || [],
        databasePath: config.dbPath && config.dbPath !== ':memory:' && fs.existsSync(config.dbPath) ? config.dbPath : '',
        pluginDir: config.pluginDir,
        pluginArchiveDir: config.pluginArchiveDir,
        pluginTrustedPublicKeys: config.pluginTrustedPublicKeys || '',
        pluginTrustedKeysPath: config.pluginTrustedKeysPath || '',
        pluginCompatibility: compatiblePlugins,
        limits,
      }
      await writeJsonAtomic(requestPath, request)
      await saveStatus({ ...base, state: 'APPLYING', downloadedBytes, updatedAt: safeNow(now) })
      const spawnUpdater = adapters.spawnUpdater || defaultSpawn
      const child = await spawnUpdater({ requestPath, request, updaterPath })
      handedOff = true
      return {
        ...status(),
        accepted: true,
        updaterPid: Number.isInteger(child?.pid) ? child.pid : null,
      }
    } catch (error) {
      const normalized = normalizeApiError(error, 'UPDATE_APPLY_FAILED')
      if (!handedOff) {
        await saveStatus({
          ...base,
          state: 'FAILED',
          updatedAt: safeNow(now),
          completedAt: safeNow(now),
          error: { code: normalized.code, message: normalized.message },
        }).catch(() => {})
      }
      throw normalized
    } finally {
      applyActive = false
      if (!handedOff && stageDirectory) await fs.promises.rm(stageDirectory, { recursive: true, force: true }).catch(() => {})
    }
  }

  function stagedCheck(release, compatiblePlugins = null) {
    const previous = getUpdates()
    return {
      ...previous,
      latest: publicRelease(release),
      updateAvailable: compareVersions(release.version, currentVersion) > 0,
      reason: 'UPDATE_AVAILABLE',
      checkedAt: safeNow(now),
      canApply: false,
      pluginCompatibility: compatiblePlugins || previous.pluginCompatibility,
    }
  }

  return {
    check,
    apply,
    getUpdates,
    status,
    currentVersion: () => currentVersion,
    paths: { coreRoot, workDir, updaterPath, checkFile, statusFile },
  }
}
