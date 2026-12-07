import fs from 'node:fs'
import path from 'node:path'
import { createHash, createPublicKey, randomUUID, verify } from 'node:crypto'
import { inflateRawSync } from 'node:zlib'
import { ApiError } from '../lib/errors.js'
import { canonicalize } from '../lib/json.js'
import { nowIso, transaction } from '../db.js'
import { audit, requireAdmin } from '../policy.js'
import {
  CORE_PLUGIN_API_VERSION, pluginCompatibility, validatePluginCompatibility,
} from './plugin-compatibility.js'
import { archiveOriginalPluginZip, removeArchivedPluginZip } from './plugin-distribution.js'
import { acquirePluginWriteLock } from './plugin-write-lock.js'

export const MAX_PLUGIN_ZIP_BYTES = 32 * 1024 * 1024
export const MAX_PLUGIN_INSTALL_BODY_BYTES = 4 * Math.ceil(MAX_PLUGIN_ZIP_BYTES / 3) + 256 * 1024
const MAX_PLUGIN_UNCOMPRESSED_BYTES = 128 * 1024 * 1024
const MAX_PLUGIN_ENTRY_BYTES = 64 * 1024 * 1024
const MAX_PLUGIN_FILES = 1024
const MAX_MANIFEST_BYTES = 1024 * 1024
const MAX_SIGNATURE_BYTES = 16 * 1024
const MAX_TRUSTED_KEYS_BYTES = 1024 * 1024
const SAFE_ID = /^[a-z][a-z0-9-]{0,63}$/
const SAFE_VERSION = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const SAFE_KEY_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f-\u009f]/
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/
const UTF8 = new TextDecoder('utf-8', { fatal: true })
const EOCD_SIGNATURE = 0x06054b50
const CENTRAL_SIGNATURE = 0x02014b50
const LOCAL_SIGNATURE = 0x04034b50

function error(status, code, message) {
  return new ApiError(status, code, message)
}

function invalidZip() {
  return error(400, 'PLUGIN_ZIP_INVALID', '插件 ZIP 格式无效')
}

function unsafeZip() {
  return error(400, 'PLUGIN_ZIP_UNSAFE', '插件 ZIP 包含不安全路径、链接或文件类型')
}

function invalidManifest() {
  return error(400, 'PLUGIN_MANIFEST_INVALID', '插件 manifest.json 不符合存储插件契约')
}

function invalidSignature() {
  return error(403, 'PLUGIN_SIGNATURE_INVALID', '插件签名缺失、无效或不受信任')
}

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function hasOnlyKeys(value, keys) {
  const actual = Object.keys(value).sort()
  return actual.length === keys.length && actual.every((key, index) => key === keys[index])
}

function safeRelativePath(value) {
  if (typeof value !== 'string' || !value || value.length > 1024 || value.includes('\\')
    || CONTROL_CHARACTERS.test(value) || value.startsWith('/') || value.endsWith('/')
    || /^[A-Za-z]:/.test(value)) return false
  const segments = value.split('/')
  return segments.every(segment => segment && segment !== '.' && segment !== '..')
}

function safePluginPayloadPath(value) {
  return safeRelativePath(value) && (value.startsWith('agent/') || value === 'server/provider.json')
}

function decodeBase64(value, maxBytes, onInvalid, onTooLarge) {
  const maxEncoded = 4 * Math.ceil(maxBytes / 3)
  if (typeof value !== 'string' || !value || value.length % 4 !== 0) throw onInvalid()
  if (value.length > maxEncoded) throw onTooLarge()
  if (!BASE64.test(value)) throw onInvalid()
  const decoded = Buffer.from(value, 'base64')
  if (decoded.length > maxBytes) throw onTooLarge()
  if (decoded.toString('base64') !== value) throw onInvalid()
  return decoded
}

function findEndOfCentralDirectory(zip) {
  if (zip.length < 22) throw invalidZip()
  const minimum = Math.max(0, zip.length - 22 - 65535)
  for (let offset = zip.length - 22; offset >= minimum; offset -= 1) {
    if (zip.readUInt32LE(offset) === EOCD_SIGNATURE
      && offset + 22 + zip.readUInt16LE(offset + 20) === zip.length) return offset
  }
  throw invalidZip()
}

function decodeEntryName(bytes) {
  if (!bytes.length || bytes.length > 4096) throw unsafeZip()
  try { return UTF8.decode(bytes) } catch { throw unsafeZip() }
}

function crc32(bytes) {
  let crc = 0xffffffff
  for (const byte of bytes) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8)
  return (crc ^ 0xffffffff) >>> 0
}

const CRC_TABLE = Array.from({ length: 256 }, (_, value) => {
  let crc = value
  for (let bit = 0; bit < 8; bit += 1) crc = (crc & 1) ? 0xedb88320 ^ (crc >>> 1) : crc >>> 1
  return crc >>> 0
})

function parseZip(zip) {
  const eocd = findEndOfCentralDirectory(zip)
  const disk = zip.readUInt16LE(eocd + 4)
  const centralDisk = zip.readUInt16LE(eocd + 6)
  const diskEntries = zip.readUInt16LE(eocd + 8)
  const entryCount = zip.readUInt16LE(eocd + 10)
  const centralSize = zip.readUInt32LE(eocd + 12)
  const centralOffset = zip.readUInt32LE(eocd + 16)
  if (disk !== 0 || centralDisk !== 0 || diskEntries !== entryCount || !entryCount
    || entryCount === 0xffff || centralSize === 0xffffffff || centralOffset === 0xffffffff
    || entryCount > MAX_PLUGIN_FILES + 64 || centralOffset + centralSize !== eocd) throw invalidZip()

  const entries = []
  const names = new Set()
  const centralEnd = centralOffset + centralSize
  let cursor = centralOffset
  let declaredTotal = 0
  for (let index = 0; index < entryCount; index += 1) {
    if (cursor + 46 > centralEnd || zip.readUInt32LE(cursor) !== CENTRAL_SIGNATURE) throw invalidZip()
    const flags = zip.readUInt16LE(cursor + 8)
    const method = zip.readUInt16LE(cursor + 10)
    const expectedCrc = zip.readUInt32LE(cursor + 16)
    const compressedSize = zip.readUInt32LE(cursor + 20)
    const uncompressedSize = zip.readUInt32LE(cursor + 24)
    const nameLength = zip.readUInt16LE(cursor + 28)
    const extraLength = zip.readUInt16LE(cursor + 30)
    const commentLength = zip.readUInt16LE(cursor + 32)
    const startingDisk = zip.readUInt16LE(cursor + 34)
    const externalAttributes = zip.readUInt32LE(cursor + 38)
    const localOffset = zip.readUInt32LE(cursor + 42)
    const next = cursor + 46 + nameLength + extraLength + commentLength
    if (next > centralEnd || startingDisk !== 0 || compressedSize === 0xffffffff
      || uncompressedSize === 0xffffffff || localOffset === 0xffffffff) throw invalidZip()
    if ((flags & 1) !== 0 || (flags & 0x40) !== 0 || (flags & ~(0x8 | 0x800)) !== 0
      || ![0, 8].includes(method)) throw invalidZip()
    const rawName = zip.subarray(cursor + 46, cursor + 46 + nameLength)
    const zipName = decodeEntryName(rawName)
    const directory = zipName.endsWith('/')
    const name = directory ? zipName.slice(0, -1) : zipName
    if (!safeRelativePath(name) || names.has(zipName)) throw unsafeZip()
    names.add(zipName)
    const fileType = (externalAttributes >>> 16) & 0o170000
    if ((directory && fileType !== 0 && fileType !== 0o040000)
      || (!directory && fileType !== 0 && fileType !== 0o100000)) throw unsafeZip()
    if (directory && (compressedSize !== 0 || uncompressedSize !== 0)) throw unsafeZip()
    if (!directory && (uncompressedSize > MAX_PLUGIN_ENTRY_BYTES || compressedSize > MAX_PLUGIN_ZIP_BYTES)) {
      throw error(413, 'PLUGIN_ZIP_BOMB', '插件 ZIP 解压大小超过限制')
    }
    declaredTotal += uncompressedSize
    if (declaredTotal > MAX_PLUGIN_UNCOMPRESSED_BYTES) throw error(413, 'PLUGIN_ZIP_BOMB', '插件 ZIP 总解压大小超过限制')
    entries.push({ name, zipName, rawName, directory, flags, method, expectedCrc, compressedSize, uncompressedSize, localOffset })
    cursor = next
  }
  if (cursor !== centralEnd) throw invalidZip()

  const files = new Set(entries.filter(entry => !entry.directory).map(entry => entry.name))
  const directories = new Set(entries.filter(entry => entry.directory).map(entry => entry.name))
  for (const file of files) {
    if (directories.has(file)) throw unsafeZip()
    const segments = file.split('/')
    for (let index = 1; index < segments.length; index += 1) {
      if (files.has(segments.slice(0, index).join('/'))) throw unsafeZip()
    }
  }

  const ranges = []
  let actualTotal = 0
  for (const entry of entries) {
    const local = entry.localOffset
    if (local + 30 > centralOffset || zip.readUInt32LE(local) !== LOCAL_SIGNATURE) throw invalidZip()
    const localFlags = zip.readUInt16LE(local + 6)
    const localMethod = zip.readUInt16LE(local + 8)
    const localCrc = zip.readUInt32LE(local + 14)
    const localCompressedSize = zip.readUInt32LE(local + 18)
    const localUncompressedSize = zip.readUInt32LE(local + 22)
    const localNameLength = zip.readUInt16LE(local + 26)
    const localExtraLength = zip.readUInt16LE(local + 28)
    const dataStart = local + 30 + localNameLength + localExtraLength
    const dataEnd = dataStart + entry.compressedSize
    if (localFlags !== entry.flags || localMethod !== entry.method || dataEnd > centralOffset
      || !zip.subarray(local + 30, local + 30 + localNameLength).equals(entry.rawName)) throw invalidZip()
    if ((localFlags & 0x8) === 0 && (localCrc !== entry.expectedCrc
      || localCompressedSize !== entry.compressedSize || localUncompressedSize !== entry.uncompressedSize)) throw invalidZip()
    if (!entry.directory && entry.compressedSize) ranges.push({ start: dataStart, end: dataEnd })
    const compressed = zip.subarray(dataStart, dataEnd)
    let content
    if (entry.directory) content = Buffer.alloc(0)
    else if (entry.method === 0) {
      if (entry.compressedSize !== entry.uncompressedSize) throw invalidZip()
      content = Buffer.from(compressed)
    } else {
      try {
        content = inflateRawSync(compressed, { maxOutputLength: Math.min(entry.uncompressedSize, MAX_PLUGIN_ENTRY_BYTES) + 1 })
      } catch {
        throw error(413, 'PLUGIN_ZIP_BOMB', '插件 ZIP 解压失败或超过声明大小')
      }
    }
    if (content.length !== entry.uncompressedSize || crc32(content) !== entry.expectedCrc) throw invalidZip()
    actualTotal += content.length
    if (actualTotal > MAX_PLUGIN_UNCOMPRESSED_BYTES) throw error(413, 'PLUGIN_ZIP_BOMB', '插件 ZIP 总解压大小超过限制')
    entry.content = content
  }
  ranges.sort((left, right) => left.start - right.start)
  for (let index = 1; index < ranges.length; index += 1) {
    if (ranges[index].start < ranges[index - 1].end) throw invalidZip()
  }
  return entries
}

function requiredEntry(entries, name, maxBytes) {
  const entry = entries.find(candidate => !candidate.directory && candidate.name === name)
  if (!entry || entry.content.length > maxBytes) throw invalidManifest()
  return entry
}

function parseJsonBytes(bytes, onInvalid) {
  try { return JSON.parse(UTF8.decode(bytes)) } catch { throw onInvalid() }
}

function validateManifest(value) {
  if (!isObject(value) || (Object.hasOwn(value, 'signature') && value.signature !== 'local-unsigned') || value.app !== 'l2-backup'
    || value.kind !== 'storage-plugin' || value.apiVersion !== 1 || value.entry !== 'agent/index.js'
    || typeof value.id !== 'string' || !SAFE_ID.test(value.id)
    || typeof value.version !== 'string' || !SAFE_VERSION.test(value.version)
    || typeof value.name !== 'string' || !value.name.trim() || value.name.length > 200
    || CONTROL_CHARACTERS.test(value.name) || !isObject(value.files)) throw invalidManifest()
  const files = Object.keys(value.files)
  if (files.length < 2 || files.length > MAX_PLUGIN_FILES
    || !Object.hasOwn(value.files, value.entry) || !Object.hasOwn(value.files, 'server/provider.json')) throw invalidManifest()
  for (const file of files) {
    if (!safePluginPayloadPath(file) || !/^[0-9a-f]{64}$/.test(value.files[file])) throw invalidManifest()
  }
  try { validatePluginCompatibility(value.compatibility) } catch { throw invalidManifest() }
  return value
}

function parseSignature(value) {
  if (!isObject(value) || !hasOnlyKeys(value, ['algorithm', 'keyId', 'signature'])
    || value.algorithm !== 'ed25519' || typeof value.keyId !== 'string' || !SAFE_KEY_ID.test(value.keyId)) {
    throw invalidSignature()
  }
  let signature
  try {
    signature = decodeBase64(value.signature, 64, invalidSignature, invalidSignature)
  } catch {
    throw invalidSignature()
  }
  if (signature.length !== 64) throw invalidSignature()
  return { algorithm: 'ed25519', keyId: value.keyId, signature }
}

function trustedKeyEntries(value) {
  if (!value) return []
  let parsed = value
  if (typeof value === 'string') {
    try { parsed = JSON.parse(value) } catch { throw error(503, 'PLUGIN_TRUST_CONFIG_INVALID', '插件受信公钥配置无效') }
  }
  if (isObject(parsed) && Array.isArray(parsed.keys)) parsed = parsed.keys
  if (Array.isArray(parsed)) {
    return parsed.map(item => {
      if (!isObject(item) || typeof item.keyId !== 'string' || typeof item.publicKey !== 'string') {
        throw error(503, 'PLUGIN_TRUST_CONFIG_INVALID', '插件受信公钥配置无效')
      }
      return [item.keyId, item.publicKey]
    })
  }
  if (isObject(parsed)) return Object.entries(parsed)
  throw error(503, 'PLUGIN_TRUST_CONFIG_INVALID', '插件受信公钥配置无效')
}

function normalizeTrustedKeys(...sources) {
  const keys = new Map()
  for (const source of sources) {
    for (const [keyId, material] of trustedKeyEntries(source)) {
      if (!SAFE_KEY_ID.test(keyId) || typeof material !== 'string') throw error(503, 'PLUGIN_TRUST_CONFIG_INVALID', '插件受信公钥配置无效')
      let publicKey
      try {
        if (material.includes('-----BEGIN PUBLIC KEY-----')) publicKey = createPublicKey(material)
        else {
          const raw = decodeBase64(material, 32, () => new Error('invalid key'), () => new Error('invalid key'))
          if (raw.length !== 32) throw new Error('invalid key')
          publicKey = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url') } })
        }
      } catch {
        throw error(503, 'PLUGIN_TRUST_CONFIG_INVALID', '插件受信公钥配置无效')
      }
      if (publicKey.asymmetricKeyType !== 'ed25519') throw error(503, 'PLUGIN_TRUST_CONFIG_INVALID', '插件受信公钥配置无效')
      const fingerprint = publicKey.export({ format: 'jwk' }).x
      if (keys.has(keyId) && keys.get(keyId).fingerprint !== fingerprint) {
        throw error(503, 'PLUGIN_TRUST_CONFIG_INVALID', '插件受信公钥 keyId 冲突')
      }
      keys.set(keyId, { keyId, publicKey, fingerprint })
    }
  }
  return [...keys.values()].map(({ keyId, publicKey }) => ({ keyId, publicKey }))
}

function readOptionalTrustedKeysFile(filename) {
  let stat
  try { stat = fs.lstatSync(filename) } catch (cause) {
    if (cause.code === 'ENOENT') return ''
    throw error(503, 'PLUGIN_TRUST_CONFIG_INVALID', '插件受信公钥文件不可读取')
  }
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > MAX_TRUSTED_KEYS_BYTES) {
    throw error(503, 'PLUGIN_TRUST_CONFIG_INVALID', '插件受信公钥文件无效')
  }
  try { return fs.readFileSync(filename, 'utf8') } catch {
    throw error(503, 'PLUGIN_TRUST_CONFIG_INVALID', '插件受信公钥文件不可读取')
  }
}

// Exported read-only for the agent-installer trust distribution route: the
// installer must receive the exact same normalized Ed25519 key material
// (keyId + SPKI PEM) that admin imports and the runtime loader verify against.
export function configuredTrustedPublicKeys(config) {
  return normalizeTrustedKeys(config.pluginTrustedPublicKeys, readOptionalTrustedKeysFile(config.pluginTrustedKeysPath))
    .map(({ keyId, publicKey }) => ({
      keyId,
      publicKey: publicKey.export({ type: 'spki', format: 'pem' }),
    }))
}

function verifyManifestSignature(manifest, signatureEntry, trustedKeys) {
  const signature = parseSignature(parseJsonBytes(signatureEntry.content, invalidSignature))
  const key = trustedKeys.find(candidate => candidate.keyId === signature.keyId)
  if (!key) throw invalidSignature()
  let valid = false
  try { valid = verify(null, Buffer.from(canonicalize(manifest), 'utf8'), key.publicKey, signature.signature) } catch { valid = false }
  if (!valid) throw invalidSignature()
  return { algorithm: 'ed25519', keyId: signature.keyId }
}

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex')
}

function verifyZipPayload(entries, manifest) {
  const expectedFiles = Object.keys(manifest.files).sort()
  const payload = entries.filter(entry => !entry.directory && !['manifest.json', 'manifest.sig'].includes(entry.name))
  const actualFiles = payload.map(entry => entry.name).sort()
  if (actualFiles.length !== expectedFiles.length || actualFiles.some((name, index) => name !== expectedFiles[index])
    || payload.some(entry => !safePluginPayloadPath(entry.name))) {
    throw error(400, 'PLUGIN_FILES_MISMATCH', '插件文件清单与实际 payload 不一致')
  }
  for (const entry of entries) {
    if (entry.directory && !(entry.name === 'agent' || entry.name.startsWith('agent/') || entry.name === 'server')) {
      throw error(400, 'PLUGIN_FILES_MISMATCH', '插件包含布局之外的目录')
    }
  }
  for (const entry of payload) {
    if (sha256(entry.content) !== manifest.files[entry.name]) {
      throw error(400, 'PLUGIN_FILE_HASH_MISMATCH', '插件文件 SHA-256 与签名清单不一致')
    }
  }
}

function validateInstallBody(body) {
  const baseKeys = hasOnlyKeys(body || {}, ['dataBase64', 'filename'])
  const unsignedKeys = hasOnlyKeys(body || {}, ['allowUnsigned', 'dataBase64', 'filename'])
  if (!isObject(body) || !(baseKeys || unsignedKeys)
    || (unsignedKeys && typeof body.allowUnsigned !== 'boolean')
    || typeof body.filename !== 'string' || !body.filename || body.filename.length > 255
    || body.filename.includes('/') || body.filename.includes('\\') || CONTROL_CHARACTERS.test(body.filename)
    || !body.filename.toLowerCase().endsWith('.zip')) {
    throw error(400, 'PLUGIN_INSTALL_INVALID', '安装请求必须包含安全 ZIP filename 和 dataBase64')
  }
  const zip = decodeBase64(body.dataBase64, MAX_PLUGIN_ZIP_BYTES,
    () => error(400, 'PLUGIN_INSTALL_INVALID', 'dataBase64 必须是规范 Base64 ZIP 数据'),
    () => error(413, 'PLUGIN_ZIP_TOO_LARGE', '插件 ZIP 不能超过 32 MiB'))
  return { zip, allowUnsigned: body.allowUnsigned === true, filename: body.filename }
}

function pluginsRoot(config) {
  if (!path.isAbsolute(config.pluginDir)) throw error(500, 'PLUGIN_INSTALL_FAILED', '插件目录配置无效')
  return config.pluginDir
}

// Test seam: production always resolves the real kernel-mutex implementation.
function pluginWriteLockFactory(config) {
  const factory = config?.pluginWriteLockFactory ?? acquirePluginWriteLock
  if (typeof factory !== 'function') throw error(500, 'PLUGIN_WRITE_LOCK_INVALID', '插件写锁实现无效')
  return factory
}

function safeId(id) {
  if (typeof id !== 'string' || !SAFE_ID.test(id)) throw error(400, 'PLUGIN_ID_INVALID', '插件 ID 无效')
  return id
}

function lstatOrNull(filename) {
  try { return fs.lstatSync(filename) } catch (cause) {
    if (cause.code === 'ENOENT') return null
    throw cause
  }
}

function assertRealDirectory(filename, notFound = false) {
  const stat = lstatOrNull(filename)
  if (!stat) {
    if (notFound) return false
    throw error(409, 'PLUGIN_STATE_INVALID', '插件安装状态无效')
  }
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw error(409, 'PLUGIN_STATE_INVALID', '插件安装状态包含链接或非目录')
  return true
}

function readStateJson(filename, maxBytes) {
  try {
    const stat = fs.lstatSync(filename)
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > maxBytes) throw new Error('invalid state')
    return JSON.parse(UTF8.decode(fs.readFileSync(filename)))
  } catch {
    throw error(409, 'PLUGIN_STATE_INVALID', '插件安装元数据无效')
  }
}

function readPointer(root, id) {
  const directory = path.join(root, id)
  if (!lstatOrNull(path.join(directory, 'current.json'))) return null
  assertRealDirectory(directory)
  const pointer = readStateJson(path.join(directory, 'current.json'), 16 * 1024)
  if (!isObject(pointer) || pointer.id !== id || typeof pointer.version !== 'string' || !SAFE_VERSION.test(pointer.version)
    || typeof pointer.enabled !== 'boolean'
    || (pointer.runtimeEnabled !== undefined && typeof pointer.runtimeEnabled !== 'boolean')
    || typeof pointer.installedAt !== 'string'
    || typeof pointer.updatedAt !== 'string' || (pointer.disabledAt !== undefined && pointer.disabledAt !== null && typeof pointer.disabledAt !== 'string')) {
    throw error(409, 'PLUGIN_STATE_INVALID', '插件 current.json 指针无效')
  }
  return { directory, pointer }
}

function readInstalledManifest(record) {
  const versionRoot = path.join(record.directory, record.pointer.version)
  assertRealDirectory(versionRoot)
  const manifestPath = path.join(versionRoot, 'manifest.json')
  const manifestStat = lstatOrNull(manifestPath)
  if (!manifestStat?.isFile() || manifestStat.isSymbolicLink() || manifestStat.size > MAX_MANIFEST_BYTES) {
    throw error(409, 'PLUGIN_STATE_INVALID', '插件 manifest.json 不可读取')
  }
  const manifestEntry = { content: fs.readFileSync(manifestPath) }
  const manifest = validateManifest(parseJsonBytes(manifestEntry.content, () => error(409, 'PLUGIN_STATE_INVALID', '插件 manifest.json 无效')))
  if (manifest.id !== record.pointer.id || manifest.version !== record.pointer.version) {
    throw error(409, 'PLUGIN_STATE_INVALID', '插件指针与 manifest 不匹配')
  }
  const signaturePath = path.join(versionRoot, 'manifest.sig')
  const signatureStat = lstatOrNull(signaturePath)
  if (manifest.signature === 'local-unsigned') {
    if (signatureStat) throw error(409, 'PLUGIN_STATE_INVALID', '本地未签名插件不得包含 manifest.sig')
    return { versionRoot, manifest, manifestBytes: manifestEntry.content, signature: null, signatureStatus: 'LOCAL_UNSIGNED' }
  }
  if (!signatureStat?.isFile() || signatureStat.isSymbolicLink() || signatureStat.size > MAX_SIGNATURE_BYTES) {
    throw error(409, 'PLUGIN_STATE_INVALID', '插件 manifest.sig 无效')
  }
  const signature = parseSignature(readStateJson(signaturePath, MAX_SIGNATURE_BYTES))
  return { versionRoot, manifest, manifestBytes: manifestEntry.content, signature: { algorithm: signature.algorithm, keyId: signature.keyId } }
}

function installedVersions(directory) {
  return fs.readdirSync(directory, { withFileTypes: true })
    .filter(entry => entry.isDirectory() && !entry.isSymbolicLink() && SAFE_VERSION.test(entry.name))
    .map(entry => entry.name).sort((left, right) => left.localeCompare(right, 'en', { numeric: true }))
}

function pluginDto(record, installed, providerConfig = null) {
  const enabled = providerConfig ? Boolean(providerConfig.enabled) : record.pointer.enabled
  const runtimeEnabled = record.pointer.runtimeEnabled ?? record.pointer.enabled
  return {
    id: installed.manifest.id,
    app: installed.manifest.app,
    kind: installed.manifest.kind,
    name: installed.manifest.name,
    version: installed.manifest.version,
    currentVersion: record.pointer.version,
    apiVersion: installed.manifest.apiVersion,
    compatibility: installed.manifest.compatibility || null,
    entry: installed.manifest.entry,
    enabled,
    runtimeEnabled: Boolean(runtimeEnabled),
    invalidateExisting: Boolean(providerConfig?.invalidate_existing),
    status: enabled ? 'enabled' : 'disabled',
    versions: installedVersions(record.directory),
    installedAt: record.pointer.installedAt,
    updatedAt: record.pointer.updatedAt,
    disabledAt: record.pointer.disabledAt || null,
    ...(installed.signatureStatus ? { signatureStatus: installed.signatureStatus } : {}),
    signature: installed.signature,
  }
}

function readPlugin(root, id, providerConfig = null) {
  const record = readPointer(root, id)
  if (!record) return null
  const installed = readInstalledManifest(record)
  return { record, installed, dto: pluginDto(record, installed, providerConfig) }
}

/**
 * Current installed plugin state for runtime distribution declarations.
 * Pointer-based on purpose: the loader and the distribution gate share the
 * same runtimeEnabled semantics. Defective plugin directories are skipped so
 * one broken plugin cannot break the fleet-wide heartbeat declaration; a
 * broken plugin root still fails closed.
 */
export function installedPluginSummaries(config) {
  const root = pluginsRoot(config)
  const stat = lstatOrNull(root)
  if (!stat) return []
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw error(409, 'PLUGIN_STATE_INVALID', '插件根目录无效')
  const ids = fs.readdirSync(root, { withFileTypes: true })
    .filter(entry => entry.isDirectory() && !entry.isSymbolicLink() && SAFE_ID.test(entry.name))
    .map(entry => entry.name).sort()
  const summaries = []
  for (const id of ids) {
    try {
      const record = readPointer(root, id)
      if (!record) continue
      const installed = readInstalledManifest(record)
      const runtimeEnabled = record.pointer.runtimeEnabled ?? record.pointer.enabled
      summaries.push({
        id: record.pointer.id,
        currentVersion: record.pointer.version,
        enabled: record.pointer.enabled,
        runtimeEnabled: Boolean(runtimeEnabled),
        manifestSha256: sha256(installed.manifestBytes),
        signatureStatus: installed.signatureStatus || 'SIGNED',
        signatureKeyId: installed.signature?.keyId || null,
      })
    } catch { /* Skip unreadable plugin state; the admin list still surfaces it. */ }
  }
  return summaries
}

function writeAtomicJson(directory, filename, value) {
  const temporary = path.join(directory, `.${path.basename(filename, '.json')}-${randomUUID()}.tmp`)
  let descriptor
  try {
    descriptor = fs.openSync(temporary, 'wx', 0o600)
    fs.writeFileSync(descriptor, `${JSON.stringify(value, null, 2)}\n`, 'utf8')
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

function writeStagedPackage(staging, entries) {
  fs.mkdirSync(staging, { mode: 0o700 })
  for (const entry of entries.filter(candidate => candidate.directory)) {
    fs.mkdirSync(path.join(staging, entry.name), { recursive: true, mode: 0o700 })
  }
  for (const entry of entries.filter(candidate => !candidate.directory)) {
    const destination = path.join(staging, entry.name)
    fs.mkdirSync(path.dirname(destination), { recursive: true, mode: 0o700 })
    fs.writeFileSync(destination, entry.content, { flag: 'wx', mode: 0o600 })
  }
}

function removeStaging(staging) {
  if (!staging) return
  const stat = lstatOrNull(staging)
  if (stat?.isDirectory() && !stat.isSymbolicLink() && path.basename(staging).startsWith('.staging-')) {
    fs.rmSync(staging, { recursive: true, force: true })
  }
}

function auditFailure(db, auth, action, resource, requestId, cause, details = {}) {
  try {
    audit(db, auth, action, resource, requestId, '失败', { code: cause.code || 'PLUGIN_INSTALL_FAILED', ...details })
  } catch { /* Preserve the original safe API error if failure auditing is unavailable. */ }
}

function providerConfig(db, id) {
  if (!db) return null
  return db.prepare('SELECT * FROM provider_plugin_configs WHERE id=?').get(id) || null
}

export function listPluginPackages(dbOrConfig, maybeConfig = null) {
  const db = maybeConfig ? dbOrConfig : null
  const config = maybeConfig || dbOrConfig
  const root = pluginsRoot(config)
  let stat
  try { stat = lstatOrNull(root) } catch { throw error(500, 'PLUGIN_LIST_FAILED', '插件列表不可读取') }
  if (!stat) return { items: [] }
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw error(409, 'PLUGIN_STATE_INVALID', '插件根目录无效')
  let ids
  try {
    ids = fs.readdirSync(root, { withFileTypes: true })
      .filter(entry => entry.isDirectory() && !entry.isSymbolicLink() && SAFE_ID.test(entry.name))
      .map(entry => entry.name).sort()
  } catch { throw error(500, 'PLUGIN_LIST_FAILED', '插件列表不可读取') }
  const items = []
  for (const id of ids) {
    const plugin = readPlugin(root, id, providerConfig(db, id))
    if (plugin) items.push(plugin.dto)
  }
  return { items }
}

async function synchronizeExternalRuntime(db, config) {
  const root = pluginsRoot(config)
  const loader = await import('../../../agent/src/plugins/external-loader.js')
  const trustedPublicKeys = configuredTrustedPublicKeys(config)
  const trustOptions = trustedPublicKeys.length ? { trustedPublicKeys } : {}
  const loaded = await loader.reloadExternalPlugins(root, trustOptions)
  const definitions = await loader.readExternalProviderDefinitions(root, trustOptions)
  const providerRegistry = await import('./provider-registry.js')
  providerRegistry.configureExternalProviderDefinitions(definitions)
  providerRegistry.ensureProviderRegistrySchema(db)
  return { loaded, definitions }
}

function currentCoreVersion(config) {
  const coreRoot = config.updateCoreRoot
  if (typeof coreRoot !== 'string' || !path.isAbsolute(coreRoot)) return undefined
  try {
    return JSON.parse(fs.readFileSync(path.join(coreRoot, 'package.json'), 'utf8')).version
  } catch {
    return undefined
  }
}

function assertCoreCompatibility(coreVersion, manifest) {
  if (coreVersion === undefined || coreVersion === null || coreVersion === '') {
    if (manifest.compatibility?.core) throw error(500, 'PLUGIN_CORE_VERSION_UNKNOWN', '无法读取当前核心版本以检查插件兼容性')
    return
  }
  const checked = pluginCompatibility(manifest, { coreVersion, providerApiVersion: CORE_PLUGIN_API_VERSION })
  if (!checked.compatible) {
    throw error(409, 'PLUGIN_INCOMPATIBLE', `插件 ${manifest.id} ${manifest.version} 与当前核心不兼容：${checked.reasons.map(item => item.message).join('；')}`)
  }
}

/**
 * Shared package verifier for admin import and the runtime Agent pluginSync
 * download path (the Agent imports this module directly, exactly like
 * verifyInstalledPlugin). Pure function: no DB, no filesystem writes, no
 * plugin code execution. Verification order: size cap → ZIP structure
 * (paths/links/CRC/bomb) → manifest contract → signature or local-unsigned
 * policy → payload digest/layout → expected identity → core compatibility →
 * raw manifest SHA-256. allowUnsigned only admits manifests that declare
 * signature:'local-unsigned' (server: explicit admin opt-in; Agent: the
 * control plane declared LOCAL_UNSIGNED); signed packages always require a
 * valid Ed25519 signature from trustedPublicKeys and fail closed with
 * PLUGIN_TRUST_NOT_CONFIGURED when no keys are configured.
 */
export function verifyPluginPackageBytes(zip, {
  trustedPublicKeys = '', allowUnsigned = false, coreVersion,
  expectedId, expectedVersion, expectedManifestSha256,
} = {}) {
  if (!(zip instanceof Uint8Array)) throw invalidZip()
  if (zip.length > MAX_PLUGIN_ZIP_BYTES) {
    throw error(413, 'PLUGIN_ZIP_TOO_LARGE', '插件 ZIP 不能超过 32 MiB')
  }
  const entries = parseZip(zip)
  const manifestEntry = requiredEntry(entries, 'manifest.json', MAX_MANIFEST_BYTES)
  const manifest = validateManifest(parseJsonBytes(manifestEntry.content, invalidManifest))
  const signatureEntry = entries.find(entry => entry.name === 'manifest.sig')
  let signatureKeyId = null
  let signatureStatus
  if (manifest.signature === 'local-unsigned') {
    if (!allowUnsigned || signatureEntry) throw invalidSignature()
    signatureStatus = 'LOCAL_UNSIGNED'
  } else {
    // Missing manifest.sig keeps the historical 400 precedence over the 503
    // trust-not-configured failure.
    const requiredSignatureEntry = requiredEntry(entries, 'manifest.sig', MAX_SIGNATURE_BYTES)
    const trustedKeys = normalizeTrustedKeys(trustedPublicKeys)
    if (!trustedKeys.length) throw error(503, 'PLUGIN_TRUST_NOT_CONFIGURED', '尚未配置插件 Ed25519 受信公钥')
    const signature = verifyManifestSignature(manifest, requiredSignatureEntry, trustedKeys)
    signatureKeyId = signature.keyId
    signatureStatus = 'SIGNED'
  }
  verifyZipPayload(entries, manifest)
  if (expectedId !== undefined && manifest.id !== expectedId) {
    throw error(409, 'PLUGIN_IDENTITY_MISMATCH', '插件包 ID 与控制面声明不一致')
  }
  if (expectedVersion !== undefined && manifest.version !== expectedVersion) {
    throw error(409, 'PLUGIN_VERSION_MISMATCH', '插件包版本与控制面声明不一致')
  }
  assertCoreCompatibility(coreVersion, manifest)
  const manifestSha256 = sha256(manifestEntry.content)
  if (expectedManifestSha256 !== undefined && expectedManifestSha256 !== manifestSha256) {
    throw error(409, 'PLUGIN_MANIFEST_DIGEST_MISMATCH', '插件 manifest SHA-256 与控制面声明不一致')
  }
  return {
    manifest,
    // File entries only (no directory entries), sorted by name; always
    // includes manifest.json and, for signed packages, manifest.sig.
    entries: entries.filter(entry => !entry.directory)
      .map(entry => ({ name: entry.name, content: entry.content }))
      .sort((left, right) => (left.name < right.name ? -1 : left.name > right.name ? 1 : 0)),
    manifestSha256,
    signatureStatus,
    signatureKeyId,
  }
}

export async function installPluginPackage(db, config, auth, body, requestId) {
  requireAdmin(auth)
  let id = 'plugin-install'
  let version
  let staging = ''
  let destination = ''
  let moved = false
  let pointerChanged = false
  let runtimeSynchronized = false
  let archived = false
  let result
  let previous = null
  let previousVersion = null
  let signatureKeyId = null
  let signatureStatus = null
  let archivedZipSha256 = null
  let writeLock = null
  let operationError = null
  try {
    const { zip, allowUnsigned, filename } = validateInstallBody(body)
    const verified = verifyPluginPackageBytes(zip, {
      trustedPublicKeys: configuredTrustedPublicKeys(config),
      allowUnsigned,
      coreVersion: currentCoreVersion(config),
    })
    const { manifest } = verified
    id = manifest.id
    version = manifest.version
    signatureKeyId = verified.signatureKeyId
    signatureStatus = verified.signatureStatus

    const root = pluginsRoot(config)
    writeLock = await pluginWriteLockFactory(config)(root, id, config.pluginWriteLockOptions)
    fs.mkdirSync(root, { recursive: true, mode: 0o700 })
    assertRealDirectory(root)
    const directory = path.join(root, id)
    if (lstatOrNull(directory)) assertRealDirectory(directory)
    else fs.mkdirSync(directory, { mode: 0o700 })
    previous = readPlugin(root, id)
    previousVersion = previous?.dto.currentVersion || null
    destination = path.join(directory, version)
    if (lstatOrNull(destination)) throw error(409, 'PLUGIN_VERSION_EXISTS', '该插件版本已经安装；版本目录不可覆盖')

    staging = path.join(directory, `.staging-${randomUUID()}`)
    writeStagedPackage(staging, verified.entries)
    for (const [filename, digest] of Object.entries(manifest.files)) {
      const installedPath = path.join(staging, filename)
      const stat = lstatOrNull(installedPath)
      if (!stat?.isFile() || stat.isSymbolicLink() || sha256(fs.readFileSync(installedPath)) !== digest) {
        throw error(400, 'PLUGIN_FILE_HASH_MISMATCH', '插件暂存文件 SHA-256 校验失败')
      }
    }
    // Preserve the exact imported ZIP bytes in the private archive before the
    // version becomes current, so runtime distribution always serves the
    // original package. An import that cannot be archived fails: a plugin
    // installed without its original ZIP is explicitly non-distributable and
    // must never be rebuilt from the installed directory.
    const archive = archiveOriginalPluginZip(config, { id, version, zip, originalFilename: filename })
    archived = true
    archivedZipSha256 = archive.zipSha256
    fs.renameSync(staging, destination)
    moved = true
    staging = ''
    const timestamp = nowIso()
    const enabled = previous?.record.pointer.enabled ?? true
    const runtimeEnabled = previous?.record.pointer.runtimeEnabled ?? previous?.record.pointer.enabled ?? true
    writeAtomicJson(directory, 'current.json', {
      id, version, enabled, runtimeEnabled,
      installedAt: previous?.record.pointer.installedAt || timestamp,
      updatedAt: timestamp,
      disabledAt: enabled ? null : (previous?.record.pointer.disabledAt || timestamp),
    })
    pointerChanged = true
    await synchronizeExternalRuntime(db, config)
    runtimeSynchronized = true
    result = readPlugin(root, id, providerConfig(db, id)).dto
    audit(db, auth, '安装存储插件', id, requestId, '成功', {
      pluginId: id, version, previousVersion, signatureKeyId, signatureStatus,
      archivedZipSha256, archiveSizeBytes: archive.sizeBytes,
      enabled, runtimeEnabled, preservedVersions: result.versions.filter(item => item !== version),
      otherPluginsChanged: false,
    })
    return result
  } catch (cause) {
    try { removeStaging(staging) } catch { /* Best-effort cleanup; the response remains safe. */ }
    try {
      const root = pluginsRoot(config)
      const directory = path.join(root, id)
      if (archived) removeArchivedPluginZip(config, { id, version })
      if (pointerChanged) {
        if (previous) writeAtomicJson(directory, 'current.json', previous.record.pointer)
        else fs.rmSync(path.join(directory, 'current.json'), { force: true })
      }
      if (moved && destination && path.basename(destination) === version && assertRealDirectory(destination)) {
        fs.rmSync(destination, { recursive: true, force: true })
      }
      if (!previous && lstatOrNull(directory)?.isDirectory() && fs.readdirSync(directory).length === 0) fs.rmdirSync(directory)
      if (runtimeSynchronized || pointerChanged) await synchronizeExternalRuntime(db, config).catch(() => {})
    } catch { /* Never replace the safe error with cleanup details. */ }
    const safe = cause instanceof ApiError ? cause : error(409,
      typeof cause?.code === 'string' && /^[A-Z][A-Z0-9_]{0,99}$/.test(cause.code) ? cause.code : 'PLUGIN_LOAD_FAILED',
      '插件未通过 Provider 接口加载检查，已保留上一可用版本')
    auditFailure(db, auth, '安装存储插件', id, requestId, safe, { version: version || null, previousVersion })
    operationError = safe
    throw safe
  } finally {
    if (writeLock) {
      // Release failure must never replace an in-flight business error; a
      // successful install whose release fails is still reported as failure.
      try { await writeLock() } catch (error) { if (!operationError) throw error }
    }
  }
}

function mergedProviderConfig(db, id, pointer) {
  return db.prepare('SELECT * FROM provider_definitions WHERE id=?').get(id)
    || providerConfig(db, id)
    || { enabled: pointer.enabled ? 1 : 0, invalidate_existing: 0 }
}

export async function reloadPluginPackage(db, config, auth, id, body, requestId) {
  requireAdmin(auth)
  safeId(id)
  try {
    if (!isObject(body) || Object.keys(body).length) throw error(400, 'PLUGIN_RELOAD_INVALID', '重新加载请求必须是空 JSON 对象')
    const root = pluginsRoot(config)
    const plugin = readPlugin(root, id, mergedProviderConfig(db, id, { enabled: true }))
    if (!plugin) throw error(404, 'PLUGIN_NOT_FOUND', '插件不存在')
    const synchronized = await synchronizeExternalRuntime(db, config)
    const result = readPlugin(root, id, mergedProviderConfig(db, id, plugin.record.pointer)).dto
    audit(db, auth, '重新加载存储插件', id, requestId, '成功', {
      pluginId: id, version: result.version, runtimeEnabled: result.runtimeEnabled,
      loadedPlugins: synchronized.loaded.map(item => item.id),
    })
    return result
  } catch (cause) {
    const safe = cause instanceof ApiError ? cause : error(409, 'PLUGIN_RELOAD_FAILED', '插件重新加载失败，已保留原运行时注册')
    auditFailure(db, auth, '重新加载存储插件', id, requestId, safe)
    throw safe
  }
}

export async function setPluginPackageEnabled(db, config, auth, id, enabled, body, requestId, action = '更新 Provider 定义') {
  requireAdmin(auth)
  safeId(id)
  if (typeof enabled !== 'boolean' || !isObject(body)
    || Object.keys(body).some(key => !['description', 'enabled', 'invalidateExisting'].includes(key))
    || (body.enabled !== undefined && body.enabled !== enabled)
    || (body.invalidateExisting !== undefined && typeof body.invalidateExisting !== 'boolean')
    || (body.description !== undefined && (typeof body.description !== 'string' || body.description.length > 1000))) {
    throw error(400, 'PLUGIN_STATE_INVALID_REQUEST', '插件启停请求无效')
  }
  const effectiveInvalidate = enabled ? false : body.invalidateExisting === true
  const root = pluginsRoot(config)
  let previous
  let pointerChanged = false
  let runtimeSynchronized = false
  let writeLock = null
  let operationError = null
  try {
    writeLock = await pluginWriteLockFactory(config)(root, id, config.pluginWriteLockOptions)
    previous = readPlugin(root, id)
    if (!previous) throw error(404, 'PLUGIN_NOT_FOUND', '插件不存在')
    const timestamp = nowIso()
    const runtimeEnabled = enabled || !effectiveInvalidate
    writeAtomicJson(previous.record.directory, 'current.json', {
      ...previous.record.pointer,
      enabled,
      runtimeEnabled,
      updatedAt: timestamp,
      disabledAt: enabled ? null : (previous.record.pointer.disabledAt || timestamp),
    })
    pointerChanged = true
    const synchronized = await synchronizeExternalRuntime(db, config)
    runtimeSynchronized = true
    const registry = await import('./provider-registry.js')
    const outcome = transaction(db, () => {
      const stored = db.prepare('SELECT * FROM provider_definitions WHERE id=?').get(id)
      const configured = providerConfig(db, id)
      const previousEnabled = stored ? Boolean(stored.enabled) : Boolean(configured?.enabled ?? previous.record.pointer.enabled)
      const description = body.description ?? stored?.description ?? configured?.description ?? previous.installed.manifest.description ?? ''
      const commitTimestamp = nowIso()
      if (stored) {
        db.prepare('UPDATE provider_definitions SET enabled=?,invalidate_existing=?,description=?,updated_at=? WHERE id=?')
          .run(enabled ? 1 : 0, effectiveInvalidate ? 1 : 0, description, commitTimestamp, id)
      } else {
        db.prepare(`INSERT INTO provider_plugin_configs(id,description,enabled,invalidate_existing,created_at,updated_at)
          VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET description=excluded.description,
          enabled=excluded.enabled,invalidate_existing=excluded.invalidate_existing,updated_at=excluded.updated_at`)
          .run(id, description, enabled ? 1 : 0, effectiveInvalidate ? 1 : 0,
            configured?.created_at || commitTimestamp, commitTimestamp)
      }
      const invalidatedAccounts = registry.applyProviderAccountState(db, id, {
        enabled, invalidateExisting: effectiveInvalidate,
      }, commitTimestamp)
      const impact = registry.providerImpact(db, id, effectiveInvalidate)
      audit(db, auth, action, id, requestId, '成功', {
        pluginId: id, version: previous.installed.manifest.version, driver: id,
        enabledBefore: previousEnabled, enabledAfter: enabled,
        invalidateExisting: effectiveInvalidate, runtimeEnabled,
        invalidatedAccounts, affectedAccounts: impact.accounts, affectedTasks: impact.tasks,
        descriptionChanged: description !== (stored?.description ?? configured?.description),
        inFlightOperationsCancelled: false, otherPluginsChanged: false,
        ...(action === '移除存储插件' ? { dataDeleted: false, preservedVersions: installedVersions(previous.record.directory) } : {}),
        loadedPlugins: synchronized.loaded.map(item => item.id),
      })
      return { impact }
    })
    const pointer = readPointer(root, id).pointer
    const dto = readPlugin(root, id, mergedProviderConfig(db, id, pointer)).dto
    return { ...dto, provider: registry.getProviderDefinition(db, id), impact: outcome.impact }
  } catch (cause) {
    if (previous && pointerChanged) {
      try {
        writeAtomicJson(previous.record.directory, 'current.json', previous.record.pointer)
        if (runtimeSynchronized || pointerChanged) await synchronizeExternalRuntime(db, config).catch(() => {})
      } catch { /* Preserve the original safe error. */ }
    }
    const safe = cause instanceof ApiError ? cause : error(409, 'PLUGIN_STATE_CHANGE_FAILED', '插件状态更新失败，已恢复之前的运行时状态')
    if (safe.code !== 'PLUGIN_NOT_FOUND') auditFailure(db, auth, action, id, requestId, safe)
    operationError = safe
    throw safe
  } finally {
    if (writeLock) {
      // Preserve the operation error; surface release failure only when the
      // operation itself succeeded (never fake success).
      try { await writeLock() } catch (error) { if (!operationError) throw error }
    }
  }
}

export async function removePluginPackage(db, config, auth, id, body, requestId) {
  requireAdmin(auth)
  if (!isObject(body) || !(Object.keys(body).length === 0
    || hasOnlyKeys(body, ['disable']) && body.disable === true
    || hasOnlyKeys(body, ['invalidateExisting']) && typeof body.invalidateExisting === 'boolean')) {
    throw error(400, 'PLUGIN_REMOVE_INVALID', '移除仅支持安全停用，不删除插件版本或数据')
  }
  return setPluginPackageEnabled(db, config, auth, id, false, {
    invalidateExisting: body.disable === true || Object.keys(body).length === 0 ? true : body.invalidateExisting,
  }, requestId, '移除存储插件')
}

function scanInstalledFiles(root) {
  const files = new Map()
  function walk(directory, relativeDirectory) {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const relative = relativeDirectory ? `${relativeDirectory}/${entry.name}` : entry.name
      const absolute = path.join(directory, entry.name)
      // Python 在授权二维码生成时会自动写 __pycache__/*.pyc。它们是运行时缓存，
      // 不是插件发布清单中的文件；跳过该目录不影响清单内文件逐个 SHA-256 校验。
      // 其它任何未登记文件仍然触发 PLUGIN_FILES_MISMATCH，签名与哈希检查不放宽。
      if (entry.isDirectory() && entry.name === '__pycache__') continue
      if (entry.isSymbolicLink() || (!entry.isDirectory() && !entry.isFile()) || !safeRelativePath(relative)) throw unsafeZip()
      if (entry.isDirectory()) walk(absolute, relative)
      else files.set(relative, fs.readFileSync(absolute))
    }
  }
  walk(root, '')
  return files
}

// Standalone verification hook for the external Agent loader. By default a
// management-disabled plugin returns null for legacy callers. forRuntime and
// includeDisabled still perform full verification and return the state flags;
// the loader alone decides whether executable code may be imported.
// No provider registration or plugin code is executed here.
export function verifyInstalledPlugin({ pluginsRoot: root, trustedPublicKeys, id, forRuntime = false, includeDisabled = false }) {
  safeId(id)
  if (!path.isAbsolute(root || '')) throw error(400, 'PLUGIN_PATH_INVALID', 'pluginsRoot 必须是绝对路径')
  const plugin = readPlugin(root, id)
  if (!plugin) throw error(404, 'PLUGIN_NOT_FOUND', '插件不存在')
  const runtimeEnabled = plugin.record.pointer.runtimeEnabled ?? plugin.record.pointer.enabled
  if (!forRuntime && !includeDisabled && !plugin.record.pointer.enabled) return null
  const localUnsigned = plugin.installed.signatureStatus === 'LOCAL_UNSIGNED'
  if (!localUnsigned) {
    const trustedKeys = normalizeTrustedKeys(trustedPublicKeys)
    if (!trustedKeys.length) throw error(503, 'PLUGIN_TRUST_NOT_CONFIGURED', '尚未配置插件 Ed25519 受信公钥')
    const signatureBytes = fs.readFileSync(path.join(plugin.installed.versionRoot, 'manifest.sig'))
    verifyManifestSignature(plugin.installed.manifest, { content: signatureBytes }, trustedKeys)
  }
  const files = scanInstalledFiles(plugin.installed.versionRoot)
  const payload = [...files.keys()].filter(name => !['manifest.json', 'manifest.sig'].includes(name)).sort()
  const expected = Object.keys(plugin.installed.manifest.files).sort()
  if (payload.length !== expected.length || payload.some((name, index) => name !== expected[index])) {
    throw error(400, 'PLUGIN_FILES_MISMATCH', '插件安装目录与签名文件清单不一致')
  }
  for (const [filename, digest] of Object.entries(plugin.installed.manifest.files)) {
    if (!files.has(filename) || sha256(files.get(filename)) !== digest) {
      throw error(400, 'PLUGIN_FILE_HASH_MISMATCH', '插件已安装文件 SHA-256 校验失败')
    }
  }
  return {
    id, version: plugin.installed.manifest.version, root: plugin.installed.versionRoot,
    entryPath: path.join(plugin.installed.versionRoot, plugin.installed.manifest.entry),
    manifest: plugin.installed.manifest,
    enabled: plugin.record.pointer.enabled,
    runtimeEnabled: Boolean(runtimeEnabled),
    signature: plugin.installed.signature,
    ...(localUnsigned ? { signatureStatus: 'LOCAL_UNSIGNED' } : {}),
  }
}

/** Verify every installed version selected by current.json without executing it. */
export function installedPluginCompatibility(config) {
  const root = pluginsRoot(config)
  if (!lstatOrNull(root)) return []
  const trustedPublicKeys = normalizeTrustedKeys(
    config.pluginTrustedPublicKeys,
    readOptionalTrustedKeysFile(config.pluginTrustedKeysPath),
  )
  return listPluginPackages(config).items.map(item => {
    const verified = verifyInstalledPlugin({
      pluginsRoot: root, trustedPublicKeys, id: item.id, includeDisabled: true,
    })
    return {
      id: item.id,
      version: item.version,
      enabled: verified.enabled,
      runtimeEnabled: verified.runtimeEnabled,
      compatibility: verified.manifest.compatibility || {},
      apiVersion: verified.manifest.apiVersion,
    }
  })
}
