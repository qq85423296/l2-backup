import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { lstat, mkdir, open, readFile, realpath, rename, rm, unlink } from 'node:fs/promises';
import { AgentError } from '../errors.js';
// Reuse the manager-owned ZIP/manifest/signature/compatibility verification and
// installed-state verification. Nothing in this module re-implements a looser
// variant of those checks; when the shared package hook is unavailable the sync
// fails closed instead of falling back to a local parser.
import { MAX_PLUGIN_ZIP_BYTES, verifyInstalledPlugin } from '../../../server/src/services/plugin-packages.js';
import { acquirePluginWriteLock } from '../../../server/src/services/plugin-write-lock.js';
import { CORE_PLUGIN_API_VERSION, pluginCompatibility } from '../../../server/src/services/plugin-compatibility.js';
import { reloadExternalPlugins } from './external-loader.js';
import { cloudDrivePluginRegistry } from './registry.js';

export const PLUGIN_SYNC_DEFAULT_DOWNLOAD_PREFIX = '/api/agent/v1/plugins/';

const MAX_DECLARED_PLUGINS = 256;
const MAX_POINTER_BYTES = 16 * 1024;
const MAX_MANIFEST_BYTES = 1024 * 1024;
const MAX_TRUST_FILE_BYTES = 1024 * 1024;
const MAX_URL_LENGTH = 2048;
const MAX_TOKEN_CHARS = 4096;
const MAX_TOTAL_UNCOMPRESSED_BYTES = 128 * 1024 * 1024;
const SAFE_ID = /^[a-z][a-z0-9-]{0,63}$/;
const SAFE_VERSION = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SAFE_NODE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;
const SAFE_TOKEN = /^[A-Za-z0-9._~+/-]+=*$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f-\u009f]/;

const syncChains = new Map();
let cachedDefaultVerifier;

function plainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
}

function sha256(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function syncError(code, message, { cause, retryable = false } = {}) {
  return new AgentError(code, message, { cause, retryable });
}

function normalizeError(error, fallbackCode) {
  if (error instanceof AgentError) return error;
  const code = typeof error?.code === 'string' && /^[A-Z][A-Z0-9_]{1,99}$/.test(error.code)
    ? error.code : fallbackCode;
  const rawMessage = typeof error?.message === 'string' && error.message.trim() ? error.message : '';
  const message = rawMessage ? rawMessage.slice(0, 512) : '插件同步失败';
  return syncError(code, message, { cause: error, retryable: Boolean(error?.retryable) });
}

function configInvalid(message, cause) {
  return syncError('PLUGIN_SYNC_CONFIG_INVALID', message, { cause });
}

function stateInvalid(message, cause) {
  return syncError('PLUGIN_SYNC_STATE_INVALID', message, { cause });
}

function declarationInvalid(message) {
  return syncError('PLUGIN_SYNC_DECLARATION_INVALID', message);
}

/**
 * Strict parser for the control-plane heartbeat `pluginSync` declaration:
 * `{ generation: 64-hex, items: [...] }`. Unknown extra fields are ignored for
 * forward compatibility, but every identity/state field that drives filesystem
 * or runtime changes is validated fail-closed.
 */
const DISTRIBUTABLE_REASONS = new Set([
  'RUNTIME_DISABLED', 'ARCHIVE_MISSING', 'ARCHIVE_CORRUPT', 'ARCHIVE_STATE_INVALID',
]);
const SIGNATURE_STATUSES = new Set(['SIGNED', 'LOCAL_UNSIGNED']);
const SAFE_KEY_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;

function parseDeclaration(declaration, { maxZipBytes }) {
  if (declaration === undefined || declaration === null) {
    return { generation: null, entries: [] };
  }
  if (!plainObject(declaration)) throw declarationInvalid('pluginSync 声明必须是 JSON 对象');
  const generation = declaration.generation;
  if (generation !== undefined && generation !== null
    && (typeof generation !== 'string' || !SHA256_HEX.test(generation))) {
    throw declarationInvalid('pluginSync.generation 必须是 64 位十六进制字符串');
  }
  const list = declaration.items;
  if (!Array.isArray(list)) throw declarationInvalid('pluginSync.items 必须是数组');
  if (list.length > MAX_DECLARED_PLUGINS) throw declarationInvalid('pluginSync.items 数量超过上限');
  const seen = new Set();
  const entries = list.map((item, index) => {
    const label = `pluginSync.items[${index}]`;
    if (!plainObject(item)) throw declarationInvalid(`${label} 必须是对象`);
    const {
      id, version, manifestSha256, enabled, runtimeEnabled, distributable,
      reason, signatureStatus, signatureKeyId, packageSha256, packageSizeBytes, downloadPath,
      sizeBytes,
    } = item;
    if (typeof id !== 'string' || !SAFE_ID.test(id)) throw declarationInvalid(`${label}.id 无效`);
    if (seen.has(id)) throw declarationInvalid(`${label}.id 重复: ${id}`);
    seen.add(id);
    if (typeof version !== 'string' || !SAFE_VERSION.test(version)) throw declarationInvalid(`插件 ${id} 的 version 无效`);
    if (typeof manifestSha256 !== 'string' || !SHA256_HEX.test(manifestSha256)) {
      throw declarationInvalid(`插件 ${id} 的 manifestSha256 无效`);
    }
    if (typeof enabled !== 'boolean') throw declarationInvalid(`插件 ${id} 的 enabled 必须是布尔值`);
    if (typeof runtimeEnabled !== 'boolean') throw declarationInvalid(`插件 ${id} 的 runtimeEnabled 必须是布尔值`);
    if (distributable !== undefined && typeof distributable !== 'boolean') {
      throw declarationInvalid(`插件 ${id} 的 distributable 必须是布尔值`);
    }
    const isDistributable = distributable ?? true;
    if (reason !== undefined && reason !== null && !DISTRIBUTABLE_REASONS.has(reason)) {
      throw declarationInvalid(`插件 ${id} 的 reason 无效`);
    }
    if (signatureStatus !== undefined && signatureStatus !== null && !SIGNATURE_STATUSES.has(signatureStatus)) {
      throw declarationInvalid(`插件 ${id} 的 signatureStatus 无效`);
    }
    if (signatureKeyId !== undefined && signatureKeyId !== null
      && (typeof signatureKeyId !== 'string' || !SAFE_KEY_ID.test(signatureKeyId))) {
      throw declarationInvalid(`插件 ${id} 的 signatureKeyId 无效`);
    }
    if (packageSha256 !== undefined && packageSha256 !== null
      && (typeof packageSha256 !== 'string' || !SHA256_HEX.test(packageSha256))) {
      throw declarationInvalid(`插件 ${id} 的 packageSha256 无效`);
    }
    const declaredSize = packageSizeBytes ?? sizeBytes;
    if (declaredSize !== undefined && declaredSize !== null
      && (!Number.isSafeInteger(declaredSize) || declaredSize <= 0 || declaredSize > maxZipBytes)) {
      throw declarationInvalid(`插件 ${id} 的 packageSizeBytes 必须是不超过下载限额的正整数`);
    }
    if (downloadPath !== undefined && downloadPath !== null
      && (typeof downloadPath !== 'string' || downloadPath.length === 0
        || downloadPath.length > MAX_URL_LENGTH)) {
      throw declarationInvalid(`插件 ${id} 的 downloadPath 必须是控制面同源路径`);
    }
    return {
      id,
      version,
      manifestSha256,
      enabled,
      runtimeEnabled,
      distributable: isDistributable,
      ...(reason !== undefined && reason !== null ? { reason } : {}),
      ...(signatureStatus !== undefined && signatureStatus !== null ? { signatureStatus } : {}),
      ...(signatureKeyId !== undefined && signatureKeyId !== null ? { signatureKeyId } : {}),
      ...(packageSha256 !== undefined && packageSha256 !== null ? { packageSha256 } : {}),
      ...(declaredSize !== undefined && declaredSize !== null ? { packageSizeBytes: declaredSize } : {}),
      ...(downloadPath !== undefined && downloadPath !== null ? { downloadPath } : {}),
    };
  });
  return { generation: generation ?? null, entries };
}

function normalizeOptions(options) {
  if (!plainObject(options)) throw configInvalid('插件同步参数必须是对象');
  const pluginDir = options.pluginDir;
  if (typeof pluginDir !== 'string' || !path.isAbsolute(pluginDir)
    || pluginDir.length > 4096 || CONTROL_CHARACTERS.test(pluginDir)) {
    throw configInvalid('pluginDir 必须是安全的绝对路径');
  }
  const nodeId = options.nodeId;
  if (typeof nodeId !== 'string' || !SAFE_NODE_ID.test(nodeId)) {
    throw configInvalid('nodeId 无效');
  }
  let origin;
  try {
    const url = new URL(options.controlUrl);
    if (!['http:', 'https:'].includes(url.protocol)) throw new Error('protocol');
    origin = url.origin;
  } catch (error) {
    throw configInvalid('controlUrl 必须是合法的 HTTP(S) 地址', error);
  }
  if (typeof options.getToken !== 'function') throw configInvalid('getToken 必须是返回节点凭据的函数');
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') throw configInvalid('fetchImpl 不可用');
  const maxZipBytes = options.maxZipBytes ?? MAX_PLUGIN_ZIP_BYTES;
  if (!Number.isSafeInteger(maxZipBytes) || maxZipBytes <= 0 || maxZipBytes > MAX_PLUGIN_ZIP_BYTES) {
    throw configInvalid('maxZipBytes 必须是 1 到 32 MiB 之间的整数');
  }
  const timeoutMs = options.timeoutMs ?? 30_000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1_000 || timeoutMs > 120_000) {
    throw configInvalid('timeoutMs 必须是 1000 到 120000 之间的整数');
  }
  const allowUnsigned = options.allowUnsigned ?? true;
  if (typeof allowUnsigned !== 'boolean') throw configInvalid('allowUnsigned 必须是布尔值');
  const verifyPackage = options.verifyPackage;
  if (verifyPackage !== undefined && verifyPackage !== null && typeof verifyPackage !== 'function') {
    throw configInvalid('verifyPackage 必须是函数');
  }
  // Test seam: production always resolves the real kernel-mutex implementation.
  const acquireWriteLock = options.acquireWriteLock ?? acquirePluginWriteLock;
  if (typeof acquireWriteLock !== 'function') throw configInvalid('acquireWriteLock 必须是函数');
  const coreVersion = options.coreVersion;
  if (coreVersion !== undefined && coreVersion !== null
    && (typeof coreVersion !== 'string' || coreVersion.length > 64 || CONTROL_CHARACTERS.test(coreVersion))) {
    throw configInvalid('coreVersion 无效');
  }
  const writeLockOptions = options.writeLockOptions ?? {};
  if (!plainObject(writeLockOptions)) throw configInvalid('writeLockOptions 无效');
  return {
    pluginDir,
    nodeId,
    origin,
    getToken: options.getToken,
    fetchImpl,
    registry: options.registry ?? cloudDrivePluginRegistry,
    trustedPublicKeys: options.trustedPublicKeys,
    verifyPackage: verifyPackage ?? null,
    acquireWriteLock,
    allowUnsigned,
    maxZipBytes,
    timeoutMs,
    coreVersion: coreVersion ?? null,
    writeLockOptions,
  };
}

async function readSafeFile(filePath, maxBytes, label) {
  let stat;
  try { stat = await lstat(filePath); } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw stateInvalid(`${label} 不可读取`, error);
  }
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > maxBytes) {
    throw stateInvalid(`${label} 必须是有界普通文件且不得为符号链接`);
  }
  return readFile(filePath);
}

/**
 * Cheap on-disk presence probe for the version the pointer claims to serve.
 * A current.json manifestSha256 match alone is not proof the install is still
 * on disk (crash between rename and pointer write, disk loss, manual cleanup):
 * sync must repair such a node instead of reporting "已是最新".
 *
 * Besides the version directory and manifest.json it walks every declared
 * manifest.files payload name segment with lstat, so a deleted payload, a
 * symlinked payload file or a symlinked parent directory falls back to the
 * existing download + staging + atomic install + rollback path. It never
 * hashes signed content: a complete install remains a cheap no-op, and
 * signature/digest verification stays in installEntry.
 */
async function realFileWithin(base, relative) {
  if (!safeRelativePath(relative)) return false;
  const segments = relative.split('/');
  let current = base;
  for (let index = 0; index < segments.length; index += 1) {
    current = path.join(current, segments[index]);
    let stat;
    try { stat = await lstat(current); } catch (error) {
      if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return false;
      throw stateInvalid(`插件负载 ${relative} 不可读取`, error);
    }
    if (index < segments.length - 1) {
      if (!stat.isDirectory() || stat.isSymbolicLink()) return false;
    } else if (!stat.isFile() || stat.isSymbolicLink()) {
      return false;
    }
  }
  return true;
}

async function installedVersionPresent(root, id, version) {
  const versionRoot = path.join(root, id, version);
  let directoryStat;
  try { directoryStat = await lstat(versionRoot); } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return false;
    throw stateInvalid(`插件 ${id} 的版本目录不可读取`, error);
  }
  if (!directoryStat.isDirectory() || directoryStat.isSymbolicLink()) return false;

  const manifestPath = path.join(versionRoot, 'manifest.json');
  let manifestStat;
  try { manifestStat = await lstat(manifestPath); } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return false;
    throw stateInvalid(`插件 ${id} 的 manifest.json 不可读取`, error);
  }
  if (!manifestStat.isFile() || manifestStat.isSymbolicLink() || manifestStat.size > MAX_MANIFEST_BYTES) {
    return false;
  }
  let manifest;
  try { manifest = JSON.parse((await readFile(manifestPath)).toString('utf8')); } catch { return false; }
  if (!plainObject(manifest) || !plainObject(manifest.files)) return false;
  const declaredPayload = Object.keys(manifest.files);
  if (declaredPayload.length === 0) return false;
  for (const name of declaredPayload) {
    if (!await realFileWithin(versionRoot, name)) return false;
  }
  return true;
}

async function readInstalledManifestHash(root, trustedPublicKeys, entry, ctx) {
  let installed;
  try {
    installed = verifyInstalledPlugin({
      pluginsRoot: root,
      ...(trustedPublicKeys !== undefined ? { trustedPublicKeys } : {}),
      id: entry.id,
      forRuntime: true,
    });
  } catch (error) {
    throw normalizeError(error, 'PLUGIN_SYNC_STATE_INVALID');
  }
  if (!installed || installed.id !== entry.id || installed.version !== entry.version) {
    throw stateInvalid(`插件 ${entry.id} 的已安装版本无法确认`);
  }
  // verifyInstalledPlugin 已逐文件校验 SHA-256 与签名信任；这里再核对未签名
  // 允许策略、兼容性与 manifest 原始字节摘要后才允许“采纳本机版本”。
  if (installed.signatureStatus === 'LOCAL_UNSIGNED' && ctx.allowUnsigned !== true) {
    throw syncError('PLUGIN_SIGNATURE_INVALID',
      `插件 ${entry.id} 的本机版本为未签名包，当前同步策略不允许未签名插件，已保留本机版本`);
  }
  const compatibility = installed.manifest?.compatibility;
  if (compatibility && compatibility.core !== undefined && !ctx.coreVersion) {
    throw syncError('PLUGIN_CORE_VERSION_UNKNOWN',
      `无法读取当前核心版本以检查插件 ${entry.id} 的兼容性，已保留本机版本`);
  }
  let checked;
  try {
    checked = pluginCompatibility(installed.manifest, {
      coreVersion: ctx.coreVersion ?? undefined,
      providerApiVersion: CORE_PLUGIN_API_VERSION,
    });
  } catch (error) {
    throw syncError('PLUGIN_CORE_VERSION_UNKNOWN',
      `无法读取当前核心版本以检查插件 ${entry.id} 的兼容性，已保留本机版本`, { cause: error });
  }
  if (!checked.compatible) {
    throw syncError('PLUGIN_INCOMPATIBLE',
      `插件 ${entry.id} ${installed.version} 与当前核心不兼容：${checked.reasons.map(item => item.message).join('；')}`);
  }
  const bytes = await readSafeFile(path.join(installed.root, 'manifest.json'), MAX_MANIFEST_BYTES,
    `插件 ${entry.id} 的 manifest.json`);
  if (!bytes) throw stateInvalid(`插件 ${entry.id} 的 manifest.json 缺失`);
  return sha256(bytes);
}

async function readPointer(root, id) {
  const directory = path.join(root, id);
  const pointerPath = path.join(directory, 'current.json');
  let stat;
  try { stat = await lstat(pointerPath); } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw stateInvalid(`插件 ${id} 的 current.json 不可读取`, error);
  }
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > MAX_POINTER_BYTES) {
    throw stateInvalid(`插件 ${id} 的 current.json 无效`);
  }
  const raw = await readFile(pointerPath);
  let pointer;
  try { pointer = JSON.parse(raw.toString('utf8')); } catch (error) {
    throw stateInvalid(`插件 ${id} 的 current.json 不是有效 JSON`, error);
  }
  if (!plainObject(pointer) || pointer.id !== id
    || typeof pointer.version !== 'string' || !SAFE_VERSION.test(pointer.version)
    || typeof pointer.enabled !== 'boolean'
    || (pointer.runtimeEnabled !== undefined && pointer.runtimeEnabled !== null
      && typeof pointer.runtimeEnabled !== 'boolean')
    || typeof pointer.installedAt !== 'string' || pointer.installedAt.length > 64
    || typeof pointer.updatedAt !== 'string' || pointer.updatedAt.length > 64
    || (pointer.disabledAt !== undefined && pointer.disabledAt !== null
      && (typeof pointer.disabledAt !== 'string' || pointer.disabledAt.length > 64))
    || (pointer.manifestSha256 !== undefined && pointer.manifestSha256 !== null
      && (typeof pointer.manifestSha256 !== 'string' || !SHA256_HEX.test(pointer.manifestSha256)))) {
    throw stateInvalid(`插件 ${id} 的 current.json 字段无效`);
  }
  return { directory, pointer, raw };
}

const NOT_DISTRIBUTABLE_MESSAGES = Object.freeze({
  RUNTIME_DISABLED: '控制面已停用该插件的运行加载',
  ARCHIVE_MISSING: '控制面缺少该版本的原始插件包归档',
  ARCHIVE_CORRUPT: '控制面插件包归档校验失败',
  ARCHIVE_STATE_INVALID: '控制面插件包归档状态无效',
});

function notDistributable(entry) {
  return {
    code: 'PLUGIN_SYNC_NOT_DISTRIBUTABLE',
    message: NOT_DISTRIBUTABLE_MESSAGES[entry.reason] ?? '控制面当前不可分发该插件包',
  };
}

async function inspectNotDistributable(entry, pointer, ctx) {
  const message = notDistributable(entry);
  if (!pointer) {
    return {
      action: '未分发', code: message.code, message: message.message,
      version: entry.version, previousVersion: null,
    };
  }
  const current = pointer.pointer;
  const runtimeEnabled = current.runtimeEnabled ?? current.enabled;
  const flagsChanged = current.enabled !== entry.enabled || runtimeEnabled !== entry.runtimeEnabled;
  if (current.version === entry.version) {
    let installedHash = current.manifestSha256;
    if (installedHash === undefined || installedHash === null) {
      try {
        installedHash = await readInstalledManifestHash(ctx.root, ctx.trustedPublicKeys, entry, ctx);
      } catch (error) {
        return {
          action: '失败', previousVersion: current.version,
          error: normalizeError(error, 'PLUGIN_SYNC_STATE_INVALID'),
        };
      }
    }
    if (installedHash === entry.manifestSha256) {
      if (!flagsChanged) {
        return { action: '已是最新', pointer, version: current.version, previousVersion: current.version };
      }
      return {
        action: '已应用启停',
        pointer,
        pointerUpdate: { ...current, ...pointerFlags(entry, current), manifestSha256: entry.manifestSha256 },
        version: current.version,
        previousVersion: current.version,
        code: message.code,
        message: message.message,
      };
    }
  }
  // The declared version cannot be distributed; converge only the management
  // flags on the installed pointer, never touch the imported version files.
  if (!flagsChanged) {
    return {
      action: '保留当前版本', code: message.code, message: message.message,
      version: current.version, previousVersion: current.version,
    };
  }
  return {
    action: '已应用启停',
    pointer,
    pointerUpdate: { ...current, ...pointerFlags(entry, current) },
    version: current.version,
    previousVersion: current.version,
    code: message.code,
    message: message.message,
  };
}

async function inspectEntry(entry, ctx) {
  let pointer;
  try { pointer = await readPointer(ctx.root, entry.id); } catch (error) {
    return { action: '失败', error: normalizeError(error, 'PLUGIN_SYNC_STATE_INVALID') };
  }
  if (!entry.distributable) return inspectNotDistributable(entry, pointer, ctx);
  if (!pointer) return { needsInstall: true, pointer: null };
  const current = pointer.pointer;
  const runtimeEnabled = current.runtimeEnabled ?? current.enabled;
  const sameVersion = current.version === entry.version;
  const flagsChanged = current.enabled !== entry.enabled || runtimeEnabled !== entry.runtimeEnabled;
  if (sameVersion && current.manifestSha256 === entry.manifestSha256) {
    // The pointer digest matching the declaration is not proof the install is
    // still on disk. A vanished version directory, manifest.json or any
    // declared payload file (including a symlink replacement) must re-download
    // and reinstall rather than report "已是最新". A failed repair attempt
    // keeps the previous pointer because installEntry only writes files/pointer
    // after the full download+verify succeeds.
    if (!await installedVersionPresent(ctx.root, entry.id, current.version)) {
      return { needsInstall: true, pointer, previousVersion: current.version };
    }
    if (!flagsChanged) {
      return { action: '已是最新', pointer, entry, version: entry.version, previousVersion: entry.version };
    }
    return {
      action: '已应用启停',
      pointer,
      entry,
      version: entry.version,
      previousVersion: entry.version,
      pointerUpdate: { ...current, ...pointerFlags(entry, current) },
    };
  }
  if (sameVersion && (current.manifestSha256 === undefined || current.manifestSha256 === null)) {
    if (!await installedVersionPresent(ctx.root, entry.id, current.version)) {
      return { needsInstall: true, pointer, previousVersion: current.version };
    }
    let installedHash;
    try {
      installedHash = await readInstalledManifestHash(ctx.root, ctx.trustedPublicKeys, entry, ctx);
    } catch (error) {
      return { action: '失败', error: normalizeError(error, 'PLUGIN_SYNC_STATE_INVALID') };
    }
    if (installedHash !== entry.manifestSha256) {
      return {
        action: '失败',
        error: syncError('PLUGIN_SYNC_VERSION_CONFLICT',
          `插件 ${entry.id} 已安装版本 ${entry.version} 的清单摘要与控制面声明不一致，已保留本机版本`),
      };
    }
    return {
      action: '采纳本机版本',
      pointer,
      entry,
      version: entry.version,
      previousVersion: entry.version,
      pointerUpdate: {
        ...current,
        ...pointerFlags(entry, current),
        manifestSha256: entry.manifestSha256,
      },
    };
  }
  if (sameVersion) {
    return {
      action: '失败',
      error: syncError('PLUGIN_SYNC_VERSION_CONFLICT',
        `插件 ${entry.id} 的已安装版本 ${entry.version} 与控制面声明摘要不一致，且版本目录不可覆盖，已保留本机版本`),
    };
  }
  return { needsInstall: true, pointer, previousVersion: current.version };
}

function pointerFlags(entry, current) {
  const timestamp = new Date().toISOString();
  const runtimeEnabled = entry.runtimeEnabled;
  const disabledAt = entry.enabled
    ? null
    : (current.disabledAt !== undefined && current.disabledAt !== null ? current.disabledAt : timestamp);
  return {
    enabled: entry.enabled,
    runtimeEnabled,
    updatedAt: timestamp,
    disabledAt,
  };
}

function canonicalPackagePath(entry, nodeId) {
  return `${PLUGIN_SYNC_DEFAULT_DOWNLOAD_PREFIX}${encodeURIComponent(nodeId)}`
    + `/${encodeURIComponent(entry.id)}/${encodeURIComponent(entry.version)}/package`;
}

/**
 * Only the dedicated private package endpoint is allowed, and it must bind the
 * authenticated node identity in the path: GET
 * /api/agent/v1/plugins/{nodeId}/{id}/{version}/package. The heartbeat normally
 * supplies this exact same-origin path; if omitted the canonical one is used.
 * Absolute URLs, other paths, query strings and fragments are rejected.
 */
function resolveDownloadUrl(entry, ctx) {
  const expected = canonicalPackagePath(entry, ctx.nodeId);
  const candidate = entry.downloadPath ?? expected;
  if (typeof candidate !== 'string' || !candidate.startsWith('/') || candidate.startsWith('//')
    || candidate.length > MAX_URL_LENGTH || CONTROL_CHARACTERS.test(candidate)
    || candidate.includes('\\') || /\s/.test(candidate)) {
    throw syncError('PLUGIN_SYNC_DOWNLOAD_URL_INVALID', `插件 ${entry.id} 的下载地址无效`);
  }
  let url;
  try { url = new URL(candidate, ctx.origin); } catch (error) {
    throw syncError('PLUGIN_SYNC_DOWNLOAD_URL_INVALID', `插件 ${entry.id} 的下载地址无效`, { cause: error });
  }
  if (url.origin !== ctx.origin || url.search || url.hash || url.pathname !== expected) {
    throw syncError('PLUGIN_SYNC_DOWNLOAD_URL_INVALID',
      `插件 ${entry.id} 的下载地址必须精确指向本节点插件包端点，禁止跨源、查询参数或越界`);
  }
  return url;
}

async function resolveToken(getToken) {
  let token;
  try { token = await getToken(); } catch (error) {
    throw syncError('AUTH_REQUIRED', '节点身份凭据不可用，无法下载插件包', { cause: error });
  }
  if (typeof token !== 'string' || !token || token.length > MAX_TOKEN_CHARS
    || CONTROL_CHARACTERS.test(token) || !SAFE_TOKEN.test(token)) {
    throw syncError('AUTH_REQUIRED', '节点身份凭据不可用，无法下载插件包');
  }
  return token;
}

const NETWORK_ERROR_CODES = new Set([
  'ECONNREFUSED', 'ECONNRESET', 'ENOTFOUND', 'EAI_AGAIN', 'ETIMEDOUT', 'EPIPE',
  'EHOSTUNREACH', 'ENETUNREACH', 'ENETDOWN', 'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT', 'UND_ERR_SOCKET', 'UND_ERR_CLOSED',
]);

/** Connection/timeout failures mean the control plane is unreachable (offline). */
function isNetworkFailure(error) {
  if (!error) return false;
  if (error.name === 'AbortError' || error.name === 'TimeoutError') return true;
  if (typeof error.code === 'string'
    && (NETWORK_ERROR_CODES.has(error.code) || error.code.startsWith('UND_ERR_'))) return true;
  // undici reports DNS/TCP/TLS failures as TypeError("fetch failed").
  if (error.name === 'TypeError') return true;
  if (error.cause && error.cause !== error) return isNetworkFailure(error.cause);
  return false;
}

async function downloadPackage({ url, token, fetchImpl, maxBytes, timeoutMs, entry }) {
  let response;
  try {
    response = await fetchImpl(url.href, {
      method: 'GET',
      redirect: 'error',
      headers: {
        authorization: `Bearer ${token}`,
        accept: 'application/zip, application/octet-stream',
        'cache-control': 'no-store',
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    if (isNetworkFailure(error)) {
      throw syncError('PLUGIN_SYNC_OFFLINE', '控制面不可达或请求超时，已保留当前插件', {
        cause: error, retryable: true,
      });
    }
    throw syncError('PLUGIN_SYNC_DOWNLOAD_FAILED', '控制面插件包下载失败，已保留当前插件', { cause: error });
  }
  if (!response || typeof response !== 'object' || typeof response.status !== 'number') {
    throw syncError('PLUGIN_SYNC_DOWNLOAD_FAILED', '控制面插件包响应无效，已保留当前插件');
  }
  if (response.status !== 200) {
    if (response.status === 401 || response.status === 403) {
      throw syncError('AUTH_REQUIRED', '节点身份认证失败，无法下载插件包（已保留当前插件）');
    }
    if (response.status === 404) {
      throw syncError('PLUGIN_SYNC_DOWNLOAD_FAILED', `控制面未提供插件 ${entry.id} ${entry.version} 的插件包，已保留当前插件`);
    }
    throw syncError('PLUGIN_SYNC_DOWNLOAD_FAILED',
      `控制面插件包下载失败（HTTP ${response.status}），已保留当前插件`, {
        retryable: response.status === 429 || response.status >= 500,
      });
  }
  const headerManifestSha256 = response.headers?.get?.('x-plugin-manifest-sha256');
  if (typeof headerManifestSha256 === 'string' && headerManifestSha256
    && headerManifestSha256 !== entry.manifestSha256) {
    throw syncError('PLUGIN_SYNC_MANIFEST_SHA_MISMATCH',
      `插件 ${entry.id} ${entry.version} 的响应清单摘要与声明不一致，已保留当前插件`);
  }
  const headerPackageSha256 = response.headers?.get?.('x-plugin-package-sha256');
  if (typeof headerPackageSha256 === 'string' && headerPackageSha256
    && entry.packageSha256 !== undefined && headerPackageSha256 !== entry.packageSha256) {
    throw syncError('PLUGIN_SYNC_PACKAGE_SHA_MISMATCH',
      `插件 ${entry.id} ${entry.version} 的响应安装包摘要与声明不一致，已保留当前插件`);
  }
  const declaredLength = response.headers?.get?.('content-length');
  if (typeof declaredLength === 'string' && declaredLength) {
    const length = Number(declaredLength);
    if (Number.isFinite(length) && length > maxBytes) {
      throw syncError('PLUGIN_SYNC_DOWNLOAD_TOO_LARGE', `插件包超过下载限额（${maxBytes} 字节），已保留当前插件`);
    }
  }
  let buffer;
  try {
    if (response.body && typeof response.body.getReader === 'function') {
      const reader = response.body.getReader();
      const chunks = [];
      let total = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        const chunk = Buffer.isBuffer(value) ? value : Buffer.from(value);
        total += chunk.length;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw syncError('PLUGIN_SYNC_DOWNLOAD_TOO_LARGE',
            `插件包超过下载限额（${maxBytes} 字节），已保留当前插件`);
        }
        chunks.push(chunk);
      }
      buffer = Buffer.concat(chunks);
    } else if (typeof response.arrayBuffer === 'function') {
      buffer = Buffer.from(await response.arrayBuffer());
      if (buffer.length > maxBytes) {
        throw syncError('PLUGIN_SYNC_DOWNLOAD_TOO_LARGE',
          `插件包超过下载限额（${maxBytes} 字节），已保留当前插件`);
      }
    } else {
      throw syncError('PLUGIN_SYNC_DOWNLOAD_FAILED', '控制面插件包响应无效，已保留当前插件');
    }
  } catch (error) {
    if (error instanceof AgentError) throw error;
    throw syncError('PLUGIN_SYNC_DOWNLOAD_FAILED', '控制面插件包读取失败，已保留当前插件', {
      cause: error, retryable: isNetworkFailure(error),
    });
  }
  if (buffer.length === 0) {
    throw syncError('PLUGIN_SYNC_DOWNLOAD_FAILED', '控制面插件包为空，已保留当前插件');
  }
  return buffer;
}

async function loadDefaultVerifier() {
  if (cachedDefaultVerifier) return cachedDefaultVerifier;
  let module;
  try { module = await import('../../../server/src/services/plugin-packages.js'); } catch (error) {
    throw syncError('PLUGIN_SYNC_VALIDATOR_UNAVAILABLE', '共享插件包校验模块不可用，已拒绝安装（不会回退到宽松校验）', { cause: error });
  }
  const verify = module.verifyPluginPackageBytes;
  if (typeof verify !== 'function') {
    throw syncError('PLUGIN_SYNC_VALIDATOR_UNAVAILABLE',
      '缺少共享插件包校验接口 verifyPluginPackageBytes，已拒绝安装（不会回退到宽松校验）');
  }
  cachedDefaultVerifier = verify;
  return verify;
}

function safeRelativePath(value) {
  if (typeof value !== 'string' || !value || value.length > 1024 || value.includes('\\')
    || CONTROL_CHARACTERS.test(value) || value.startsWith('/') || value.endsWith('/')
    || /^[A-Za-z]:/.test(value)) return false;
  return value.split('/').every(segment => segment && segment !== '.' && segment !== '..');
}

function normalizeVerifiedPackage(verified, entry) {
  if (!plainObject(verified) || !plainObject(verified.manifest) || !Array.isArray(verified.entries)) {
    throw syncError('PLUGIN_SYNC_PACKAGE_INVALID', `插件 ${entry.id} 的校验结果无效`);
  }
  const manifest = verified.manifest;
  if (manifest.id !== entry.id || manifest.version !== entry.version) {
    throw syncError('PLUGIN_SYNC_PACKAGE_INVALID', `插件 ${entry.id} 的清单身份与声明不一致`);
  }
  const files = new Map();
  let total = 0;
  for (const item of verified.entries) {
    if (!plainObject(item) || !safeRelativePath(item.name)) {
      throw syncError('PLUGIN_ZIP_UNSAFE', '插件包包含不安全路径');
    }
    if (files.has(item.name)) throw syncError('PLUGIN_ZIP_UNSAFE', '插件包包含重复路径');
    const content = Buffer.isBuffer(item.content) ? item.content
      : item.content instanceof Uint8Array ? Buffer.from(item.content) : null;
    if (!content) throw syncError('PLUGIN_SYNC_PACKAGE_INVALID', '插件包条目内容无效');
    total += content.length;
    if (total > MAX_TOTAL_UNCOMPRESSED_BYTES) {
      throw syncError('PLUGIN_ZIP_BOMB', '插件包总解压大小超过限制');
    }
    files.set(item.name, content);
  }
  if (verified.manifestSha256 !== undefined && verified.manifestSha256 !== entry.manifestSha256) {
    throw syncError('PLUGIN_SYNC_MANIFEST_SHA_MISMATCH',
      `插件 ${entry.id} ${entry.version} 的清单摘要与控制面声明不一致，已保留当前插件`);
  }
  if (verified.signatureStatus !== undefined && entry.signatureStatus !== undefined
    && verified.signatureStatus !== entry.signatureStatus) {
    throw syncError('PLUGIN_SYNC_SIGNATURE_STATUS_MISMATCH',
      `插件 ${entry.id} ${entry.version} 的签名状态与声明不一致，已保留当前插件`);
  }
  if (verified.signatureKeyId !== undefined && verified.signatureKeyId !== null
    && entry.signatureKeyId !== undefined && verified.signatureKeyId !== entry.signatureKeyId) {
    throw syncError('PLUGIN_SYNC_SIGNATURE_KEY_MISMATCH',
      `插件 ${entry.id} ${entry.version} 的签名密钥与声明不一致，已保留当前插件`);
  }
  const manifestEntry = files.get('manifest.json');
  if (!manifestEntry) throw syncError('PLUGIN_MANIFEST_INVALID', '插件包缺少 manifest.json');
  if (sha256(manifestEntry) !== entry.manifestSha256) {
    throw syncError('PLUGIN_SYNC_MANIFEST_SHA_MISMATCH',
      `插件 ${entry.id} ${entry.version} 的清单摘要与控制面声明不一致，已保留当前插件`);
  }
  if (manifest.version !== entry.version) {
    throw syncError('PLUGIN_SYNC_PACKAGE_INVALID', `插件 ${entry.id} 的清单版本与声明不一致`);
  }
  const manifestFiles = plainObject(manifest.files) ? manifest.files : {};
  const expected = Object.keys(manifestFiles).filter(name => !['manifest.json', 'manifest.sig'].includes(name)).sort();
  const payload = [...files.keys()].filter(name => !['manifest.json', 'manifest.sig'].includes(name)).sort();
  if (expected.length === 0 || expected.length !== payload.length
    || expected.some((name, index) => name !== payload[index])) {
    throw syncError('PLUGIN_FILES_MISMATCH', '插件文件清单与插件包内容不一致');
  }
  for (const name of expected) {
    if (manifestFiles[name] !== sha256(files.get(name))) {
      throw syncError('PLUGIN_FILE_HASH_MISMATCH', `插件文件 ${name} 摘要与清单不一致`);
    }
  }
  if (manifest.signature === 'local-unsigned') {
    if (files.has('manifest.sig')) throw syncError('PLUGIN_SIGNATURE_INVALID', '本地未签名插件不得包含 manifest.sig');
  } else if (!files.has('manifest.sig')) {
    throw syncError('PLUGIN_SIGNATURE_INVALID', '插件包缺少 manifest.sig');
  }
  return { manifest, files };
}

async function assertRealDirectory(directory, label) {
  let stat;
  try { stat = await lstat(directory); } catch (error) {
    if (error?.code === 'ENOENT') return false;
    throw stateInvalid(`${label} 不可读取`, error);
  }
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    throw stateInvalid(`${label} 必须是非符号链接目录`);
  }
  return true;
}

async function prepareRoot(pluginDir) {
  let stat;
  try { stat = await lstat(pluginDir); } catch (error) {
    if (error?.code !== 'ENOENT') throw stateInvalid('插件目录不可读取', error);
    await mkdir(pluginDir, { recursive: true, mode: 0o700 });
    stat = await lstat(pluginDir);
  }
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    throw stateInvalid('插件目录必须是非符号链接目录');
  }
  return realpath(pluginDir);
}

async function preparePluginDirectory(root, id) {
  const directory = path.join(root, id);
  if (!await assertRealDirectory(directory, `插件 ${id} 目录`)) {
    await mkdir(directory, { mode: 0o700 });
  }
  return directory;
}

async function writeFileSynced(filePath, content) {
  const handle = await open(filePath, 'wx', 0o600);
  try {
    await handle.writeFile(content);
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function writeAtomicText(directory, filename, text) {
  const temporary = path.join(directory, `.${filename.replace(/\.json$/, '')}-${randomUUID()}.tmp`);
  try {
    await writeFileSynced(temporary, text);
    await rename(temporary, path.join(directory, filename));
  } catch (error) {
    await rm(temporary, { force: true }).catch(() => {});
    throw error;
  }
}

async function writeAtomicJson(directory, filename, value) {
  await writeAtomicText(directory, filename, `${JSON.stringify(value, null, 2)}\n`);
}

async function stagePackage(directory, files) {
  const staging = path.join(directory, `.staging-${randomUUID()}`);
  await mkdir(staging, { mode: 0o700 });
  try {
    for (const [name, content] of files) {
      const destination = path.join(staging, name);
      await mkdir(path.dirname(destination), { recursive: true, mode: 0o700 });
      await writeFileSynced(destination, content);
    }
    return staging;
  } catch (error) {
    await rm(staging, { recursive: true, force: true }).catch(() => {});
    throw error;
  }
}

async function installEntry(entry, ctx) {
  const verify = ctx.verifyPackage ?? await loadDefaultVerifier();
  const url = resolveDownloadUrl(entry, ctx);
  const token = await resolveToken(ctx.getToken);
  const zip = await downloadPackage({
    url, token, fetchImpl: ctx.fetchImpl, maxBytes: ctx.maxZipBytes, timeoutMs: ctx.timeoutMs, entry,
  });
  if (entry.packageSizeBytes !== undefined && zip.length !== entry.packageSizeBytes) {
    throw syncError('PLUGIN_SYNC_SIZE_MISMATCH',
      `插件 ${entry.id} ${entry.version} 的下载大小与声明不一致，已保留当前插件`);
  }
  if (entry.packageSha256 !== undefined && sha256(zip) !== entry.packageSha256) {
    throw syncError('PLUGIN_SYNC_PACKAGE_SHA_MISMATCH',
      `插件 ${entry.id} ${entry.version} 的安装包摘要与控制面声明不一致，已保留当前插件`);
  }
  // 已声明为未签名的条目才允许 allowUnsigned；签名包始终强制验签。
  const allowUnsigned = ctx.allowUnsigned && entry.signatureStatus === 'LOCAL_UNSIGNED';
  let verified;
  try {
    verified = await verify(zip, {
      trustedPublicKeys: ctx.trustedPublicKeys,
      allowUnsigned,
      coreVersion: ctx.coreVersion ?? undefined,
      expectedId: entry.id,
      expectedVersion: entry.version,
      expectedManifestSha256: entry.manifestSha256,
    });
  } catch (error) {
    throw normalizeError(error, 'PLUGIN_SYNC_PACKAGE_INVALID');
  }
  const { manifest, files } = normalizeVerifiedPackage(verified, entry);
  const directory = await preparePluginDirectory(ctx.root, entry.id);
  const destination = path.join(directory, entry.version);
  const timestamp = new Date().toISOString();
  let pointer = null;
  try { pointer = await readPointer(ctx.root, entry.id); } catch (error) {
    throw normalizeError(error, 'PLUGIN_SYNC_STATE_INVALID');
  }
  const previous = pointer?.pointer ?? null;
  const staging = await stagePackage(directory, files);
  let staleBackup = null;
  let installed = false;
  try {
    // Integrity re-check of what is about to be published, then an atomic
    // same-filesystem rename. A leftover version directory from a crashed
    // previous sync is moved aside instead of overwritten.
    for (const [name, digest] of Object.entries(manifest.files)) {
      const staged = path.join(staging, name);
      const bytes = await readFile(staged);
      if (sha256(bytes) !== digest) {
        throw syncError('PLUGIN_FILE_HASH_MISMATCH', `插件暂存文件 ${name} 摘要校验失败`);
      }
    }
    if (await lstat(destination).then(() => true, error => {
      if (error?.code === 'ENOENT') return false;
      throw error;
    })) {
      staleBackup = path.join(directory, `.stale-${randomUUID()}`);
      await rename(destination, staleBackup);
    }
    await rename(staging, destination);
    installed = true;
    const runtimeEnabled = entry.runtimeEnabled;
    const disabledAt = entry.enabled
      ? null
      : (previous?.disabledAt ?? timestamp);
    const nextPointer = {
      id: entry.id,
      version: entry.version,
      enabled: entry.enabled,
      runtimeEnabled,
      manifestSha256: entry.manifestSha256,
      installedAt: previous?.installedAt ?? timestamp,
      updatedAt: timestamp,
      disabledAt,
    };
    await writeAtomicJson(directory, 'current.json', nextPointer);
    return {
      action: previous?.version ? '已更新' : '已安装',
      directory,
      destination,
      previousRaw: pointer?.raw ?? null,
      createdVersionDir: destination,
      staleBackup,
      version: entry.version,
      previousVersion: previous?.version ?? null,
      enabled: entry.enabled,
      runtimeEnabled,
    };
  } catch (error) {
    if (installed) await rm(destination, { recursive: true, force: true }).catch(() => {});
    if (staleBackup) await rename(staleBackup, destination).catch(() => {});
    throw normalizeError(error, 'PLUGIN_SYNC_INSTALL_FAILED');
  } finally {
    await rm(staging, { recursive: true, force: true }).catch(() => {});
  }
}

async function resolveTrustedPublicKeys(root, explicit) {
  if (explicit !== undefined && explicit !== null) return explicit;
  const fromEnv = process.env.PLUGIN_TRUSTED_PUBLIC_KEYS;
  if (fromEnv) {
    try { return JSON.parse(fromEnv); } catch (error) {
      throw configInvalid('PLUGIN_TRUSTED_PUBLIC_KEYS JSON 无效', error);
    }
  }
  const keyFile = path.resolve(root, '..', 'control', 'plugin-trusted-public-keys.json');
  const bytes = await readSafeFile(keyFile, MAX_TRUST_FILE_BYTES, '插件受信公钥文件');
  if (!bytes) return [];
  try { return JSON.parse(bytes.toString('utf8')); } catch (error) {
    throw configInvalid('插件受信公钥文件 JSON 无效', error);
  }
}

function summarize(results, extra = {}) {
  const failed = results.filter(item => item.action === '失败');
  const offline = results.filter(item => item.action === '离线保留');
  const ok = !extra.code && failed.length === 0 && offline.length === 0;
  let state;
  if (results.length === 0) state = '无插件声明';
  else if (failed.length === 0 && offline.length === 0) state = '同步完成';
  else if (failed.length === 0) state = '离线保留当前插件';
  else state = '部分失败';
  return { ok, state, results, ...extra };
}

async function reloadRegistry(ctx) {
  try {
    const loaded = await reloadExternalPlugins(ctx.root, {
      registry: ctx.registry,
      ...(ctx.trustedPublicKeys !== undefined ? { trustedPublicKeys: ctx.trustedPublicKeys } : {}),
    });
    return { ok: true, loaded };
  } catch (error) {
    return {
      ok: false,
      error: syncError('PLUGIN_SYNC_RELOAD_FAILED',
        '外部插件重载失败，已回滚本次变更并保留原插件状态', { cause: error }),
    };
  }
}

/**
 * One plugin is one transaction: pointer switch + registry reload. If the
 * reload fails, only this plugin's pointer/files are rolled back to the exact
 * previous state; other declared plugins are handled independently so a single
 * broken package can never force an implicit multi-plugin rollback.
 */
async function applyPointerChange(entry, ctx, inspected) {
  const pointer = inspected.pointer;
  try {
    await writeAtomicJson(pointer.directory, 'current.json', inspected.pointerUpdate);
  } catch (error) {
    throw normalizeError(error, 'PLUGIN_SYNC_INSTALL_FAILED');
  }
  const reload = await reloadRegistry(ctx);
  if (!reload.ok) {
    await rollbackTouched([{
      directory: pointer.directory,
      previousRaw: pointer.raw,
      createdVersionDir: null,
      staleBackup: null,
    }]);
    await reloadRegistry(ctx);
    throw reload.error;
  }
  return {
    loaded: reload.loaded,
    result: {
      id: entry.id,
      action: inspected.action,
      version: inspected.version,
      previousVersion: inspected.previousVersion ?? inspected.version,
      enabled: inspected.pointerUpdate.enabled,
      runtimeEnabled: inspected.pointerUpdate.runtimeEnabled,
    },
  };
}

async function applyInstall(entry, ctx) {
  const installed = await installEntry(entry, ctx);
  const reload = await reloadRegistry(ctx);
  if (!reload.ok) {
    await rollbackTouched([installed]);
    await reloadRegistry(ctx);
    throw reload.error;
  }
  if (installed.staleBackup) {
    await rm(installed.staleBackup, { recursive: true, force: true }).catch(() => {});
  }
  return {
    loaded: reload.loaded,
    result: {
      id: entry.id,
      action: installed.action,
      version: installed.version,
      previousVersion: installed.previousVersion,
      enabled: installed.enabled,
      runtimeEnabled: installed.runtimeEnabled,
    },
  };
}

async function runDeclaredPlugins(options) {
  const ctx = normalizeOptions(options);
  const declaration = parseDeclaration(options.declaration, { maxZipBytes: ctx.maxZipBytes });
  // Declaration absence never means uninstall: only declared ids are touched.
  if (declaration.entries.length === 0) {
    return { ok: true, state: '无插件声明', results: [], generation: declaration.generation };
  }
  const root = await prepareRoot(ctx.pluginDir);
  ctx.root = root;
  if (ctx.trustedPublicKeys === undefined) {
    ctx.trustedPublicKeys = await resolveTrustedPublicKeys(root, undefined);
  }
  const ordered = [...declaration.entries].sort((left, right) => left.id.localeCompare(right.id, 'en'));
  const results = [];
  let loaded;
  for (const entry of ordered) {
    let releaseWriteLock = null;
    try {
      // The kernel mutex starts before the first pointer read and covers the
      // complete inspect -> install/toggle -> rollback -> reload transaction.
      releaseWriteLock = await ctx.acquireWriteLock(ctx.root, entry.id, ctx.writeLockOptions);
      const inspected = await inspectEntry(entry, ctx);
      if (inspected.error) {
        results.push(outcomeForError(entry, inspected.error, inspected.previousVersion ?? null));
        continue;
      }
      if (inspected.pointerUpdate) {
        try {
          const applied = await applyPointerChange(entry, ctx, inspected);
          results.push({
            ...applied.result,
            ...(inspected.code ? { code: inspected.code, message: inspected.message } : {}),
          });
          loaded = applied.loaded;
        } catch (error) {
          results.push(outcomeForError(entry, error, inspected.previousVersion ?? null));
        }
        continue;
      }
      if (!inspected.needsInstall) {
        results.push({
          id: entry.id,
          action: inspected.action ?? '已是最新',
          version: inspected.version ?? entry.version,
          previousVersion: inspected.previousVersion ?? null,
          enabled: entry.enabled,
          runtimeEnabled: entry.runtimeEnabled,
          ...(inspected.code ? { code: inspected.code, message: inspected.message } : {}),
        });
        continue;
      }
      try {
        const applied = await applyInstall(entry, ctx);
        results.push(applied.result);
        loaded = applied.loaded;
      } catch (error) {
        results.push(outcomeForError(entry, error, inspected.previousVersion ?? null));
      }
    } catch (error) {
      // Lock contention/timeout is one plugin's safe failure and never stops
      // the main loop or another plugin's independent transaction.
      results.push(outcomeForError(entry, error, null));
    } finally {
      if (releaseWriteLock) {
        try {
          await releaseWriteLock();
        } catch (error) {
          // A failed release is normalized into this entry's result and never
          // escapes as a whole-sync PLUGIN_SYNC_INTERNAL_ERROR. If the entry
          // already produced a result, replace it instead of reporting two
          // outcomes (or faking a success whose lock was not released).
          const failure = outcomeForError(entry, error, null);
          const index = results.findIndex(item => item.id === entry.id);
          if (index === -1) results.push(failure);
          else results[index] = failure;
        }
      }
    }
  }
  return summarize(results, {
    generation: declaration.generation,
    ...(loaded !== undefined ? { loaded } : {}),
  });
}

function outcomeForError(entry, error, previousVersion) {
  const normalized = normalizeError(error, 'PLUGIN_SYNC_INSTALL_FAILED');
  const offline = normalized.code === 'PLUGIN_SYNC_OFFLINE';
  return {
    id: entry.id,
    action: offline ? '离线保留' : '失败',
    version: previousVersion ?? entry.version,
    previousVersion,
    enabled: entry.enabled,
    runtimeEnabled: entry.runtimeEnabled,
    code: normalized.code,
    message: normalized.message,
    retryable: normalized.retryable,
  };
}

async function rollbackTouched(touched) {
  for (const item of [...touched].reverse()) {
    try {
      if (item.previousRaw === null || item.previousRaw === undefined) {
        await unlink(path.join(item.directory, 'current.json')).catch(() => {});
      } else {
        await writeAtomicText(item.directory, 'current.json', item.previousRaw.toString('utf8'));
      }
    } catch { /* Best-effort rollback; the loader keeps its previous registry. */ }
    try {
      if (item.createdVersionDir) await rm(item.createdVersionDir, { recursive: true, force: true });
    } catch { /* Best-effort cleanup. */ }
    try {
      if (item.staleBackup) await rename(item.staleBackup, item.createdVersionDir);
    } catch { /* Best-effort recovery of a pre-existing orphan directory. */ }
  }
}

function enqueue(root, task) {
  const previous = syncChains.get(root) ?? Promise.resolve();
  const execution = previous.then(task, task);
  syncChains.set(root, execution.catch(() => {}));
  return execution;
}

/**
 * Synchronize installed external plugins with the control-plane `pluginSync`
 * declaration. Downloads pinned packages with node-identity authentication,
 * reuses the manager-owned ZIP/manifest/signature/compatibility verification,
 * stages files, atomically switches `current.json`, then atomically reloads the
 * external loader registry. Every failure is reported as data and the previous
 * installed/runtime state is preserved; this function never throws, so the
 * Agent main loop is never taken down by a plugin sync error.
 *
 * @param {object} options see module documentation / caller contract
 * @returns {Promise<{ok: boolean, state: string, results: object[], [key: string]: any}>}
 */
export async function syncAgentPlugins(options) {
  try {
    const root = typeof options?.pluginDir === 'string' ? path.resolve(options.pluginDir) : null;
    if (!root) return summarize([], { code: 'PLUGIN_SYNC_CONFIG_INVALID', message: '插件同步参数无效' });
    return await enqueue(root, () => runDeclaredPlugins(options));
  } catch (error) {
    const normalized = normalizeError(error, 'PLUGIN_SYNC_INTERNAL_ERROR');
    return summarize([], {
      code: normalized.code,
      message: normalized.message,
      retryable: normalized.retryable,
    });
  }
}
