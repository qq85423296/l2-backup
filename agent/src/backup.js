import path from 'node:path';
import { createHash, createHmac, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';
import { chmod, lstat, mkdir, mkdtemp, open, readdir, realpath, rename, rm, utimes } from 'node:fs/promises';
import { AgentError } from './errors.js';
import { fsyncDirectory, hashFile, pathLstat, readJson, sleep, writeJsonAtomic } from './fs-utils.js';
import { assertDirectoryCapacity } from './capacity.js';
import {
  assertNoSymlinkComponents,
  assertRelativePath,
  canonicalSource,
  canonicalSourceRoots,
  isWithin,
  regularFileOpenFlags,
  safeJoin,
} from './paths.js';
import {
  assertVersionId,
  encryptionContext,
  parseMasterKey,
  unwrapDataKey,
  wrapDataKey,
} from './crypto.js';
import { LocalFsProvider } from './local-fs.js';
import { supportsProviderCapability } from './provider-capabilities.js';
import { compileGlob, normalizeFilters } from './config.js';
import { validateBackupEntryName } from './backup-zip.js';

const MAX_MANIFEST_BYTES = 64 * 1024 * 1024;

/**
 * 公开版本摘要（成功事件 / 命令回执）预算。条数上限与中心逐事件校验
 * （manifest、objects 各 10000 条）一致；字节上限保证单个终态事件连同
 * JSON 包络仍远小于中心 6 MiB 请求体上限。预算触发截断时必须置
 * manifestTruncated / objectsTruncated，禁止把部分摘要当作全量上报。
 */
export const PUBLIC_VERSION_LIMITS = Object.freeze({
  manifestMaxEntries: 10_000,
  manifestMaxBytes: 1536 * 1024,
  objectsMaxEntries: 10_000,
  objectsMaxBytes: 2048 * 1024,
});

/**
 * 按条数与字节预算保留 JSON 数组稳定前缀。字节计数直接按最终 JSON
 * 形态累计：包含数组括号与条目间逗号，不用近似值，保证预算外的摘要
 * 连同包络仍在宣称的上限内。
 */
export function boundJsonArrayPrefix(entries, maxEntries, maxBytes) {
  const bounded = [];
  let bytes = 2;
  for (const entry of entries) {
    const entryBytes = Buffer.byteLength(JSON.stringify(entry));
    const separator = bounded.length > 0 ? 1 : 0;
    if (bounded.length >= maxEntries || bytes + separator + entryBytes > maxBytes) break;
    bounded.push(entry);
    bytes += separator + entryBytes;
  }
  return bounded;
}

/**
 * 备份时就固定的全量对象证据：全部对象按稳定顺序投影为
 * [path, sizeBytes, sha256]（descriptor.json 不参与，其在备份期没有
 * 密封摘要），取规范化 JSON 的 SHA-256；bytes 为非 descriptor 对象的
 * 字节合计（任一对象缺 sizeBytes 时为 null）。截断回执必须凭该证据
 * 在控制面核验整批完成，不依赖下载期自报总数。
 */
export function objectsEvidenceDigest(records) {
  const canonical = JSON.stringify(records);
  return `sha256:${createHash('sha256').update(`backup-objects-evidence/v1\0${canonical}`).digest('hex')}`;
}

export function backupObjectsEvidence(objects) {
  let bytes = 0;
  let bytesComplete = true;
  const records = objects
    .map((object) => {
      if (object.kind !== 'descriptor') {
        if (Number.isSafeInteger(object.sizeBytes)) bytes += object.sizeBytes;
        else bytesComplete = false;
      }
      return object;
    })
    .filter((object) => object.kind !== 'descriptor')
    .map((object) => [
      object.path,
      Number.isSafeInteger(object.sizeBytes) ? object.sizeBytes : null,
      /^sha256:[a-f0-9]{64}$/.test(object.sha256 || '') ? object.sha256 : null,
    ]);
  return {
    total: objects.length,
    digest: objectsEvidenceDigest(records),
    bytes: bytesComplete ? bytes : null,
  };
}

function providerDisplayRoot(provider) {
  return provider.displayRoot || provider.root || null;
}

async function readDescriptorIfPresent(provider, versionId, operationContext = null) {
  if (typeof provider.readDescriptorIfPresent === 'function') return provider.readDescriptorIfPresent(versionId, { operationContext });
  try {
    return await provider.readDescriptor(versionId, { operationContext });
  } catch (error) {
    if (error?.code === 'VERSION_NOT_FOUND') return null;
    throw error;
  }
}

async function openDefaultProvider(repositoryRoot) {
  return LocalFsProvider.open(repositoryRoot);
}

function statSignature(stat) {
  return [stat.dev, stat.ino, stat.size, stat.mtimeMs, stat.ctimeMs, stat.mode].join(':');
}

function assertStableStat(before, after, file) {
  if (statSignature(before) !== statSignature(after)) {
    throw new AgentError('SOURCE_CHANGED', `源文件在稳定窗口或读取期间发生变化: ${file}`);
  }
}

export function publicVersion(result, repositoryRoot) {
  const manifest = boundJsonArrayPrefix(result.manifest.entries.map((entry) => ({
    type: entry.type,
    path: entry.path,
    ...(entry.type === 'file' ? { size: entry.size, plaintextDigest: entry.plaintextDigest } : {}),
    mode: entry.mode,
    mtimeMs: entry.mtimeMs,
  })), PUBLIC_VERSION_LIMITS.manifestMaxEntries, PUBLIC_VERSION_LIMITS.manifestMaxBytes);
  const manifestTruncated = manifest.length !== result.manifest.entries.length;
  const objectsReport = backupObjectsManifest(result);
  return {
    versionId: result.versionId,
    runId: result.runId,
    nodeId: result.nodeId,
    taskId: result.taskId,
    createdAt: result.createdAt,
    sizeBytes: result.sizeBytes,
    fileCount: result.fileCount,
    verification: '强核验',
    verificationLevel: 'FULL_READBACK_SHA256',
    manifestDigest: result.manifestDigest,
    manifestCiphertextDigest: result.manifestCiphertextDigest,
    manifest,
    manifestTruncated,
    objects: objectsReport.objects,
    objectsTruncated: objectsReport.truncated,
    objectsTotal: objectsReport.total,
    objectsDigest: objectsReport.digest,
    ...(Number.isSafeInteger(objectsReport.bytes) ? { objectsBytes: objectsReport.bytes } : {}),
    summary: result.summary,
    repositoryRoot,
    ...(result.descriptor?.encryption !== undefined ? {
      encrypted: result.descriptor.encrypted,
      encryption: result.descriptor.encryption,
    } : {}),
    ...(result.descriptor?.targetSubdirectory !== undefined
      ? { targetSubdirectory: result.descriptor.targetSubdirectory } : {}),
  };
}

/**
 * 备份批次对象白名单：供中心持久化 backup_sets.objects_json 并约束
 * 只允许下载白名单内的对象。id 为仓库内对象相对路径（objectRef 或版本
 * 相对路径）；digest 一律密文摘要 ciphertextDigest；明文对象标记 kind。
 * 先完整构建去重后的全量对象（Set 线性去重，禁止 O(n²) 重复扫描）并
 * 计算 backupObjectsEvidence 证据，再按预算截断为稳定前缀。返回
 * { objects, truncated, total, digest, bytes }：total/digest/bytes 为全量
 * 证据（bytes 为非 descriptor 对象字节合计，缺 sizeBytes 时为 null），
 * truncated=true 时 objects 仅为前缀，不得把部分摘要当作全量上报。
 */
export function backupObjectsManifest(result, {
  maxEntries = PUBLIC_VERSION_LIMITS.objectsMaxEntries,
  maxBytes = PUBLIC_VERSION_LIMITS.objectsMaxBytes,
} = {}) {
  const descriptor = result.descriptor || {};
  const objects = [];
  const seen = new Set();
  const push = (id, fields) => {
    if (seen.has(id)) return;
    seen.add(id);
    objects.push({ id, ...fields });
  };
  push(`versions/${descriptor.versionId}/descriptor.json`, {
    name: 'descriptor.json',
    path: `versions/${descriptor.versionId}/descriptor.json`,
    kind: 'descriptor',
  });
  if (descriptor.manifest?.objectRef) {
    push(descriptor.manifest.objectRef, {
      name: 'manifest.json',
      path: descriptor.manifest.objectRef,
      kind: 'manifest',
      ...(descriptor.manifest.ciphertextDigest
        ? { sha256: descriptor.manifest.ciphertextDigest } : {}),
      ...(Number.isSafeInteger(descriptor.manifest.ciphertextSize)
        ? { sizeBytes: descriptor.manifest.ciphertextSize } : {}),
    });
  }
  if (descriptor.manifest?.archivePath && !descriptor.manifest?.objectRef) {
    push(`versions/${descriptor.versionId}/${descriptor.manifest.archivePath}`, {
      name: descriptor.manifest.archivePath,
      path: `versions/${descriptor.versionId}/${descriptor.manifest.archivePath}`,
      kind: 'plaintext',
      ...(descriptor.manifest.plaintextDigest
        ? { sha256: descriptor.manifest.plaintextDigest } : {}),
      ...(Number.isSafeInteger(descriptor.manifest.plaintextSize)
        ? { sizeBytes: descriptor.manifest.plaintextSize } : {}),
    });
  }
  for (const entry of result.manifest.entries || []) {
    if (entry.type !== 'file') continue;
    if (entry.objectRef) {
      push(entry.objectRef, {
        name: entry.objectRef.split('/').pop(),
        path: entry.objectRef,
        kind: 'object',
        ...(entry.ciphertextDigest ? { sha256: entry.ciphertextDigest } : {}),
        ...(Number.isSafeInteger(entry.ciphertextSize) ? { sizeBytes: entry.ciphertextSize } : {}),
      });
    } else if (entry.archivePath) {
      push(`versions/${descriptor.versionId}/${entry.archivePath}`, {
        name: entry.archivePath,
        path: `versions/${descriptor.versionId}/${entry.archivePath}`,
        kind: 'plaintext',
        ...(entry.plaintextDigest ? { sha256: entry.plaintextDigest } : {}),
        ...(Number.isSafeInteger(entry.size) ? { sizeBytes: entry.size } : {}),
      });
    }
  }
  const evidence = backupObjectsEvidence(objects);
  const bounded = boundJsonArrayPrefix(objects, maxEntries, maxBytes);
  return {
    objects: bounded,
    truncated: bounded.length !== objects.length,
    total: evidence.total,
    digest: evidence.digest,
    bytes: evidence.bytes,
  };
}

export function sourceFingerprint(entries) {
  const hash = createHash('sha256');
  hash.update('discovery-fingerprint/v2\0');
  for (const entry of entries) {
    if (entry.type === 'directory') {
      hash.update(JSON.stringify(['directory', entry.path, entry.mode, entry.mtimeMs]));
      hash.update('\0');
      continue;
    }
    if (entry.type !== 'file') continue;
    const stat = entry.scanStat;
    if (!stat) continue;
    hash.update(JSON.stringify([
      entry.path, stat.dev, stat.ino, stat.size, stat.mtimeMs, stat.ctimeMs, stat.mode,
    ]));
    hash.update('\0');
  }
  return hash.digest('hex');
}

export function emptyFilterStats() {
  return {
    discoveredFileCount: 0,
    includedFileCount: 0,
    includedBytes: 0,
    excludedIncludeCount: 0,
    excludedExcludeCount: 0,
    excludedDirectoryCount: 0,
    oversizedFileCount: 0,
    oversizedBytes: 0,
    unstableFileCount: 0,
    unstableBytes: 0,
    nextStableAtMs: null,
  };
}

function cancelledBackupError() {
  return new AgentError('CANCELLED', '备份已按请求取消');
}

function throwIfBackupAborted(signal) {
  if (signal?.aborted) throw cancelledBackupError();
}

export async function scanSourceInventory(sourcePaths, sourceRoots, excludedRoots, limits = {}) {
  const signal = limits.signal;
  const filters = normalizeFilters(limits.filters);
  const include = filters.include.map(compileGlob);
  const exclude = filters.exclude.map(compileGlob);
  const stableWindowMs = limits.stableWindowMs ?? filters.stableWindowMs;
  if (!Number.isSafeInteger(stableWindowMs) || stableWindowMs < 0 || stableWindowMs > 86_400_000) {
    throw new AgentError('INVALID_CONFIG', 'stableWindowMs 必须在 0..86400000 之间');
  }
  const stats = emptyFilterStats();
  const entries = [];
  const seen = new Set();
  let totalBytes = 0;
  for (const input of sourcePaths) {
    throwIfBackupAborted(signal);
    const { source, root } = await canonicalSource(input, sourceRoots);
    for (const excluded of excludedRoots) {
      if (isWithin(source, excluded) || isWithin(excluded, source)) {
        throw new AgentError('UNSAFE_SOURCE_OVERLAP', `源路径与 Agent 私有/仓库/恢复目录重叠: ${source}`);
      }
    }
    const initial = await lstat(source);
    const relativeBase = path.relative(root, source).split(path.sep).filter(Boolean).join('/') || path.basename(source);
    assertRelativePath(relativeBase, '源相对路径');
    const filterBase = initial.isDirectory() ? '' : path.basename(source);
    const stack = [{ absolute: source, relative: relativeBase, filterRelative: filterBase }];
    while (stack.length > 0) {
      throwIfBackupAborted(signal);
      const current = stack.pop();
      const stat = await lstat(current.absolute);
      if (stat.isSymbolicLink()) throw new AgentError('SYMLINK_NOT_ALLOWED', `拒绝备份符号链接: ${current.absolute}`);
      if (stat.isDirectory()) {
        // Excluding a directory prunes its complete subtree. Include patterns do
        // not prune directories because a later child may still match.
        if (current.filterRelative && exclude.some((matches) => matches(current.filterRelative))) {
          stats.excludedDirectoryCount += 1;
          continue;
        }
        if (seen.has(current.relative)) throw new AgentError('PATH_CONFLICT', `多个源映射到相同路径: ${current.relative}`);
        seen.add(current.relative);
        entries.push({
          type: 'directory',
          path: current.relative,
          mode: stat.mode & 0o777,
          mtimeMs: stat.mtimeMs,
        });
        const children = await readdir(current.absolute, { withFileTypes: true });
        children.sort((a, b) => Buffer.from(a.name).compare(Buffer.from(b.name)));
        for (let index = children.length - 1; index >= 0; index -= 1) {
          const child = children[index];
          const absolute = path.join(current.absolute, child.name);
          const relative = `${current.relative}/${child.name}`;
          const filterRelative = current.filterRelative ? `${current.filterRelative}/${child.name}` : child.name;
          assertRelativePath(relative, '源相对路径');
          assertRelativePath(filterRelative, '过滤相对路径');
          if (child.isSymbolicLink()) throw new AgentError('SYMLINK_NOT_ALLOWED', `拒绝备份符号链接: ${absolute}`);
          stack.push({ absolute, relative, filterRelative });
        }
      } else if (stat.isFile()) {
        stats.discoveredFileCount += 1;
        if (!include.some((matches) => matches(current.filterRelative))) {
          stats.excludedIncludeCount += 1;
          continue;
        }
        if (exclude.some((matches) => matches(current.filterRelative))) {
          stats.excludedExcludeCount += 1;
          continue;
        }
        if (filters.maxFileSizeBytes !== null && stat.size > filters.maxFileSizeBytes) {
          stats.oversizedFileCount += 1;
          stats.oversizedBytes += stat.size;
          continue;
        }
        if (stableWindowMs > 0) {
          const now = typeof limits.now === 'function' ? limits.now() : (limits.now ?? Date.now());
          const stableAt = stat.mtimeMs + stableWindowMs;
          if (now < stableAt) {
            stats.unstableFileCount += 1;
            stats.unstableBytes += stat.size;
            stats.nextStableAtMs = stats.nextStableAtMs === null ? stableAt : Math.min(stats.nextStableAtMs, stableAt);
            continue;
          }
        }
        stats.includedFileCount += 1;
        stats.includedBytes += stat.size;
        totalBytes += stat.size;
        if (Number.isSafeInteger(limits.maxFiles) && stats.includedFileCount > limits.maxFiles) {
          throw new AgentError('SCAN_BUDGET_EXCEEDED', `扫描文件数超过上限 ${limits.maxFiles}`);
        }
        if (Number.isSafeInteger(limits.maxBytes) && totalBytes > limits.maxBytes) {
          throw new AgentError('SCAN_BUDGET_EXCEEDED', `扫描字节数超过上限 ${limits.maxBytes}`);
        }
        if (seen.has(current.relative)) throw new AgentError('PATH_CONFLICT', `多个源映射到相同路径: ${current.relative}`);
        seen.add(current.relative);
        entries.push({
          type: 'file',
          path: current.relative,
          filterPath: current.filterRelative,
          mode: stat.mode & 0o777,
          mtimeMs: stat.mtimeMs,
          absolute: current.absolute,
          scanStat: stat,
        });
      } else {
        throw new AgentError('UNSUPPORTED_SOURCE_TYPE', `只支持普通文件和目录: ${current.absolute}`);
      }
    }
  }
  entries.sort((a, b) => Buffer.from(a.path).compare(Buffer.from(b.path)));
  return { entries, stats, filters: { ...filters, stableWindowMs } };
}

// Preserve the original programmable API for callers that only need entries.
export async function scanSources(sourcePaths, sourceRoots, excludedRoots, limits = {}) {
  return (await scanSourceInventory(sourcePaths, sourceRoots, excludedRoots, limits)).entries;
}

async function backupFile(provider, entry, dek, baseContext, stabilityMs, signal) {
  throwIfBackupAborted(signal);
  const observed = await lstat(entry.absolute);
  if (observed.isSymbolicLink() || !observed.isFile()) throw new AgentError('SOURCE_CHANGED', `源文件类型改变: ${entry.absolute}`);
  assertStableStat(entry.scanStat, observed, entry.absolute);
  if (stabilityMs > 0) {
    await sleep(stabilityMs);
    const afterWindow = await lstat(entry.absolute);
    assertStableStat(observed, afterWindow, entry.absolute);
  }
  await assertNoSymlinkComponents(entry.absolute);
  if (typeof provider.assertSpoolCapacity === 'function') await provider.assertSpoolCapacity(entry.scanStat.size + 1024);
  else if (typeof provider.assertCapacity === 'function') await provider.assertCapacity(entry.scanStat.size + 1024);
  let handle;
  let input;
  let abortHandler;
  try {
    handle = await open(entry.absolute, regularFileOpenFlags(), 0);
    const before = await handle.stat();
    if (!before.isFile()) throw new AgentError('SOURCE_CHANGED', `源不再是普通文件: ${entry.absolute}`);
    assertStableStat(entry.scanStat, before, entry.absolute);
    const context = encryptionContext({ ...baseContext, role: 'file', relativePath: entry.path });
    input = handle.createReadStream({ autoClose: false, start: 0 });
    if (signal) {
      throwIfBackupAborted(signal);
      abortHandler = () => input?.destroy(cancelledBackupError());
      signal.addEventListener('abort', abortHandler, { once: true });
    }
    let receipt;
    try {
      receipt = await provider.encryptObject({
        input,
        dek,
        context,
      });
    } catch (error) {
      if (signal?.aborted) throw cancelledBackupError();
      throw error;
    }
    const after = await handle.stat();
    const current = await lstat(entry.absolute);
    assertStableStat(before, after, entry.absolute);
    assertStableStat(after, current, entry.absolute);
    if (receipt.plaintextSize !== before.size) {
      throw new AgentError('SOURCE_CHANGED', `源文件读取字节数变化: ${entry.absolute}`);
    }
    return {
      entry: {
        type: 'file',
        path: entry.path,
        size: before.size,
        mode: entry.mode,
        mtimeMs: entry.mtimeMs,
        plaintextDigest: receipt.plaintextDigest,
        ciphertextDigest: receipt.ciphertextDigest,
        ciphertextSize: receipt.ciphertextSize,
        objectRef: receipt.objectRef,
      },
      // Cloud providers keep the sealed local object until the whole run has
      // been frozen into a plan. It is never copied into the plaintext manifest.
      receipt,
    };
  } finally {
    if (abortHandler && signal) signal.removeEventListener('abort', abortHandler);
    input?.destroy();
    await handle?.close().catch(() => {});
  }
}

async function backupPlaintextFile(provider, entry, baseContext, stabilityMs, signal) {
  throwIfBackupAborted(signal);
  const observed = await lstat(entry.absolute);
  if (observed.isSymbolicLink() || !observed.isFile()) throw new AgentError('SOURCE_CHANGED', `源文件类型改变: ${entry.absolute}`);
  assertStableStat(entry.scanStat, observed, entry.absolute);
  if (stabilityMs > 0) {
    await sleep(stabilityMs);
    const afterWindow = await lstat(entry.absolute);
    assertStableStat(observed, afterWindow, entry.absolute);
  }
  await assertNoSymlinkComponents(entry.absolute);
  if (typeof provider.assertSpoolCapacity === 'function') await provider.assertSpoolCapacity(entry.scanStat.size + 1024);
  else if (typeof provider.assertCapacity === 'function') await provider.assertCapacity(entry.scanStat.size + 1024);
  const archivePath = `files/${entry.path}`;
  validateBackupEntryName(archivePath);
  let handle;
  let input;
  let abortHandler;
  try {
    handle = await open(entry.absolute, regularFileOpenFlags(), 0);
    const before = await handle.stat();
    if (!before.isFile()) throw new AgentError('SOURCE_CHANGED', `源不再是普通文件: ${entry.absolute}`);
    assertStableStat(entry.scanStat, before, entry.absolute);
    input = handle.createReadStream({ autoClose: false, start: 0 });
    if (signal) {
      throwIfBackupAborted(signal);
      abortHandler = () => input?.destroy(cancelledBackupError());
      signal.addEventListener('abort', abortHandler, { once: true });
    }
    let receipt;
    try {
      receipt = await provider.storePlaintextObject({
        input,
        context: { ...baseContext, role: 'file', relativePath: entry.path },
        archivePath,
        maxBytes: before.size,
      });
    } catch (error) {
      if (signal?.aborted) throw cancelledBackupError();
      throw error;
    }
    const after = await handle.stat();
    const current = await lstat(entry.absolute);
    assertStableStat(before, after, entry.absolute);
    assertStableStat(after, current, entry.absolute);
    if (receipt.plaintextSize !== before.size) {
      throw new AgentError('SOURCE_CHANGED', `源文件读取字节数变化: ${entry.absolute}`);
    }
    return {
      entry: {
        type: 'file',
        path: entry.path,
        size: before.size,
        mode: entry.mode,
        mtimeMs: entry.mtimeMs,
        plaintextDigest: receipt.plaintextDigest,
        archivePath,
      },
      receipt,
    };
  } finally {
    if (abortHandler && signal) signal.removeEventListener('abort', abortHandler);
    input?.destroy();
    await handle?.close().catch(() => {});
  }
}

function validateManifestEntries(entries) {
  const byPath = new Map();
  for (const entry of entries) {
    if (!entry || !['file', 'directory'].includes(entry.type)) throw new AgentError('INVALID_FORMAT', '清单包含未知条目类型');
    assertRelativePath(entry.path, '清单路径');
    if (byPath.has(entry.path)) throw new AgentError('INVALID_FORMAT', `清单路径重复: ${entry.path}`);
    byPath.set(entry.path, entry);
    if (!Number.isInteger(entry.mode) || entry.mode < 0 || entry.mode > 0o777
      || !Number.isFinite(entry.mtimeMs) || !Number.isFinite(new Date(entry.mtimeMs).getTime())) {
      throw new AgentError('INVALID_FORMAT', `清单权限或修改时间无效: ${entry.path}`);
    }
    if (entry.type === 'file') {
      if (!Number.isSafeInteger(entry.size) || entry.size < 0 || !/^sha256:[0-9a-f]{64}$/.test(entry.plaintextDigest)) {
        throw new AgentError('INVALID_FORMAT', `文件清单大小或摘要无效: ${entry.path}`);
      }
    }
  }
  for (const entry of byPath.values()) {
    const segments = entry.path.split('/');
    for (let index = 1; index < segments.length; index += 1) {
      const parent = byPath.get(segments.slice(0, index).join('/'));
      if (parent?.type === 'file') throw new AgentError('INVALID_FORMAT', '清单存在文件/目录路径冲突');
    }
  }
  return byPath;
}

function descriptorEncryption(descriptor) {
  const hasAlgorithm = Object.hasOwn(descriptor || {}, 'encryption');
  const hasFlag = Object.hasOwn(descriptor || {}, 'encrypted');
  // Every pre-optional-encryption descriptor was AES-256-GCM. Only the exact
  // absence of both fields selects that legacy interpretation.
  if (!hasAlgorithm && !hasFlag) return 'AES-256-GCM';
  if (!hasAlgorithm || !hasFlag || typeof descriptor.encrypted !== 'boolean'
    || !['none', 'AES-256-GCM'].includes(descriptor.encryption)
    || descriptor.encrypted !== (descriptor.encryption === 'AES-256-GCM')) {
    throw new AgentError('INVALID_FORMAT', '描述符 encryption/encrypted 标志缺失、矛盾或不受支持');
  }
  return descriptor.encryption;
}

function assertManifestEncryption(manifest, descriptor) {
  if (Object.hasOwn(descriptor, 'encryption') || Object.hasOwn(descriptor, 'encrypted')) {
    if (manifest.encryption !== descriptor.encryption || manifest.encrypted !== descriptor.encrypted) {
      throw new AgentError('INVALID_FORMAT', '清单与描述符加密模式不一致');
    }
  } else if (manifest.encryption !== undefined || manifest.encrypted !== undefined) {
    throw new AgentError('INVALID_FORMAT', '旧 AES 描述符不得搭配带加密标志的新清单');
  }
}

function parseManifestBytes(bytes, versionId, descriptor) {
  if (descriptor.manifest.manifestDigest !== descriptor.manifestDigest) {
    throw new AgentError('INVALID_FORMAT', '描述符清单摘要不一致');
  }
  let manifest;
  try {
    manifest = JSON.parse(bytes.toString('utf8'));
  } catch (error) {
    throw new AgentError('INVALID_FORMAT', '清单不是有效 JSON', { cause: error });
  }
  if (manifest.format !== 'backup-format/1' || manifest.versionId !== versionId || manifest.runId !== descriptor.runId) {
    throw new AgentError('INVALID_FORMAT', '清单版本身份不匹配');
  }
  if (manifest.nodeId !== descriptor.nodeId || manifest.taskId !== descriptor.taskId || manifest.createdAt !== descriptor.createdAt) {
    throw new AgentError('INVALID_FORMAT', '清单 node/task/时间上下文不匹配');
  }
  if (!Array.isArray(manifest.entries)) throw new AgentError('INVALID_FORMAT', '清单 entries 必须是数组');
  assertManifestEncryption(manifest, descriptor);
  validateManifestEntries(manifest.entries);
  return manifest;
}

function manifestSummary(manifest) {
  let sizeBytes = 0;
  let fileCount = 0;
  let directoryCount = 0;
  for (const entry of manifest.entries) {
    if (entry.type === 'directory') directoryCount += 1;
    else {
      fileCount += 1;
      sizeBytes += entry.size;
    }
  }
  return {
    fileCount,
    directoryCount,
    sizeBytes,
    objectCount: fileCount + 1,
    consistency: manifest.consistency || 'BEST_EFFORT',
    filterStats: { ...emptyFilterStats(), ...(manifest.filterStats || {}) },
    sourceFingerprint: manifest.sourceFingerprint || null,
  };
}

function verifiedVersionResult(descriptor, manifest, summary, manifestCiphertextDigest = null) {
  if (descriptor.fileCount !== summary.fileCount || descriptor.sizeBytes !== summary.sizeBytes) {
    throw new AgentError('CHECKSUM_MISMATCH', '描述符统计与真实清单不匹配');
  }
  return {
    versionId: descriptor.versionId,
    runId: descriptor.runId,
    nodeId: descriptor.nodeId,
    taskId: descriptor.taskId,
    createdAt: descriptor.createdAt,
    sizeBytes: summary.sizeBytes,
    fileCount: summary.fileCount,
    manifestDigest: descriptor.manifestDigest,
    manifestCiphertextDigest,
    verification: '强核验',
    verificationLevel: 'FULL_READBACK_SHA256',
    summary,
    manifest,
    descriptor,
  };
}

async function verifyPlaintextDescriptor(provider, descriptor, versionId, operationContext) {
  if (descriptor.wrappedKey !== undefined || descriptor.manifest.objectRef !== undefined
    || descriptor.manifest.ciphertextDigest !== undefined || descriptor.manifest.ciphertextSize !== undefined
    || descriptor.manifest.archivePath !== 'manifest.json'
    || descriptor.manifest.plaintextDigest !== descriptor.manifestDigest
    || !Number.isSafeInteger(descriptor.manifest.plaintextSize) || descriptor.manifest.plaintextSize < 0
    || descriptor.manifest.plaintextSize > MAX_MANIFEST_BYTES) {
    throw new AgentError('INVALID_FORMAT', '明文描述符包含密钥/密文字段或清单坐标无效');
  }
  const manifestObject = await provider.readPlaintextObjectToBuffer({
    runId: versionId,
    archivePath: 'manifest.json',
    expectedDigest: descriptor.manifestDigest,
    expectedSize: descriptor.manifest.plaintextSize,
    maxBytes: MAX_MANIFEST_BYTES,
    operationContext,
  });
  if (manifestObject.plaintextDigest !== descriptor.manifestDigest) {
    throw new AgentError('CHECKSUM_MISMATCH', '明文清单 SHA-256 与描述符不匹配');
  }
  const manifest = parseManifestBytes(manifestObject.value, versionId, descriptor);
  const archivePaths = new Set(['descriptor.json', 'manifest.json']);
  for (const entry of manifest.entries) {
    if (entry.type !== 'file') continue;
    if (typeof entry.archivePath !== 'string' || entry.archivePath !== `files/${entry.path}`
      || entry.objectRef !== undefined || entry.ciphertextDigest !== undefined || entry.ciphertextSize !== undefined) {
      throw new AgentError('INVALID_FORMAT', `明文清单条目映射无效: ${entry.path}`);
    }
    validateBackupEntryName(entry.archivePath);
    if (archivePaths.has(entry.archivePath)) throw new AgentError('INVALID_FORMAT', `ZIP 明文条目冲突: ${entry.archivePath}`);
    archivePaths.add(entry.archivePath);
    let verification;
    try {
      verification = await provider.verifyPlaintextObject({
        runId: versionId,
        archivePath: entry.archivePath,
        expectedDigest: entry.plaintextDigest,
        expectedSize: entry.size,
        maxBytes: entry.size,
        operationContext,
      });
    } catch (error) {
      // 点名清单相对路径：原文件恢复的 failedPaths 依赖该定位；错误码沿用
      // 底层分类不改判，消息只补充相对路径。
      const failure = error instanceof AgentError ? error : new AgentError('OBJECT_DECODE_FAILED', '对象读取或核验失败', { cause: error });
      failure.entryPath = entry.path;
      failure.message = `文件对象核验失败: ${entry.path}（${failure.message}）`;
      throw failure;
    }
    if (verification.plaintextDigest !== entry.plaintextDigest || verification.plaintextSize !== entry.size) {
      throw new AgentError('CHECKSUM_MISMATCH', `ZIP 明文文件完整核验失败: ${entry.path}`);
    }
  }
  return verifiedVersionResult(descriptor, manifest, manifestSummary(manifest));
}

async function verifyDescriptor(provider, masterKey, descriptor, expectedVersionId, operationContext = null) {
  if (!descriptor || descriptor.format !== 'backup-descriptor/1') throw new AgentError('INVALID_FORMAT', '不支持的版本描述符');
  const versionId = assertVersionId(descriptor.versionId);
  if (expectedVersionId !== undefined && versionId !== expectedVersionId) throw new AgentError('INVALID_FORMAT', '描述符 versionId 不匹配');
  if (descriptor.runId !== versionId) throw new AgentError('INVALID_FORMAT', '描述符 runId 必须等于 versionId');
  if (!descriptor.manifest || descriptor.manifestDigest !== descriptor.manifest.manifestDigest) {
    throw new AgentError('INVALID_FORMAT', '描述符清单摘要不一致');
  }
  const encryption = descriptorEncryption(descriptor);
  if (encryption === 'none') return verifyPlaintextDescriptor(provider, descriptor, versionId, operationContext);
  const baseContext = {
    nodeId: descriptor.nodeId,
    taskId: descriptor.taskId,
    runId: descriptor.runId,
    versionId,
  };
  const manifestContext = encryptionContext({ ...baseContext, role: 'manifest', relativePath: '' });
  const dek = unwrapDataKey(masterKey, descriptor.wrappedKey, manifestContext, descriptor.manifestDigest);
  try {
    const manifestObject = await provider.decryptObjectToBuffer({
      dek,
      context: manifestContext,
      objectRef: descriptor.manifest.objectRef,
      expectedDigest: descriptor.manifest.ciphertextDigest,
      expectedSize: descriptor.manifest.ciphertextSize,
      maxPlaintextBytes: MAX_MANIFEST_BYTES,
      operationContext,
    });
    if (manifestObject.plaintextDigest !== descriptor.manifestDigest) {
      throw new AgentError('CHECKSUM_MISMATCH', '解密清单 SHA-256 与描述符不匹配');
    }
    const manifest = parseManifestBytes(manifestObject.value, versionId, descriptor);
    let sizeBytes = 0;
    let fileCount = 0;
    let directoryCount = 0;
    for (const entry of manifest.entries) {
      if (entry.type === 'directory') {
        directoryCount += 1;
        continue;
      }
      fileCount += 1;
      sizeBytes += entry.size;
      const context = encryptionContext({ ...baseContext, role: 'file', relativePath: entry.path });
      let verification;
      try {
        verification = await provider.verifyObject({
          dek,
          context,
          objectRef: entry.objectRef,
          expectedDigest: entry.ciphertextDigest,
          expectedSize: entry.ciphertextSize,
          maxPlaintextBytes: entry.size + 1,
          operationContext,
        });
      } catch (error) {
        // 点名清单相对路径：原文件恢复的 failedPaths 依赖该定位；错误码沿用
        // 底层分类不改判，消息只补充相对路径。
        const failure = error instanceof AgentError ? error : new AgentError('OBJECT_DECODE_FAILED', '对象读取或核验失败', { cause: error });
        failure.entryPath = entry.path;
        failure.message = `文件对象核验失败: ${entry.path}（${failure.message}）`;
        throw failure;
      }
      if (verification.plaintextDigest !== entry.plaintextDigest || verification.plaintextSize !== entry.size) {
        throw new AgentError('CHECKSUM_MISMATCH', `文件解密明文核验失败: ${entry.path}`);
      }
    }
    const summary = {
      fileCount,
      directoryCount,
      sizeBytes,
      objectCount: fileCount + 1,
      consistency: manifest.consistency || 'BEST_EFFORT',
      filterStats: { ...emptyFilterStats(), ...(manifest.filterStats || {}) },
      sourceFingerprint: manifest.sourceFingerprint || null,
    };
    if (descriptor.fileCount !== fileCount || descriptor.sizeBytes !== sizeBytes) {
      throw new AgentError('CHECKSUM_MISMATCH', '描述符统计与真实清单不匹配');
    }
    return {
      versionId,
      runId: descriptor.runId,
      nodeId: descriptor.nodeId,
      taskId: descriptor.taskId,
      createdAt: descriptor.createdAt,
      sizeBytes,
      fileCount,
      manifestDigest: descriptor.manifestDigest,
      manifestCiphertextDigest: descriptor.manifest.ciphertextDigest,
      verification: '强核验',
      verificationLevel: 'FULL_READBACK_SHA256',
      summary,
      manifest,
      descriptor,
    };
  } finally {
    dek.fill(0);
  }
}

const UNRESOLVED_READBACK_CODES = new Set([
  'VERSION_NOT_FOUND', 'PROVIDER_TIMEOUT', 'PROVIDER_UNAVAILABLE',
  'PROVIDER_DOWNLOAD_FAILED', 'PROVIDER_OPERATION_RUNNING', 'UNKNOWN_OUTCOME',
]);

async function cloudReadbackError(provider, runId, error) {
  if (!supportsProviderCapability(provider, 'backupDraft', 'loadBackupDraft') || !UNRESOLVED_READBACK_CODES.has(error?.code)) return error;
  const draft = await provider.loadBackupDraft(runId).catch(() => null);
  const pending = draft?.pendingOperation;
  if (!pending) return error;
  const wrapped = new AgentError('UNKNOWN_OUTCOME', '云端写入已报告，但完整回读尚未确定；保留原操作等待核查', {
    phase: pending.phase,
    runId,
    operationRef: pending.operationRef,
    planHash: pending.planHash,
    expiresAt: pending.expiresAt || undefined,
    sideEffectState: `${pending.phase}_REPORTED_UNVERIFIED`,
    cause: error,
  });
  // 内层已耗尽自身重试预算的标记必须穿越本包装：UNKNOWN_OUTCOME 本身
  // 属等待类不会被外层重试，但保留标记使“不得重新发起同一次上传”的
  // 契约不依赖错误码分类而始终成立。
  if (error?.retryBudgetExhausted === true) wrapped.retryBudgetExhausted = true;
  return wrapped;
}

async function finishCloudBackup({ provider, masterKey, draft, confirmPlan, afterCommit, onProgress, replanExpired = false, operationContext = null }) {
  const descriptor = draft.descriptor;
  const runId = descriptor.runId;
  // This method resumes the same persisted draft and wrapped DEK. It never
  // re-seals source files and never creates a replacement write plan while an
  // earlier operation is pending/running/unknown.
  if (onProgress) await onProgress('正在上传备份数据', '正在上传备份对象并等待云端回执');
  await provider.publishBackupObjects({ runId, confirmPlan, replanExpired, operationContext });

  // No descriptor may appear before every object and the encrypted manifest
  // have passed a complete remote read/decrypt/gunzip/hash verification.
  if (onProgress) await onProgress('正在校验备份数据', '正在回读并校验备份对象与清单');
  try {
    await verifyDescriptor(provider, masterKey, descriptor, runId, operationContext);
  } catch (error) {
    throw await cloudReadbackError(provider, runId, error);
  }
  await provider.markObjectsVerified(runId);
  let published;
  try {
    published = await provider.publishDescriptor(runId, descriptor, { confirmPlan, replanExpired, operationContext });
  } catch (error) {
    throw await cloudReadbackError(provider, runId, error);
  }
  if (!published) {
    let winner;
    try {
      winner = await verifyDescriptor(provider, masterKey, await provider.readDescriptor(runId, { operationContext }), runId, operationContext);
    } catch (error) {
      throw await cloudReadbackError(provider, runId, error);
    }
    if (JSON.stringify(winner.descriptor) !== JSON.stringify(draft.descriptor)
      || winner.nodeId !== draft.descriptor.nodeId || winner.taskId !== draft.descriptor.taskId) {
      throw new AgentError('RUN_ID_CONFLICT', '同 runId 的已提交版本属于另一份草稿；拒绝认领或清理本地草稿');
    }
    await provider.completeBackup(runId, { verifiedCommitted: true });
    return publicVersion(winner, providerDisplayRoot(provider));
  }
  await afterCommit?.({ runId, versionId: runId, phase: 'DESCRIPTOR_COMMITTED' });
  // A second full pass reads the committed descriptor back from the cloud and
  // verifies every referenced object again before reporting success.
  let committed;
  try {
    committed = await verifyDescriptor(provider, masterKey, await provider.readDescriptor(runId, { operationContext }), runId, operationContext);
  } catch (error) {
    throw await cloudReadbackError(provider, runId, error);
  }
  if (JSON.stringify(committed.descriptor) !== JSON.stringify(draft.descriptor)
    || committed.nodeId !== draft.descriptor.nodeId || committed.taskId !== draft.descriptor.taskId) {
    throw new AgentError('RUN_ID_CONFLICT', '提交后回读描述符与本次冻结草稿不一致；拒绝认领或清理');
  }
  const result = publicVersion(committed, providerDisplayRoot(provider));
  await provider.completeBackup(runId, { verifiedCommitted: true });
  return result;
}

async function backupPlaintextInventory({
  provider, masterKey, runId, nodeId, taskId, nodeName, storageAccountName, taskName, subdirectory,
  inventory, createdAt, stabilityMs, operationContext, options, signal,
}) {
  const baseContext = { nodeId, taskId, runId, versionId: runId };
  const entries = [];
  const stagedObjects = [];
  const archivePaths = new Set(['descriptor.json', 'manifest.json']);
  for (const entry of inventory.entries) {
    throwIfBackupAborted(signal);
    if (entry.type === 'directory') {
      entries.push({ type: 'directory', path: entry.path, mode: entry.mode, mtimeMs: entry.mtimeMs });
      continue;
    }
    const backedUp = await backupPlaintextFile(provider, entry, baseContext, stabilityMs, signal);
    if (archivePaths.has(backedUp.entry.archivePath)) {
      throw new AgentError('PATH_CONFLICT', `多个源映射到相同 ZIP 条目: ${backedUp.entry.archivePath}`);
    }
    archivePaths.add(backedUp.entry.archivePath);
    entries.push(backedUp.entry);
    stagedObjects.push({ ...backedUp.receipt, role: 'file' });
  }
  const manifest = {
    format: 'backup-format/1',
    encrypted: false,
    encryption: 'none',
    versionId: runId,
    runId,
    nodeId,
    taskId,
    createdAt,
    consistency: 'BEST_EFFORT',
    filterStats: inventory.stats,
    sourceFingerprint: sourceFingerprint(inventory.entries),
    entries,
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest), 'utf8');
  if (manifestBytes.length > MAX_MANIFEST_BYTES) throw new AgentError('LIMIT_EXCEEDED', '清单超过 MVP 大小上限');
  const manifestDigest = `sha256:${createHash('sha256').update(manifestBytes).digest('hex')}`;
  if (typeof provider.assertSpoolCapacity === 'function') await provider.assertSpoolCapacity(manifestBytes.length + 2048);
  else if (typeof provider.assertCapacity === 'function') await provider.assertCapacity(manifestBytes.length + 2048);
  const manifestReceipt = await provider.storePlaintextBuffer({
    value: manifestBytes,
    context: { ...baseContext, role: 'manifest', relativePath: '' },
    archivePath: 'manifest.json',
    maxBytes: MAX_MANIFEST_BYTES,
  });
  if (manifestReceipt.plaintextDigest !== manifestDigest) throw new AgentError('CHECKSUM_MISMATCH', '本地明文清单摘要不一致');
  const descriptor = {
    format: 'backup-descriptor/1',
    encrypted: false,
    encryption: 'none',
    versionId: runId,
    runId,
    nodeId,
    taskId,
    ...(nodeName !== undefined ? { nodeName } : {}),
    ...(storageAccountName !== undefined ? { storageAccountName } : {}),
    ...(taskName !== undefined ? { taskName } : {}),
    targetSubdirectory: subdirectory,
    createdAt,
    manifestDigest,
    manifest: {
      archivePath: 'manifest.json',
      plaintextDigest: manifestDigest,
      plaintextSize: manifestBytes.length,
      manifestDigest,
    },
    fileCount: entries.filter((entry) => entry.type === 'file').length,
    sizeBytes: entries.reduce((total, entry) => total + (entry.type === 'file' ? entry.size : 0), 0),
    verification: '强核验',
    verificationLevel: 'FULL_READBACK_SHA256',
  };
  stagedObjects.push({ ...manifestReceipt, role: 'manifest' });
  const draft = await provider.createBackupDraft({ descriptor, objects: stagedObjects });
  return finishCloudBackup({
    provider,
    masterKey,
    draft,
    confirmPlan: options.confirmPlan,
    afterCommit: options.afterBackupCommit,
    replanExpired: options.replanExpired === true,
    operationContext,
  });
}

async function verifyVersionUnlocked({ repositoryRoot, masterKey, versionId, provider: injectedProvider, subdirectory = '', operationContext = null }) {
  assertVersionId(versionId);
  const key = parseMasterKey(masterKey);
  const provider = injectedProvider || await openDefaultProvider(repositoryRoot);
  if (supportsProviderCapability(provider, 'targetNamespace', 'useTargetSubdirectory')) {
    provider.useTargetSubdirectory(subdirectory);
  }
  const descriptor = await provider.readDescriptor(versionId, { operationContext });
  return verifyDescriptor(provider, key, descriptor, versionId, operationContext);
}

export async function verifyVersion(options) {
  const provider = options?.provider;
  if (options?.operationContext || typeof provider?.createPackageOperation !== 'function') {
    return verifyVersionUnlocked(options);
  }
  const operationContext = provider.createPackageOperation({ runId: options.versionId });
  try {
    return await verifyVersionUnlocked({ ...options, operationContext });
  } finally {
    await provider.closePackageOperation(operationContext);
  }
}

async function reportBackupProgress(options, stage, message, details = {}) {
  if (typeof options.onProgress === 'function') await options.onProgress(stage, message, details);
}

async function directBackupUnlocked(options) {
  const {
    runId,
    sourcePaths,
    repositoryRoot,
    nodeId = '',
    taskId = '',
    nodeName,
    storageAccountName,
    taskName,
    subdirectory = '',
    stabilityMs = 0,
    excludedRoots = [],
    signal = null,
  } = options;
  throwIfBackupAborted(signal);
  assertVersionId(runId);
  const encrypted = options.encrypted === undefined ? true : options.encrypted;
  if (typeof encrypted !== 'boolean') throw new AgentError('INVALID_CONFIG', 'encrypted 必须是显式 boolean');
  const operationContext = options.operationContext || null;
  if (!Array.isArray(sourcePaths) || sourcePaths.length === 0) throw new AgentError('INVALID_CONFIG', 'sourcePaths 不能为空');
  if (!Number.isFinite(stabilityMs) || stabilityMs < 0 || stabilityMs > 86_400_000) {
    throw new AgentError('INVALID_CONFIG', 'stabilityMs 必须在 0..86400000 之间');
  }
  const masterKey = parseMasterKey(options.masterKey);
  const requestedFilters = normalizeFilters(options.filters);
  const filters = {
    ...requestedFilters,
    ...(options.maxFileSizeBytes !== undefined ? { maxFileSizeBytes: options.maxFileSizeBytes } : {}),
  };
  const stableWindowMs = options.stableWindowMs ?? filters.stableWindowMs;
  const roots = await canonicalSourceRoots(options.sourceRoots);
  let provider = options.provider;
  if (!provider) {
    let effectiveRepository = repositoryRoot;
    if (subdirectory) {
      assertRelativePath(subdirectory, 'subdirectory');
      effectiveRepository = safeJoin(repositoryRoot, subdirectory, 'subdirectory');
    }
    provider = await openDefaultProvider(effectiveRepository);
  } else if (subdirectory && !supportsProviderCapability(provider, 'targetNamespace', 'useTargetSubdirectory')) {
    throw new AgentError('CAPABILITY_UNAVAILABLE', '注入 Provider 的目标命名空间尚未实现；拒绝静默忽略');
  } else if (subdirectory) {
    assertRelativePath(subdirectory, 'subdirectory');
  }
  if (supportsProviderCapability(provider, 'targetNamespace', 'useTargetSubdirectory')) {
    provider.useTargetSubdirectory(subdirectory);
  }
  if (!encrypted && (!supportsProviderCapability(provider, 'plaintextBackup', 'storePlaintextObject')
    || typeof provider.readPlaintextObject !== 'function' || !supportsProviderCapability(provider, 'backupDraft', 'createBackupDraft'))) {
    throw new AgentError('CAPABILITY_UNAVAILABLE', '当前 Provider 不支持明文 ZIP 备份；拒绝静默改用 AES');
  }

  let committedDescriptor;
  try {
    committedDescriptor = await readDescriptorIfPresent(provider, runId, operationContext);
  } catch (error) {
    throw await cloudReadbackError(provider, runId, error);
  }
  if (committedDescriptor) {
    let existing;
    try {
      existing = await verifyDescriptor(provider, masterKey, committedDescriptor, runId, operationContext);
    } catch (error) {
      throw await cloudReadbackError(provider, runId, error);
    }
    if (existing.nodeId !== nodeId || existing.taskId !== taskId) {
      throw new AgentError('RUN_ID_CONFLICT', '同 runId 的已提交版本属于另一节点或任务');
    }
    if ((descriptorEncryption(existing.descriptor) === 'AES-256-GCM') !== encrypted) {
      throw new AgentError('ENCRYPTION_MODE_MISMATCH', '同 runId 已提交版本的加密模式与本次任务不一致；拒绝静默升级或降级');
    }
    if (supportsProviderCapability(provider, 'backupDraft', 'loadBackupDraft')) {
      const localDraft = await provider.loadBackupDraft(runId);
      if (localDraft && JSON.stringify(localDraft.descriptor) !== JSON.stringify(committedDescriptor)) {
        throw new AgentError('RUN_ID_CONFLICT', '云盘已提交描述符与本地草稿不一致；拒绝认领或清理');
      }
    }
    await provider.completeBackup?.(runId, { verifiedCommitted: true });
    return publicVersion(existing, providerDisplayRoot(provider));
  }

  // A cloud draft is authoritative once it exists. In particular, do not scan
  // or re-encrypt a changed source after a process restart: that would create a
  // second DEK/object set for the same runId and risk duplicate cloud writes.
  if (typeof provider.loadBackupDraft === 'function') {
    const draft = await provider.loadBackupDraft(runId);
    if (draft) {
      if (draft.descriptor?.nodeId !== nodeId || draft.descriptor?.taskId !== taskId) {
        throw new AgentError('RUN_ID_CONFLICT', '同一 runId 的本地云盘草稿属于不同节点或任务');
      }
      if ((descriptorEncryption(draft.descriptor) === 'AES-256-GCM') !== encrypted) {
        throw new AgentError('ENCRYPTION_MODE_MISMATCH', '同一 runId 的本地草稿加密模式与本次任务不一致');
      }
      return finishCloudBackup({
        provider,
        masterKey,
        draft,
        confirmPlan: options.confirmPlan,
        afterCommit: options.afterBackupCommit,
        onProgress: options.onProgress,
        replanExpired: options.replanExpired === true,
        operationContext,
      });
    }
  }

  const providerExclusions = provider.exclusionRoots || (provider.root ? [provider.root] : []);
  const normalizedExclusions = [];
  for (const excluded of [...excludedRoots, ...providerExclusions]) {
    if (!excluded) continue;
    const absolute = path.resolve(excluded);
    await mkdir(absolute, { recursive: true, mode: 0o700 }).catch(() => {});
    const canonical = await realpath(absolute).catch(() => absolute);
    normalizedExclusions.push(canonical);
  }
  await reportBackupProgress(options, '正在扫描源文件', '正在扫描源目录并核对文件大小');
  const inventory = await scanSourceInventory(sourcePaths, roots, normalizedExclusions, {
    maxFiles: options.maxFiles,
    maxBytes: options.maxBytes,
    filters,
    stableWindowMs,
    now: options.now,
    signal,
  });
  throwIfBackupAborted(signal);
  await reportBackupProgress(options, '源文件扫描完成', `共 ${inventory.stats.includedFileCount} 个文件，${inventory.stats.includedBytes} 字节`, {
    fileCount: inventory.stats.includedFileCount, sizeBytes: inventory.stats.includedBytes,
  });
  const candidateFileCount = inventory.stats.discoveredFileCount
    - inventory.stats.excludedIncludeCount - inventory.stats.excludedExcludeCount;
  if (candidateFileCount > 0 && inventory.stats.includedFileCount === 0
    && inventory.stats.oversizedFileCount + inventory.stats.unstableFileCount >= candidateFileCount) {
    throw new AgentError('NO_ELIGIBLE_FILES', '没有可备份文件：全部候选文件超过大小上限或尚未稳定，未创建空版本');
  }
  const scanned = inventory.entries;
  const createdAt = new Date().toISOString();
  const baseContext = { nodeId, taskId, runId, versionId: runId };
  if (!encrypted) {
    await reportBackupProgress(options, '正在创建 ZIP 压缩包', '正在打包源文件并计算摘要');
    return backupPlaintextInventory({
      provider,
      masterKey,
      runId,
      nodeId,
      taskId,
      nodeName,
      storageAccountName,
      taskName,
      subdirectory,
      inventory,
      createdAt,
      stabilityMs,
      operationContext,
      options,
      signal,
    });
  }
  await reportBackupProgress(options, '正在加密并暂存备份数据', '正在加密文件并准备上传对象');
  const dek = randomBytes(32);
  try {
    const entries = [];
    const stagedObjects = [];
    for (const entry of scanned) {
      throwIfBackupAborted(signal);
      if (entry.type === 'directory') {
        entries.push({ type: 'directory', path: entry.path, mode: entry.mode, mtimeMs: entry.mtimeMs });
      } else {
        const backedUp = await backupFile(provider, entry, dek, baseContext, stabilityMs, signal);
        entries.push(backedUp.entry);
        stagedObjects.push({ ...backedUp.receipt, role: 'file' });
      }
    }
    const manifest = {
      format: 'backup-format/1',
      encrypted: true,
      encryption: 'AES-256-GCM',
      versionId: runId,
      runId,
      nodeId,
      taskId,
      createdAt,
      consistency: 'BEST_EFFORT',
      filterStats: inventory.stats,
      sourceFingerprint: sourceFingerprint(scanned),
      entries,
    };
    const manifestBytes = Buffer.from(JSON.stringify(manifest), 'utf8');
    if (manifestBytes.length > MAX_MANIFEST_BYTES) throw new AgentError('LIMIT_EXCEEDED', '清单超过 MVP 大小上限');
    const manifestDigest = `sha256:${createHash('sha256').update(manifestBytes).digest('hex')}`;
    if (typeof provider.assertSpoolCapacity === 'function') await provider.assertSpoolCapacity(manifestBytes.length + 2048);
    else if (typeof provider.assertCapacity === 'function') await provider.assertCapacity(manifestBytes.length + 2048);
    const manifestContext = encryptionContext({ ...baseContext, role: 'manifest', relativePath: '' });
    const manifestReceipt = await provider.encryptBuffer({ value: manifestBytes, dek, context: manifestContext });
    if (manifestReceipt.plaintextDigest !== manifestDigest) throw new AgentError('CHECKSUM_MISMATCH', '本地清单摘要不一致');
    const descriptor = {
      format: 'backup-descriptor/1',
      encrypted: true,
      encryption: 'AES-256-GCM',
      versionId: runId,
      runId,
      nodeId,
      taskId,
      ...(nodeName !== undefined ? { nodeName } : {}),
      ...(storageAccountName !== undefined ? { storageAccountName } : {}),
      ...(taskName !== undefined ? { taskName } : {}),
      targetSubdirectory: subdirectory,
      createdAt,
      manifestDigest,
      manifest: {
        objectRef: manifestReceipt.objectRef,
        ciphertextDigest: manifestReceipt.ciphertextDigest,
        ciphertextSize: manifestReceipt.ciphertextSize,
        manifestDigest,
      },
      wrappedKey: wrapDataKey(masterKey, dek, manifestContext, manifestDigest),
      fileCount: entries.filter((entry) => entry.type === 'file').length,
      sizeBytes: entries.reduce((total, entry) => total + (entry.type === 'file' ? entry.size : 0), 0),
      verification: '强核验',
      verificationLevel: 'FULL_READBACK_SHA256',
    };

    if (supportsProviderCapability(provider, 'backupDraft', 'createBackupDraft')) {
      stagedObjects.push({ ...manifestReceipt, role: 'manifest' });
      // Persist the complete encrypted draft before the first cloud plan. The
      // journal contains a wrapped (not plaintext) DEK and sealed object paths.
      const draft = await provider.createBackupDraft({ descriptor, objects: stagedObjects });
      return await finishCloudBackup({
        provider,
        masterKey,
        draft,
        confirmPlan: options.confirmPlan,
        afterCommit: options.afterBackupCommit,
        onProgress: options.onProgress,
        replanExpired: options.replanExpired === true,
        operationContext,
      });
    }

    // No commit marker exists while the first full Provider readback is done.
    await verifyDescriptor(provider, masterKey, descriptor, runId, operationContext);
    const published = await provider.publishDescriptor(runId, descriptor, { operationContext });
    if (!published) {
      const winner = await verifyDescriptor(provider, masterKey, await provider.readDescriptor(runId, { operationContext }), runId, operationContext);
      if (winner.nodeId !== nodeId || winner.taskId !== taskId) {
        throw new AgentError('RUN_ID_CONFLICT', '同 runId 的竞争提交版本属于另一节点或任务');
      }
      return publicVersion(winner, providerDisplayRoot(provider));
    }
    // Verify the actual committed descriptor and every object once more. Only
    // this result may be reported as a strong, successful backup version.
    const committed = await verifyDescriptor(provider, masterKey, await provider.readDescriptor(runId, { operationContext }), runId, operationContext);
    return publicVersion(committed, providerDisplayRoot(provider));
  } finally {
    dek.fill(0);
  }
}

export async function directBackup(options) {
  const provider = options?.provider;
  if (typeof provider?.acquireBackupLock !== 'function') return directBackupUnlocked(options);
  const runId = assertVersionId(options?.runId);
  await provider.acquireBackupLock(runId);
  let operationContext = options.operationContext || null;
  const ownsOperation = !operationContext && typeof provider.createPackageOperation === 'function';
  if (ownsOperation) operationContext = provider.createPackageOperation({ runId });
  try {
    return await directBackupUnlocked({ ...options, operationContext });
  } finally {
    if (ownsOperation) await provider.closePackageOperation(operationContext);
    await provider.releaseBackupLock(runId);
  }
}

async function makeSecureDirectories(root, relative) {
  if (!relative || relative === '.') return;
  let current = root;
  for (const segment of relative.split('/')) {
    assertRelativePath(segment, '恢复目录段');
    current = path.join(current, segment);
    const stat = await pathLstat(current);
    if (stat) {
      if (stat.isSymbolicLink() || !stat.isDirectory()) throw new AgentError('UNSAFE_PATH', '恢复父目录包含符号链接或非目录');
    } else {
      await mkdir(current, { mode: 0o700 });
    }
  }
}

export const RESTORE_RECEIPT_FILE = '.yidongyunpan-restore-receipt.json';
const RESTORE_RECEIPT_FORMAT = 'restore-receipt/2';
const RESTORE_MTIME_TOLERANCE_MS = 0.001;

function restoreReceiptMac(masterKey, receipt) {
  const payload = JSON.stringify({
    format: receipt.format,
    commandId: receipt.commandId,
    versionId: receipt.versionId,
    targetPath: receipt.targetPath,
    manifestDigest: receipt.manifestDigest,
    preparedAt: receipt.preparedAt,
  });
  const key = Buffer.from(hkdfSync(
    'sha256', masterKey, 'yidongyunpan/restore-receipt/2', 'restore-ownership-authentication', 32,
  ));
  try {
    return createHmac('sha256', key).update(payload, 'utf8').digest('hex');
  } finally {
    key.fill(0);
  }
}

function assertAuthenticatedReceipt(masterKey, receipt) {
  if (typeof receipt.mac !== 'string' || !/^[0-9a-f]{64}$/.test(receipt.mac)) {
    throw new AgentError('TARGET_EXISTS', '恢复目标所有权凭据缺少有效认证码；拒绝覆盖');
  }
  const expected = Buffer.from(restoreReceiptMac(masterKey, receipt), 'hex');
  const actual = Buffer.from(receipt.mac, 'hex');
  if (!timingSafeEqual(expected, actual)) {
    throw new AgentError('TARGET_EXISTS', '恢复目标所有权凭据认证失败；拒绝覆盖');
  }
}

function assertRestoredMetadata(stat, entry, relative) {
  const expectedMtimeMs = new Date(entry.mtimeMs).getTime();
  if ((stat.mode & 0o777) !== entry.mode
    || !Number.isFinite(expectedMtimeMs)
    || Math.abs(stat.mtimeMs - expectedMtimeMs) > RESTORE_MTIME_TOLERANCE_MS) {
    throw new AgentError('RESTORE_CONTENT_MISMATCH', `已发布恢复权限或修改时间发生变化: ${relative}`);
  }
}

function restoreResult(verified, provider, destination, targetPath, resumed) {
  return {
    ...publicVersion(verified, providerDisplayRoot(provider)),
    status: 'PENDING_REVIEW',
    reviewStatus: '待人工复核',
    restoredPath: destination,
    targetPath,
    resumed,
  };
}

async function resumePublishedRestore({ destination, commandId, targetPath, verified, provider, masterKey }) {
  const receiptPath = path.join(destination, RESTORE_RECEIPT_FILE);
  const receiptStat = await pathLstat(receiptPath);
  if (!receiptStat?.isFile() || receiptStat.isSymbolicLink()) {
    throw new AgentError('TARGET_EXISTS', '恢复目标已存在且没有可验证的本命令所有权凭据；拒绝覆盖');
  }
  let receipt;
  try {
    receipt = await readJson(receiptPath, { missing: null, maxBytes: 64 * 1024 });
  } catch (error) {
    throw new AgentError('TARGET_EXISTS', '恢复目标所有权凭据不可读；拒绝覆盖', { cause: error });
  }
  if (receipt?.format !== RESTORE_RECEIPT_FORMAT
    || receipt.commandId !== commandId
    || receipt.versionId !== verified.versionId
    || receipt.targetPath !== targetPath
    || receipt.manifestDigest !== verified.manifestDigest
    || typeof receipt.preparedAt !== 'string') {
    throw new AgentError('TARGET_EXISTS', '恢复目标不属于当前命令或版本；拒绝覆盖');
  }
  assertAuthenticatedReceipt(masterKey, receipt);
  const rootStat = await pathLstat(destination);
  if (!rootStat?.isDirectory() || rootStat.isSymbolicLink()) {
    throw new AgentError('RESTORE_CONTENT_MISMATCH', '已发布恢复根目录类型发生变化');
  }
  const expected = new Map(verified.manifest.entries.map((entry) => [entry.path, entry]));
  const implicitDirectories = new Set();
  for (const relative of expected.keys()) {
    const segments = relative.split('/');
    for (let index = 1; index < segments.length; index += 1) {
      const parent = segments.slice(0, index).join('/');
      if (!expected.has(parent)) implicitDirectories.add(parent);
    }
  }
  const seen = new Set();
  const stack = [''];
  while (stack.length > 0) {
    const relativeDirectory = stack.pop();
    const absoluteDirectory = relativeDirectory ? safeJoin(destination, relativeDirectory, '已发布恢复目录') : destination;
    const children = await readdir(absoluteDirectory, { withFileTypes: true });
    for (const child of children) {
      const relative = relativeDirectory ? `${relativeDirectory}/${child.name}` : child.name;
      const absolute = path.join(absoluteDirectory, child.name);
      const stat = await pathLstat(absolute);
      if (relative === RESTORE_RECEIPT_FILE) {
        if (!stat?.isFile() || stat.isSymbolicLink()) throw new AgentError('RESTORE_CONTENT_MISMATCH', '恢复所有权凭据类型不安全');
        seen.add(relative);
        continue;
      }
      const entry = expected.get(relative);
      if (!entry && implicitDirectories.has(relative) && stat?.isDirectory() && !stat.isSymbolicLink()) {
        seen.add(relative);
        stack.push(relative);
        continue;
      }
      if (!entry || !stat || stat.isSymbolicLink()) {
        throw new AgentError('RESTORE_CONTENT_MISMATCH', `已发布恢复包含未知或符号链接路径: ${relative}`);
      }
      if (entry.type === 'directory') {
        if (!stat.isDirectory()) throw new AgentError('RESTORE_CONTENT_MISMATCH', `已发布恢复目录类型变化: ${relative}`);
        assertRestoredMetadata(stat, entry, relative);
        seen.add(relative);
        stack.push(relative);
        continue;
      }
      if (entry.type !== 'file' || !stat.isFile()) throw new AgentError('RESTORE_CONTENT_MISMATCH', `已发布恢复文件类型变化: ${relative}`);
      let handle;
      let input;
      try {
        handle = await open(absolute, regularFileOpenFlags());
        const before = await handle.stat();
        if (!before.isFile()) throw new AgentError('RESTORE_CONTENT_MISMATCH', `已发布恢复不是普通文件: ${relative}`);
        assertRestoredMetadata(before, entry, relative);
        const hash = createHash('sha256');
        let size = 0;
        input = handle.createReadStream({ autoClose: false });
        for await (const chunk of input) {
          hash.update(chunk);
          size += chunk.length;
        }
        const after = await handle.stat();
        assertRestoredMetadata(after, entry, relative);
        if (statSignature(stat) !== statSignature(before)
          || statSignature(before) !== statSignature(after)
          || size !== entry.size
          || `sha256:${hash.digest('hex')}` !== entry.plaintextDigest) {
          throw new AgentError('RESTORE_CONTENT_MISMATCH', `已发布恢复内容发生变化: ${relative}`);
        }
      } catch (error) {
        if (error instanceof AgentError) throw error;
        throw new AgentError('RESTORE_CONTENT_MISMATCH', `已发布恢复无法复核: ${relative}`, { cause: error });
      } finally {
        input?.destroy();
        await handle?.close().catch(() => {});
      }
      seen.add(relative);
    }
  }
  if (seen.size !== expected.size + implicitDirectories.size + 1
    || [...expected.keys(), ...implicitDirectories].some((relative) => !seen.has(relative))) {
    throw new AgentError('RESTORE_CONTENT_MISMATCH', '已发布恢复缺失清单路径或包含额外路径');
  }
  return restoreResult(verified, provider, destination, targetPath, true);
}

async function directRestoreUnlocked(options) {
  const { repositoryRoot, versionId, restoreRoot, targetPath, commandId } = options;
  const operationContext = options.operationContext || null;
  assertVersionId(versionId);
  assertRelativePath(targetPath, 'targetPath');
  if (commandId !== undefined && (typeof commandId !== 'string' || !commandId || commandId.length > 200)) {
    throw new AgentError('INVALID_CONFIG', '恢复 commandId 必须是 1-200 字符字符串');
  }
  if (typeof restoreRoot !== 'string' || !path.isAbsolute(restoreRoot)) {
    throw new AgentError('INVALID_CONFIG', 'AGENT_RESTORE_ROOT 必须是绝对路径');
  }
  const masterKey = parseMasterKey(options.masterKey);
  const provider = options.provider || await openDefaultProvider(repositoryRoot);
  // This is a mandatory complete read/decrypt/gunzip/hash pass before any
  // recovery staging directory or destination is created.
  const verified = await verifyVersion({ provider, masterKey, versionId, subdirectory: options.subdirectory ?? '', operationContext });
  if (verified.manifest.entries.some((entry) => entry.path === RESTORE_RECEIPT_FILE)) {
    throw new AgentError('RESTORE_METADATA_CONFLICT', '清单使用了恢复所有权凭据保留文件名');
  }
  await mkdir(restoreRoot, { recursive: true, mode: 0o700 });
  const root = await realpath(restoreRoot);
  await assertNoSymlinkComponents(root);
  const destination = safeJoin(root, targetPath, 'targetPath');
  if (await pathLstat(destination)) {
    if (commandId) return resumePublishedRestore({ destination, commandId, targetPath, verified, provider, masterKey });
    throw new AgentError('TARGET_EXISTS', '恢复目标已存在；拒绝覆盖');
  }

  const parentRelative = path.posix.dirname(targetPath) === '.' ? '' : path.posix.dirname(targetPath);
  await makeSecureDirectories(root, parentRelative);
  const parent = path.dirname(destination);
  const temporary = await mkdtemp(path.join(parent, `.${path.basename(destination)}.restore-`), { mode: 0o700 });
  let published = false;
  try {
    const baseContext = {
      nodeId: verified.nodeId,
      taskId: verified.taskId,
      runId: verified.runId,
      versionId,
    };
    // AES versions unwrap a fresh DEK only for this authenticated restore pass.
    // Plaintext ZIP versions never possess or derive a DEK; their original bytes
    // are copied into private staging and independently SHA-256 checked again.
    const dek = descriptorEncryption(verified.descriptor) === 'AES-256-GCM'
      ? unwrapDataKey(
        masterKey,
        verified.descriptor.wrappedKey,
        encryptionContext({ ...baseContext, role: 'manifest', relativePath: '' }),
        verified.manifestDigest,
      )
      : null;
    try {
      const directories = verified.manifest.entries.filter((entry) => entry.type === 'directory')
        .sort((a, b) => a.path.split('/').length - b.path.split('/').length);
      for (const entry of directories) {
        await mkdir(safeJoin(temporary, entry.path, '清单路径'), { recursive: true, mode: 0o700 });
      }
      const files = verified.manifest.entries.filter((entry) => entry.type === 'file');
      for (const entry of files) {
        const destinationFile = safeJoin(temporary, entry.path, '清单路径');
        await mkdir(path.dirname(destinationFile), { recursive: true, mode: 0o700 });
        let handle;
        let output;
        try {
          handle = await open(destinationFile, 'wx', 0o600);
          output = handle.createWriteStream({ autoClose: false, start: 0 });
          const receipt = descriptorEncryption(verified.descriptor) === 'none'
            ? await provider.readPlaintextObject({
              runId: versionId,
              archivePath: entry.archivePath,
              expectedDigest: entry.plaintextDigest,
              expectedSize: entry.size,
              output,
              maxBytes: entry.size,
              operationContext,
            })
            : await provider.decryptObject({
              dek,
              context: encryptionContext({ ...baseContext, role: 'file', relativePath: entry.path }),
              objectRef: entry.objectRef,
              expectedDigest: entry.ciphertextDigest,
              expectedSize: entry.ciphertextSize,
              output,
              maxPlaintextBytes: entry.size + 1,
              operationContext,
            });
          if (receipt.plaintextDigest !== entry.plaintextDigest || receipt.plaintextSize !== entry.size) {
            throw new AgentError('CHECKSUM_MISMATCH', `恢复文件明文摘要失败: ${entry.path}`);
          }
          await handle.sync();
        } finally {
          output?.destroy();
          await handle?.close().catch(() => {});
        }
        await chmod(destinationFile, entry.mode & 0o777);
        const modified = new Date(entry.mtimeMs);
        await utimes(destinationFile, modified, modified);
      }
      for (const entry of directories.sort((a, b) => b.path.split('/').length - a.path.split('/').length)) {
        const directory = safeJoin(temporary, entry.path, '清单路径');
        await chmod(directory, entry.mode & 0o777);
        const modified = new Date(entry.mtimeMs);
        await utimes(directory, modified, modified);
      }
    } finally {
      dek?.fill(0);
    }
    const restoreReceipt = {
      format: RESTORE_RECEIPT_FORMAT,
      commandId: commandId ?? null,
      versionId,
      targetPath,
      manifestDigest: verified.manifestDigest,
      preparedAt: new Date().toISOString(),
    };
    await writeJsonAtomic(path.join(temporary, RESTORE_RECEIPT_FILE), {
      ...restoreReceipt,
      mac: restoreReceiptMac(masterKey, restoreReceipt),
    });
    if (await pathLstat(destination)) {
      if (commandId) return resumePublishedRestore({ destination, commandId, targetPath, verified, provider, masterKey });
      throw new AgentError('TARGET_EXISTS', '恢复目标在恢复期间出现；拒绝覆盖');
    }
    await rename(temporary, destination);
    published = true;
    await fsyncDirectory(parent);
    // Test-only dependency injection: a child process uses this exact point to
    // SIGKILL itself after durable publication and before command completion.
    await options.afterPublish?.({ destination, commandId: commandId ?? null, versionId });
    return restoreResult(verified, provider, destination, targetPath, false);
  } finally {
    if (!published) await rm(temporary, { recursive: true, force: true }).catch(() => {});
  }
}

export async function directRestore(options) {
  const provider = options?.provider;
  if (options?.operationContext || typeof provider?.createPackageOperation !== 'function') {
    return directRestoreUnlocked(options);
  }
  const operationContext = provider.createPackageOperation({ runId: options.versionId });
  try {
    return await directRestoreUnlocked({ ...options, operationContext });
  } finally {
    await provider.closePackageOperation(operationContext);
  }
}

// ---------------------------------------------------------------------------
// §11.7 原文件恢复（RESTORE_DOWNLOAD mode:"original"，downloadOnly:false）。
//
// 与 directRestore 的整批暂存恢复互补：按批次清单选择的文件/目录恢复到
// 节点备份下载目录下的全新独立目录（默认 original-<作业ID>）。整批强核验
// 仍沿用 verifyVersion——读回全部对象并确认描述符统计之后才允许创建任何
// 下载目录；选择展开、selectionDigest、目标预检、独立暂存复读核验、原子
// 发布与重试复验在本段实现。失败给出批次清单内的具体相对路径
// （failedPaths，上限 20 项）；禁止覆盖、越界、自动改名或失败后改走
// 其他恢复流程。

export const ORIGINAL_RESTORE_RECEIPT_FILE = '.yidongyunpan-original-restore-receipt.json';
const ORIGINAL_RESTORE_RECEIPT_FORMAT = 'original-restore-receipt/1';
const ORIGINAL_SELECTION_MAX_PATHS = 1000;
const ORIGINAL_SELECTION_FAILED_PATH_LIMIT = 20;
const ORIGINAL_TARGET_MAX_BYTES = 256;
const ORIGINAL_TARGET_MAX_SEGMENTS = 8;

/** 附加批次清单内的相对路径定位（仅进入回执 failedPaths，不进入消息白名单）。 */
function originalSelectionFailure(code, message, failedPaths = []) {
  const error = new AgentError(code, message);
  const bounded = failedPaths.filter((value) => typeof value === 'string').slice(0, ORIGINAL_SELECTION_FAILED_PATH_LIMIT);
  if (bounded.length > 0) error.failedPaths = bounded;
  return error;
}

/** 元组投影：与控制面 §11.7.3 冻结公式逐字一致。 */
export function originalSelectionTuples(entries) {
  return entries.map((entry) => (entry.type === 'directory'
    ? [entry.path, 'directory', null, null]
    : [entry.path, 'file', entry.size, entry.plaintextDigest]));
}

export function originalSelectionDigest(entries) {
  return `sha256:${createHash('sha256').update(JSON.stringify(originalSelectionTuples(entries)), 'utf8').digest('hex')}`;
}

/**
 * 展开选择：目录包含按斜线分隔的全部后代，交叠选择只计一次，隐式父目录
 * 不参与统计。paths 必须是 1..1000 个唯一规范相对路径且全部在清单内；
 * 重复、非法或未知选择均报错。结果按路径 JavaScript 字符串升序排列。
 */
export function expandOriginalSelection(manifest, paths) {
  if (!Array.isArray(paths) || paths.length === 0 || paths.length > ORIGINAL_SELECTION_MAX_PATHS) {
    throw new AgentError('INVALID_COMMAND', `paths 必须是 1–${ORIGINAL_SELECTION_MAX_PATHS} 个唯一清单相对路径`);
  }
  const entries = Array.isArray(manifest?.entries) ? manifest.entries : [];
  const byPath = new Map(entries.map((entry) => [entry.path, entry]));
  const requested = new Set();
  for (const value of paths) {
    let relative;
    try {
      relative = assertRelativePath(typeof value === 'string' ? value : '', '选择路径');
    } catch (error) {
      throw new AgentError('INVALID_COMMAND', `选择路径必须是规范相对路径: ${String(value).slice(0, 160)}`);
    }
    if (requested.has(relative)) {
      throw new AgentError('SELECTION_PATH_DUPLICATE', `选择路径重复: ${relative}`);
    }
    if (!byPath.has(relative)) {
      throw new AgentError('SELECTION_PATH_UNKNOWN', `选择路径不在批次清单内: ${relative}`);
    }
    requested.add(relative);
  }
  const selected = [];
  for (const [entryPath, entry] of byPath) {
    let chosen = requested.has(entryPath);
    if (!chosen) {
      const segments = entryPath.split('/');
      for (let index = 1; index < segments.length && !chosen; index += 1) {
        chosen = requested.has(segments.slice(0, index).join('/'));
      }
    }
    if (chosen) selected.push(entry);
  }
  selected.sort((left, right) => (left.path < right.path ? -1 : left.path > right.path ? 1 : 0));
  let fileCount = 0;
  let directoryCount = 0;
  let sizeBytes = 0;
  for (const entry of selected) {
    if (entry.type === 'directory') {
      directoryCount += 1;
      continue;
    }
    fileCount += 1;
    sizeBytes += entry.size;
  }
  return {
    entries: selected,
    fileCount,
    directoryCount,
    sizeBytes,
    selectionDigest: originalSelectionDigest(selected),
  };
}

function originalRestoreReceiptMac(masterKey, receipt) {
  const payload = JSON.stringify({
    format: receipt.format,
    commandId: receipt.commandId,
    restoreJobId: receipt.restoreJobId,
    versionId: receipt.versionId,
    targetPath: receipt.targetPath,
    manifestDigest: receipt.manifestDigest,
    selectionDigest: receipt.selectionDigest,
    fileCount: receipt.fileCount,
    directoryCount: receipt.directoryCount,
    sizeBytes: receipt.sizeBytes,
    preparedAt: receipt.preparedAt,
  });
  const key = Buffer.from(hkdfSync(
    'sha256', masterKey, 'yidongyunpan/original-restore-receipt/1', 'restore-ownership-authentication', 32,
  ));
  try {
    return createHmac('sha256', key).update(payload, 'utf8').digest('hex');
  } finally {
    key.fill(0);
  }
}

function assertAuthenticatedOriginalReceipt(masterKey, receipt) {
  if (typeof receipt?.mac !== 'string' || !/^[0-9a-f]{64}$/.test(receipt.mac)) {
    throw new AgentError('TARGET_EXISTS', '原文件恢复目标缺少有效所有权凭据；拒绝覆盖');
  }
  const expected = Buffer.from(originalRestoreReceiptMac(masterKey, receipt), 'hex');
  const actual = Buffer.from(receipt.mac, 'hex');
  if (!timingSafeEqual(expected, actual)) {
    throw new AgentError('TARGET_EXISTS', '原文件恢复目标所有权凭据认证失败；拒绝覆盖');
  }
}

function assertOriginalMetadata(stat, entry, relative) {
  const expectedMtimeMs = new Date(entry.mtimeMs).getTime();
  if ((stat.mode & 0o777) !== (entry.mode & 0o777)
    || !Number.isFinite(expectedMtimeMs)
    || Math.abs(stat.mtimeMs - expectedMtimeMs) > RESTORE_MTIME_TOLERANCE_MS) {
    throw new AgentError('RESTORE_CONTENT_MISMATCH', `已恢复权限或修改时间不匹配: ${relative}`);
  }
}

function originalRestoreResult({
  commandId, restoreJobId, versionId, targetDir, manifestDigest, selectionDigest,
  fileCount, directoryCount, sizeBytes, resumed,
}) {
  return {
    mode: 'original',
    commandId,
    restoreJobId,
    versionId,
    targetDir,
    manifestDigest,
    selectionDigest,
    fileCount,
    directoryCount,
    sizeBytes,
    verified: true,
    ...(resumed ? { resumed: true } : {}),
  };
}

/**
 * 独立读回核验：逐项复读目录中的选择内容——类型、大小、SHA-256 明文
 * 摘要、权限与修改时间都必须与清单一致（不信任写入期回执）。隐式父
 * 目录只要求是安全目录；除恢复所有权凭据外不允许任何清单外路径。
 */
async function verifyOriginalSelectionOnDisk(directory, selection) {
  const expected = new Map(selection.entries.map((entry) => [entry.path, entry]));
  const implicitDirectories = new Set();
  for (const relative of expected.keys()) {
    const segments = relative.split('/');
    for (let index = 1; index < segments.length; index += 1) {
      const parent = segments.slice(0, index).join('/');
      if (!expected.has(parent)) implicitDirectories.add(parent);
    }
  }
  const failed = [];
  const extra = [];
  const seen = new Set();
  const stack = [''];
  while (stack.length > 0) {
    const relativeDirectory = stack.pop();
    const absoluteDirectory = relativeDirectory ? safeJoin(directory, relativeDirectory, '已恢复目录') : directory;
    let children;
    try {
      children = await readdir(absoluteDirectory, { withFileTypes: true });
    } catch (error) {
      throw originalSelectionFailure('RESTORE_CONTENT_MISMATCH',
        `原文件恢复目录不可读取: ${relativeDirectory || '.'}`, []);
    }
    for (const child of children) {
      const relative = relativeDirectory ? `${relativeDirectory}/${child.name}` : child.name;
      const absolute = path.join(absoluteDirectory, child.name);
      const stat = await pathLstat(absolute);
      if (relative === ORIGINAL_RESTORE_RECEIPT_FILE) {
        if (!stat?.isFile() || stat.isSymbolicLink()) extra.push(relative);
        else seen.add(relative);
        continue;
      }
      const entry = expected.get(relative);
      if (entry?.type === 'directory') {
        if (!stat?.isDirectory() || stat.isSymbolicLink()) {
          failed.push(relative);
          continue;
        }
        try {
          assertOriginalMetadata(stat, entry, relative);
          seen.add(relative);
          stack.push(relative);
        } catch {
          failed.push(relative);
        }
        continue;
      }
      if (entry?.type === 'file') {
        if (!stat?.isFile() || stat.isSymbolicLink()) {
          failed.push(relative);
          continue;
        }
        try {
          assertOriginalMetadata(stat, entry, relative);
          const hashed = await hashFile(absolute);
          if (hashed.size !== entry.size || hashed.digest !== entry.plaintextDigest) {
            throw new AgentError('RESTORE_CONTENT_MISMATCH', `已恢复文件内容不匹配: ${relative}`);
          }
          seen.add(relative);
        } catch {
          failed.push(relative);
        }
        continue;
      }
      if (!entry && implicitDirectories.has(relative) && stat?.isDirectory() && !stat.isSymbolicLink()) {
        seen.add(relative);
        stack.push(relative);
        continue;
      }
      extra.push(relative);
    }
  }
  for (const relative of expected.keys()) {
    if (!seen.has(relative)) failed.push(relative);
  }
  if (failed.length > 0 || extra.length > 0) {
    const named = [...failed, ...extra];
    throw originalSelectionFailure('RESTORE_CONTENT_MISMATCH',
      `原文件恢复内容核验失败: ${named.slice(0, ORIGINAL_SELECTION_FAILED_PATH_LIMIT).join('、')}`
        + (named.length > ORIGINAL_SELECTION_FAILED_PATH_LIMIT ? ` 等 ${named.length} 项` : ''),
      failed);
  }
}

/**
 * 重试复验：目标目录已存在时，只有本命令（同 commandId、同选择）的
 * 所有权凭据通过认证，且全部落盘内容复读一致，才按原结果回报；否则
 * 一律按覆盖拒绝，不顺延、不改名。
 */
async function resumePublishedOriginalRestore({
  destination, commandId, restoreJobId, targetPath, verified, masterKey, selection,
}) {
  const receiptPath = path.join(destination, ORIGINAL_RESTORE_RECEIPT_FILE);
  const receiptStat = await pathLstat(receiptPath);
  if (!receiptStat?.isFile() || receiptStat.isSymbolicLink()) {
    throw new AgentError('TARGET_EXISTS', '原文件恢复目标已存在且没有可验证的本命令所有权凭据；拒绝覆盖');
  }
  let receipt;
  try {
    receipt = await readJson(receiptPath, { missing: null, maxBytes: 64 * 1024 });
  } catch (error) {
    throw new AgentError('TARGET_EXISTS', '原文件恢复目标所有权凭据不可读；拒绝覆盖', { cause: error });
  }
  if (receipt?.format !== ORIGINAL_RESTORE_RECEIPT_FORMAT
    || receipt.commandId !== (commandId ?? null)
    || receipt.restoreJobId !== restoreJobId
    || receipt.versionId !== verified.versionId
    || receipt.targetPath !== targetPath
    || receipt.manifestDigest !== verified.manifestDigest
    || receipt.selectionDigest !== selection.selectionDigest
    || receipt.fileCount !== selection.fileCount
    || receipt.directoryCount !== selection.directoryCount
    || receipt.sizeBytes !== selection.sizeBytes
    || typeof receipt.preparedAt !== 'string') {
    throw new AgentError('TARGET_EXISTS', '原文件恢复目标不属于当前命令或选择；拒绝覆盖');
  }
  assertAuthenticatedOriginalReceipt(masterKey, receipt);
  const rootStat = await pathLstat(destination);
  if (!rootStat?.isDirectory() || rootStat.isSymbolicLink()) {
    throw new AgentError('RESTORE_CONTENT_MISMATCH', '已发布原文件恢复根目录类型发生变化');
  }
  await verifyOriginalSelectionOnDisk(destination, selection);
  return { resumed: true };
}

async function restoreOriginalsUnlocked(options) {
  const {
    provider: injectedProvider, repositoryRoot, masterKey, versionId,
    subdirectory = '', paths, manifestDigest, selectionDigest,
    fileCount, directoryCount, sizeBytes, downloadRoot, targetPath,
    commandId, restoreJobId, taskId = null, sourceNodeId = null,
    operationContext = null, reservedBytes = 64 * 1024 * 1024,
  } = options;

  assertVersionId(versionId);
  if (typeof restoreJobId !== 'string' || !restoreJobId || restoreJobId.length > 128 || /[\r\n\0]/.test(restoreJobId)) {
    throw new AgentError('INVALID_COMMAND', '原文件恢复 restoreJobId 必须是 1–128 字符字符串');
  }
  if (commandId !== undefined && (typeof commandId !== 'string' || !commandId || commandId.length > 200)) {
    throw new AgentError('INVALID_COMMAND', '原文件恢复 commandId 必须是 1–200 字符字符串');
  }
  // 预检声明数量与摘要格式：任何非法值都在打开任何存储前拒绝。
  for (const [label, value] of [['fileCount', fileCount], ['directoryCount', directoryCount], ['sizeBytes', sizeBytes]]) {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new AgentError('INVALID_COMMAND', `原文件恢复 ${label} 必须是非负整数`);
    }
  }
  for (const [label, value] of [['manifestDigest', manifestDigest], ['selectionDigest', selectionDigest]]) {
    if (typeof value !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(value)) {
      throw new AgentError('INVALID_COMMAND', `原文件恢复 ${label} 必须是 sha256 加冒号及 64 位小写十六进制`);
    }
  }
  if (typeof downloadRoot !== 'string' || !path.isAbsolute(downloadRoot)) {
    throw new AgentError('INVALID_COMMAND', '原文件恢复下载根必须是绝对路径');
  }
  // 目标目录：默认 original-<作业ID>；指定目录必须是全新的安全相对目录。
  let finalTargetPath = targetPath;
  if (finalTargetPath === undefined || finalTargetPath === null || finalTargetPath === '') {
    finalTargetPath = `original-${restoreJobId}`;
  }
  if (typeof finalTargetPath !== 'string' || finalTargetPath.length > ORIGINAL_TARGET_MAX_BYTES
    || finalTargetPath.split('/').length > ORIGINAL_TARGET_MAX_SEGMENTS) {
    throw new AgentError('UNSAFE_PATH', `原文件恢复目录最长 ${ORIGINAL_TARGET_MAX_BYTES} 字符且最多 ${ORIGINAL_TARGET_MAX_SEGMENTS} 层`);
  }
  assertRelativePath(finalTargetPath, '原文件恢复目录');

  // 密钥预检：缺失或格式错误立即失败，不触达任何批次对象。
  const key = parseMasterKey(masterKey);
  const provider = injectedProvider || await openDefaultProvider(repositoryRoot);

  // 整批强核验：读回描述符、清单与全部对象；错密钥、缺失或损坏对象都在
  // 创建任何下载目录之前失败（与 directRestore 同一 verifyVersion 路径）。
  let verified;
  try {
    verified = await verifyVersion({
      provider, repositoryRoot, masterKey: key, versionId, subdirectory, operationContext,
    });
  } catch (error) {
    if (error instanceof AgentError && typeof error.entryPath === 'string' && error.entryPath) {
      throw originalSelectionFailure(error.code, error.message, [error.entryPath]);
    }
    throw error;
  }

  // 批次与命令身份复核：清单摘要、任务与源节点必须与批次描述符一致。
  if (verified.manifestDigest !== manifestDigest) {
    throw new AgentError('RESTORE_MANIFEST_MISMATCH', '批次清单摘要与命令声明不一致，请重新读取清单后再选择');
  }
  if (taskId !== null && (typeof taskId !== 'string' || !taskId)) {
    throw new AgentError('INVALID_COMMAND', '原文件恢复命令必须携带 taskId 复核批次归属');
  }
  if (taskId !== null && verified.taskId !== taskId) {
    throw new AgentError('RESTORE_IDENTITY_MISMATCH', '批次任务与命令声明不一致，拒绝恢复原文件');
  }
  if (sourceNodeId !== null && (typeof sourceNodeId !== 'string' || !sourceNodeId)) {
    throw new AgentError('INVALID_COMMAND', '原文件恢复命令必须携带源节点坐标复核批次归属');
  }
  if (sourceNodeId !== null && verified.nodeId !== sourceNodeId) {
    throw new AgentError('RESTORE_IDENTITY_MISMATCH', '批次源节点与命令声明不一致，拒绝恢复原文件');
  }
  if (verified.manifest.entries.some((entry) => entry.path === ORIGINAL_RESTORE_RECEIPT_FILE
    || entry.path === RESTORE_RECEIPT_FILE)) {
    throw new AgentError('RESTORE_METADATA_CONFLICT', '清单使用了恢复所有权凭据保留文件名');
  }

  // 选择展开与冻结摘要/数量校验：仍在创建任何下载目录之前。
  const selection = expandOriginalSelection(verified.manifest, paths);
  if (selection.selectionDigest !== selectionDigest) {
    throw new AgentError('RESTORE_SELECTION_MISMATCH', '选择展开摘要与命令声明不一致，拒绝恢复原文件');
  }
  if (selection.fileCount !== fileCount || selection.directoryCount !== directoryCount
    || selection.sizeBytes !== sizeBytes) {
    throw new AgentError('RESTORE_SELECTION_MISMATCH',
      `选择展开数量与命令声明不一致（文件 ${selection.fileCount}/${fileCount}，`
        + `目录 ${selection.directoryCount}/${directoryCount}，字节 ${selection.sizeBytes}/${sizeBytes}）`);
  }

  await mkdir(downloadRoot, { recursive: true, mode: 0o700 });
  const root = await realpath(downloadRoot);
  await assertNoSymlinkComponents(root);
  const destination = safeJoin(root, finalTargetPath, '原文件恢复目录');
  if (destination !== path.join(root, finalTargetPath)) {
    throw new AgentError('UNSAFE_PATH', '原文件恢复目录必须与下载根及相对路径精确一致');
  }

  const existing = await pathLstat(destination);
  if (existing) {
    if (!existing.isDirectory() || existing.isSymbolicLink()) {
      throw new AgentError('TARGET_EXISTS', '原文件恢复目标已存在且不是目录；拒绝覆盖');
    }
    // 重试复验：本命令凭据、选择与落盘内容全部复读一致才按原结果回报。
    const resumed = await resumePublishedOriginalRestore({
      destination, commandId, restoreJobId, targetPath: finalTargetPath, verified, masterKey: key, selection,
    });
    return originalRestoreResult({
      commandId, restoreJobId, versionId, targetDir: destination, manifestDigest, selectionDigest,
      fileCount, directoryCount, sizeBytes, resumed: resumed.resumed,
    });
  }

  // 空间预检：声明字节数已与展开选择核对一致，按下载根所在文件系统预留。
  await assertDirectoryCapacity({
    root,
    additionalBytes: sizeBytes,
    reservedBytes: Number.isSafeInteger(reservedBytes) && reservedBytes >= 0 ? reservedBytes : 64 * 1024 * 1024,
  });

  const parentRelative = path.posix.dirname(finalTargetPath) === '.' ? '' : path.posix.dirname(finalTargetPath);
  await makeSecureDirectories(root, parentRelative);
  const parent = path.dirname(destination);
  const temporary = await mkdtemp(path.join(parent, `.${path.basename(destination)}.original-`), { mode: 0o700 });
  let published = false;
  try {
    const baseContext = {
      nodeId: verified.nodeId,
      taskId: verified.taskId,
      runId: verified.runId,
      versionId,
    };
    const encryption = descriptorEncryption(verified.descriptor);
    // AES 批次仅为本次恢复解包一个新的 DEK；明文 ZIP 批次不持有 DEK。
    const dek = encryption === 'AES-256-GCM'
      ? unwrapDataKey(
        key,
        verified.descriptor.wrappedKey,
        encryptionContext({ ...baseContext, role: 'manifest', relativePath: '' }),
        verified.manifestDigest,
      )
      : null;
    const failed = [];
    try {
      // 显式目录（含空目录）先建，文件按清单相对路径逐个落盘暂存目录。
      const directories = selection.entries.filter((entry) => entry.type === 'directory');
      for (const entry of directories) {
        await mkdir(safeJoin(temporary, entry.path, '清单路径'), { recursive: true, mode: 0o700 });
      }
      for (const entry of selection.entries) {
        if (entry.type !== 'file') continue;
        const destinationFile = safeJoin(temporary, entry.path, '清单路径');
        try {
          await mkdir(path.dirname(destinationFile), { recursive: true, mode: 0o700 });
          let handle;
          let output;
          try {
            handle = await open(destinationFile, 'wx', 0o600);
            output = handle.createWriteStream({ autoClose: false, start: 0 });
            const receipt = encryption === 'none'
              ? await provider.readPlaintextObject({
                runId: versionId,
                archivePath: entry.archivePath,
                expectedDigest: entry.plaintextDigest,
                expectedSize: entry.size,
                output,
                maxBytes: entry.size,
                operationContext,
              })
              : await provider.decryptObject({
                dek,
                context: encryptionContext({ ...baseContext, role: 'file', relativePath: entry.path }),
                objectRef: entry.objectRef,
                expectedDigest: entry.ciphertextDigest,
                expectedSize: entry.ciphertextSize,
                output,
                maxPlaintextBytes: entry.size + 1,
                operationContext,
              });
            if (receipt.plaintextDigest !== entry.plaintextDigest || receipt.plaintextSize !== entry.size) {
              throw new AgentError('CHECKSUM_MISMATCH', `恢复原文件明文摘要失败: ${entry.path}`);
            }
            await handle.sync();
          } finally {
            output?.destroy();
            await handle?.close().catch(() => {});
          }
          await chmod(destinationFile, entry.mode & 0o777);
          const modified = new Date(entry.mtimeMs);
          await utimes(destinationFile, modified, modified);
        } catch (error) {
          if (error instanceof AgentError && error.code === 'TARGET_EXISTS') throw error;
          failed.push(entry.path);
        }
      }
      for (const entry of [...directories].sort((left, right) => right.path.split('/').length - left.path.split('/').length)) {
        const directory = safeJoin(temporary, entry.path, '清单路径');
        await chmod(directory, entry.mode & 0o777);
        const modified = new Date(entry.mtimeMs);
        await utimes(directory, modified, modified);
      }
    } finally {
      dek?.fill(0);
    }
    if (failed.length > 0) {
      throw originalSelectionFailure('RESTORE_CONTENT_MISMATCH',
        `原文件写入暂存目录失败: ${failed.slice(0, ORIGINAL_SELECTION_FAILED_PATH_LIMIT).join('、')}`
          + (failed.length > ORIGINAL_SELECTION_FAILED_PATH_LIMIT ? ` 等 ${failed.length} 项` : ''),
        failed);
    }
    // 独立读回核验：不信任写入期回执，逐项重新读取暂存内容比对。
    await verifyOriginalSelectionOnDisk(temporary, selection);
    // 所有权凭据：把本命令、选择与主密钥绑定写入发布目录（不计入数量）。
    const receipt = {
      format: ORIGINAL_RESTORE_RECEIPT_FORMAT,
      commandId: commandId ?? null,
      restoreJobId,
      versionId,
      targetPath: finalTargetPath,
      manifestDigest,
      selectionDigest,
      fileCount,
      directoryCount,
      sizeBytes,
      preparedAt: new Date().toISOString(),
    };
    await writeJsonAtomic(path.join(temporary, ORIGINAL_RESTORE_RECEIPT_FILE), {
      ...receipt,
      mac: originalRestoreReceiptMac(key, receipt),
    });
    if (await pathLstat(destination)) {
      if (commandId) {
        const resumed = await resumePublishedOriginalRestore({
          destination, commandId, restoreJobId, targetPath: finalTargetPath, verified, masterKey: key, selection,
        });
        return originalRestoreResult({
          commandId, restoreJobId, versionId, targetDir: destination, manifestDigest, selectionDigest,
          fileCount, directoryCount, sizeBytes, resumed: resumed.resumed,
        });
      }
      throw new AgentError('TARGET_EXISTS', '原文件恢复目标在恢复期间出现；拒绝覆盖');
    }
    await rename(temporary, destination);
    published = true;
    await fsyncDirectory(parent);
    return originalRestoreResult({
      commandId, restoreJobId, versionId, targetDir: destination, manifestDigest, selectionDigest,
      fileCount, directoryCount, sizeBytes, resumed: false,
    });
  } finally {
    if (!published) await rm(temporary, { recursive: true, force: true }).catch(() => {});
  }
}

/**
 * §11.7 原文件恢复核心：整批强核验 + 选择展开校验 + 独立暂存复读 +
 * 原子发布 + 重试复验。options 与 directRestore 对齐：local-fs 传
 * repositoryRoot（rootRef 已包含任务子目录，只拼接一次）；云盘传已绑定
 * 账号的 provider 与批次 subdirectory。
 */
export async function restoreOriginals(options) {
  const provider = options?.provider;
  if (options?.operationContext || typeof provider?.createPackageOperation !== 'function') {
    return restoreOriginalsUnlocked(options);
  }
  const operationContext = provider.createPackageOperation({ runId: options.versionId });
  try {
    return await restoreOriginalsUnlocked({ ...options, operationContext });
  } finally {
    await provider.closePackageOperation(operationContext);
  }
}
