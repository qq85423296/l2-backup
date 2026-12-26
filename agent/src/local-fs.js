import path from 'node:path';
import { Readable } from 'node:stream';
import { createHash, randomUUID } from 'node:crypto';
import { link, lstat, mkdir, open, readFile, readdir, realpath, rename, rm, rmdir, unlink } from 'node:fs/promises';
import { AgentError } from './errors.js';
import { fsyncDirectory, hashFile, pathLstat } from './fs-utils.js';
import { assertNoSymlinkComponents, assertRelativePath, isWithin, safeJoin } from './paths.js';
import { assertDirectoryCapacity } from './capacity.js';
import { assertVersionId, encryptionContext, unwrapDataKey } from './crypto.js';
import { readSealedObject, readSealedObjectToBuffer, sealObject, verifySealedObject } from './object-codec.js';

// Re-exported for compatibility: the on-disk object header is owned by the
// shared codec, but callers historically imported it from this module.
export { OBJECT_HEADER_SIZE } from './object-codec.js';

const MAX_MANIFEST_BYTES = 64 * 1024 * 1024;
const SHA256_DIGEST = /^sha256:[0-9a-f]{64}$/;
const OBJECT_REF = /^objects\/[0-9a-f]{2}\/[0-9a-f]{2}\/[0-9a-f]{64}\.bin$/;

function digestObjectRef(digest) {
  if (!/^sha256:[0-9a-f]{64}$/.test(digest)) throw new AgentError('INVALID_FORMAT', '对象 SHA-256 摘要格式无效');
  const hex = digest.slice(7);
  return `objects/${hex.slice(0, 2)}/${hex.slice(2, 4)}/${hex}.bin`;
}

function normalizeBrowsePath(value = '') {
  if (value === '' || value === undefined || value === null) return '';
  if (typeof value !== 'string' || value.length > 1024 || value.includes('\0') || value.includes('\\') || path.posix.isAbsolute(value)) {
    throw new AgentError('UNSAFE_PATH', '目录浏览路径必须是安全的相对路径');
  }
  const segments = value.split('/');
  if (segments.some((segment) => !segment || segment === '.' || segment === '..')) throw new AgentError('UNSAFE_PATH', '目录浏览路径包含不安全路径段');
  return path.posix.normalize(value);
}

function encodeBrowseCursor({ accountId, rootRef, path: relative, generation, after }) {
  return Buffer.from(JSON.stringify({ accountId, rootRef, path: relative, generation, after })).toString('base64url');
}

function decodeBrowseCursor(value, { accountId, rootRef, path: relative, generation }) {
  if (!value) return '';
  let parsed;
  try { parsed = JSON.parse(Buffer.from(String(value), 'base64url').toString('utf8')); } catch {
    throw new AgentError('CURSOR_INVALID', '目录浏览游标格式无效');
  }
  if (parsed.accountId !== accountId || parsed.rootRef !== rootRef || parsed.path !== relative || typeof parsed.after !== 'string') {
    throw new AgentError('CURSOR_INVALID', '目录浏览游标无效或账号、根目录、路径不匹配');
  }
  if (parsed.generation !== generation) throw new AgentError('CURSOR_STALE', '目录内容已变化，请从第一页重新读取');
  return parsed.after;
}

function isRecord(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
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
    throw new AgentError('INVALID_FORMAT', '剩余版本描述符 encryption/encrypted 标志缺失、矛盾或不受支持');
  }
  return descriptor.encryption;
}

function assertDescriptorIdentity(descriptor, versionId) {
  if (!isRecord(descriptor) || descriptor.format !== 'backup-descriptor/1') {
    throw new AgentError('INVALID_FORMAT', '版本描述符格式不受支持；已停止对象回收');
  }
  if (descriptor.versionId !== versionId || descriptor.runId !== versionId) {
    throw new AgentError('INVALID_FORMAT', '版本描述符版本身份不匹配；已停止对象回收');
  }
  if (typeof descriptor.nodeId !== 'string' || typeof descriptor.taskId !== 'string'
    || typeof descriptor.createdAt !== 'string') {
    throw new AgentError('INVALID_FORMAT', '版本描述符缺少有效节点、任务或时间上下文；已停止对象回收');
  }
  if (!isRecord(descriptor.manifest) || typeof descriptor.manifestDigest !== 'string'
    || !SHA256_DIGEST.test(descriptor.manifestDigest)
    || descriptor.manifest.manifestDigest !== descriptor.manifestDigest) {
    throw new AgentError('INVALID_FORMAT', '版本描述符清单摘要无效或不一致；已停止对象回收');
  }
  if (!Number.isSafeInteger(descriptor.fileCount) || descriptor.fileCount < 0
    || !Number.isSafeInteger(descriptor.sizeBytes) || descriptor.sizeBytes < 0) {
    throw new AgentError('INVALID_FORMAT', '版本描述符统计字段无效；已停止对象回收');
  }
}

function validateEntryPathModeAndTime(entry) {
  if (typeof entry.path !== 'string') {
    throw new AgentError('INVALID_FORMAT', '清单条目缺少路径；已停止对象回收');
  }
  try {
    assertRelativePath(entry.path, '清单路径');
  } catch (error) {
    throw new AgentError('INVALID_FORMAT', '清单条目路径不安全；已停止对象回收', { cause: error });
  }
  if (!Number.isInteger(entry.mode) || entry.mode < 0 || entry.mode > 0o777
    || typeof entry.mtimeMs !== 'number' || !Number.isFinite(entry.mtimeMs)
    || !Number.isFinite(new Date(entry.mtimeMs).getTime())) {
    throw new AgentError('INVALID_FORMAT', '清单条目权限或修改时间无效；已停止对象回收');
  }
}

function assertUniqueManifestPaths(entries) {
  const byPath = new Map();
  for (const entry of entries) {
    if (byPath.has(entry.path)) {
      throw new AgentError('INVALID_FORMAT', '清单包含重复路径；已停止对象回收');
    }
    byPath.set(entry.path, entry);
  }
  for (const entry of byPath.values()) {
    const segments = entry.path.split('/');
    for (let index = 1; index < segments.length; index += 1) {
      const parent = byPath.get(segments.slice(0, index).join('/'));
      if (parent?.type === 'file') {
        throw new AgentError('INVALID_FORMAT', '清单存在文件与目录路径冲突；已停止对象回收');
      }
    }
  }
}

function parseGcManifest(manifest, versionId, descriptor, addReference) {
  if (!isRecord(manifest) || manifest.format !== 'backup-format/1'
    || manifest.versionId !== versionId || manifest.runId !== descriptor.runId
    || manifest.nodeId !== descriptor.nodeId || manifest.taskId !== descriptor.taskId
    || manifest.createdAt !== descriptor.createdAt) {
    throw new AgentError('INVALID_FORMAT', '加密清单身份或格式不匹配；已停止对象回收');
  }
  const hasDescriptorFlags = Object.hasOwn(descriptor, 'encryption') || Object.hasOwn(descriptor, 'encrypted');
  if (hasDescriptorFlags) {
    if (manifest.encryption !== descriptor.encryption || manifest.encrypted !== descriptor.encrypted) {
      throw new AgentError('INVALID_FORMAT', '清单与描述符加密模式不一致；已停止对象回收');
    }
  } else if (manifest.encryption !== undefined || manifest.encrypted !== undefined) {
    throw new AgentError('INVALID_FORMAT', '旧 AES 描述符不得搭配带加密标志的新清单；已停止对象回收');
  }
  if (!Array.isArray(manifest.entries)) {
    throw new AgentError('INVALID_FORMAT', '加密清单 entries 必须是数组；已停止对象回收');
  }
  let fileCount = 0;
  let sizeBytes = 0;
  for (const entry of manifest.entries) {
    if (!isRecord(entry) || !['file', 'directory'].includes(entry.type)) {
      throw new AgentError('INVALID_FORMAT', '加密清单条目类型无效；已停止对象回收');
    }
    validateEntryPathModeAndTime(entry);
    if (entry.type === 'directory') {
      if (entry.objectRef !== undefined || entry.ciphertextDigest !== undefined || entry.ciphertextSize !== undefined) {
        throw new AgentError('INVALID_FORMAT', '加密清单目录条目不得包含对象字段；已停止对象回收');
      }
      continue;
    }
    fileCount += 1;
    if (!Number.isSafeInteger(entry.size) || entry.size < 0
      || typeof entry.plaintextDigest !== 'string' || !SHA256_DIGEST.test(entry.plaintextDigest)) {
      throw new AgentError('INVALID_FORMAT', '加密清单文件大小或明文摘要无效；已停止对象回收');
    }
    sizeBytes += entry.size;
    if (typeof entry.ciphertextDigest !== 'string' || !SHA256_DIGEST.test(entry.ciphertextDigest)
      || !Number.isSafeInteger(entry.ciphertextSize) || entry.ciphertextSize < 0
      || typeof entry.objectRef !== 'string' || entry.objectRef !== digestObjectRef(entry.ciphertextDigest)) {
      throw new AgentError('INVALID_FORMAT', '加密清单文件条目对象坐标无效；已停止对象回收');
    }
    addReference(entry.objectRef);
  }
  assertUniqueManifestPaths(manifest.entries);
  if (descriptor.fileCount !== fileCount || descriptor.sizeBytes !== sizeBytes) {
    throw new AgentError('CHECKSUM_MISMATCH', '版本描述符统计与加密清单不一致；已停止对象回收');
  }
}

function assertNoPlaintextEncryptionArtifacts(value) {
  if (Array.isArray(value)) {
    for (const item of value) assertNoPlaintextEncryptionArtifacts(item);
    return;
  }
  if (!isRecord(value)) return;
  for (const [key, item] of Object.entries(value)) {
    if (['wrappedKey', 'objectRef', 'ciphertextDigest', 'ciphertextSize'].includes(key)) {
      throw new AgentError('INVALID_FORMAT', '明文描述符或清单包含加密字段；已停止对象回收');
    }
    assertNoPlaintextEncryptionArtifacts(item);
  }
}

function statSignature(stat) {
  return [stat.dev, stat.ino, stat.size, stat.mtimeMs, stat.ctimeMs, stat.mode].join(':');
}

function contentDigest(value) {
  return `sha256:${createHash('sha256').update(value).digest('hex')}`;
}

function retryableStateError(message) {
  return new AgentError('INVALID_STATE', message, { retryable: true });
}

async function inspectRepositoryRoot(root) {
  const rootPath = path.resolve(root);
  const rootStat = await pathLstat(rootPath);
  if (!rootStat || rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new AgentError('UNSAFE_PATH', '仓库根目录类型不安全或已发生变化');
  }
  let resolved;
  try {
    resolved = await realpath(rootPath);
  } catch (error) {
    throw new AgentError('UNSAFE_PATH', '仓库根目录物理路径无法核实', { cause: error });
  }
  if (path.resolve(resolved) !== rootPath) {
    throw new AgentError('UNSAFE_PATH', '仓库根目录必须是已核实的规范物理路径');
  }
  return { root: rootPath, rootDev: rootStat.dev };
}

async function inspectPhysicalDirectory(absolute, { rootReal, rootDev, label, allowMissing = false }) {
  let stat;
  try {
    stat = await lstat(absolute);
  } catch (error) {
    if (error.code === 'ENOENT') stat = null;
    else throw error;
  }
  if (!stat) {
    if (allowMissing) return null;
    throw new AgentError('UNSAFE_PATH', `${label}不存在或类型不符合仓库约束`);
  }
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new AgentError('UNSAFE_PATH', `${label}不得为符号链接或非目录`);
  }
  if (stat.dev !== rootDev) {
    throw new AgentError('UNSAFE_PATH', `${label}超出允许的物理仓库设备`);
  }
  let resolved;
  try {
    resolved = await realpath(absolute);
  } catch (error) {
    throw new AgentError('UNSAFE_PATH', `${label}物理路径无法核实`, { cause: error });
  }
  if (path.resolve(resolved) !== path.resolve(absolute) || !isWithin(rootReal, resolved)) {
    throw new AgentError('UNSAFE_PATH', `${label}超出允许的物理仓库`);
  }
  return stat;
}

async function inspectPhysicalFile(absolute, { rootReal, rootDev, label, maxBytes = undefined } = {}) {
  let stat;
  try {
    stat = await lstat(absolute);
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new AgentError('UNSAFE_PATH', `${label}不得为符号链接或非普通文件`);
  }
  if (maxBytes !== undefined && stat.size > maxBytes) {
    throw new AgentError('INVALID_FORMAT', `${label}大小超过安全上限`);
  }
  if (rootDev !== undefined && stat.dev !== rootDev) {
    throw new AgentError('UNSAFE_PATH', `${label}超出允许的物理仓库设备`);
  }
  if (rootReal !== undefined) {
    let resolved;
    try {
      resolved = await realpath(absolute);
    } catch (error) {
      throw new AgentError('UNSAFE_PATH', `${label}物理路径无法核实`, { cause: error });
    }
    if (path.resolve(resolved) !== path.resolve(absolute) || !isWithin(rootReal, resolved)) {
      throw new AgentError('UNSAFE_PATH', `${label}超出允许的物理仓库`);
    }
  }
  return stat;
}

async function inspectRepositoryLayout(provider) {
  const rootInfo = await inspectRepositoryRoot(provider.root);
  const versionsRoot = path.join(rootInfo.root, 'versions');
  const objectsRoot = path.join(rootInfo.root, 'objects');
  const temporaryRoot = path.join(rootInfo.root, '.tmp');
  if (path.resolve(provider.versionsRoot) !== versionsRoot
    || path.resolve(provider.objectsRoot) !== objectsRoot
    || path.resolve(provider.temporaryRoot) !== temporaryRoot) {
    throw new AgentError('UNSAFE_PATH', '仓库目录字段与允许的物理仓库不一致');
  }
  await inspectPhysicalDirectory(versionsRoot, {
    rootReal: rootInfo.root, rootDev: rootInfo.rootDev, label: 'versions 目录',
  });
  await inspectPhysicalDirectory(objectsRoot, {
    rootReal: rootInfo.root, rootDev: rootInfo.rootDev, label: 'objects 目录',
  });
  await inspectPhysicalDirectory(temporaryRoot, {
    rootReal: rootInfo.root, rootDev: rootInfo.rootDev, label: '.tmp 目录',
  });
  return { ...rootInfo, versionsRoot, objectsRoot, temporaryRoot };
}

function versionEntryKind(entry) {
  if (entry.isSymbolicLink()) return 'symlink';
  if (entry.isDirectory()) return 'directory';
  if (entry.isFile()) return 'file';
  return 'other';
}

function snapshotVersionEntries(entries) {
  return entries.map((entry) => `${entry.name}:${versionEntryKind(entry)}`).sort();
}

function sameStringList(left, right) {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

async function createGcTempDirectory(layout, versionId) {
  for (let attempt = 0; attempt < 8; attempt += 1) {
    const candidate = path.join(layout.temporaryRoot, `gc-${versionId}-${randomUUID()}`);
    try {
      await mkdir(candidate, { mode: 0o700 });
    } catch (error) {
      if (error.code === 'EEXIST') continue;
      throw error;
    }
    await fsyncDirectory(layout.temporaryRoot);
    await inspectPhysicalDirectory(candidate, {
      rootReal: layout.root, rootDev: layout.rootDev, label: 'GC 临时目录',
    });
    return candidate;
  }
  throw retryableStateError('无法创建本次独有的 GC 临时目录；已停止删除');
}

export class LocalFsProvider {
  constructor(root) {
    this.type = 'local-fs';
    this.root = root;
    this.objectsRoot = path.join(root, 'objects');
    this.versionsRoot = path.join(root, 'versions');
    this.temporaryRoot = path.join(root, '.tmp');
  }

  static async open(repositoryRoot) {
    if (typeof repositoryRoot !== 'string' || !path.isAbsolute(repositoryRoot)) {
      throw new AgentError('INVALID_CONFIG', 'AGENT_REPOSITORY_ROOT 必须是绝对路径');
    }
    await mkdir(repositoryRoot, { recursive: true, mode: 0o700 });
    const root = await realpath(repositoryRoot);
    await assertNoSymlinkComponents(root);
    const provider = new LocalFsProvider(root);
    await Promise.all([
      mkdir(provider.objectsRoot, { recursive: true, mode: 0o700 }),
      mkdir(provider.versionsRoot, { recursive: true, mode: 0o700 }),
      mkdir(provider.temporaryRoot, { recursive: true, mode: 0o700 }),
    ]);
    return provider;
  }

  objectPath(objectRef) {
    if (typeof objectRef !== 'string' || !/^objects\/[0-9a-f]{2}\/[0-9a-f]{2}\/[0-9a-f]{64}\.bin$/.test(objectRef)) {
      throw new AgentError('INVALID_FORMAT', '对象引用格式无效');
    }
    return path.join(this.root, ...objectRef.split('/'));
  }

  async assertCapacity(additionalBytes) {
    return assertDirectoryCapacity({ root: this.root, additionalBytes, reservedBytes: 64 * 1024 * 1024 });
  }

  async browseDirectory({ rootRef, accountId = '', path: requestedPath = '', cursor = null } = {}) {
    const repositoryRoot = await realpath(this.root);
    const requestedRoot = rootRef ? await realpath(rootRef).catch(() => {
      throw new AgentError('TARGET_FORBIDDEN', '存储根目录不存在或不可读取');
    }) : repositoryRoot;
    if (requestedRoot !== repositoryRoot && !isWithin(repositoryRoot, requestedRoot)) {
      throw new AgentError('TARGET_FORBIDDEN', '存储根目录超出 Agent 授权仓库范围');
    }
    const relative = normalizeBrowsePath(requestedPath);
    const candidate = path.resolve(requestedRoot, relative || '.');
    if (candidate !== requestedRoot && !candidate.startsWith(`${requestedRoot}${path.sep}`)) {
      throw new AgentError('PATH_FORBIDDEN', '浏览路径超出存储根目录');
    }
    const directory = await realpath(candidate).catch(() => {
      throw new AgentError('SOURCE_NOT_FOUND', '目录不存在或不可读取');
    });
    if (directory !== requestedRoot && !directory.startsWith(`${requestedRoot}${path.sep}`)) {
      throw new AgentError('PATH_FORBIDDEN', '目录符号链接超出存储根目录');
    }
    const stat = await lstat(directory);
    if (!stat.isDirectory()) throw new AgentError('NOT_DIRECTORY', '目标不是目录');
    const generation = `${stat.dev}:${stat.ino}:${stat.mtimeMs}:${stat.ctimeMs}`;
    const after = decodeBrowseCursor(cursor, { accountId, rootRef: requestedRoot, path: relative, generation });
    const names = (await readdir(directory)).sort((left, right) => Buffer.from(left).compare(Buffer.from(right)));
    const remaining = after ? names.filter((name) => Buffer.from(name).compare(Buffer.from(after)) > 0) : names;
    const entries = [];
    for (const name of remaining) {
      if (entries.length >= 100) break;
      const item = await lstat(path.join(directory, name));
      const type = item.isSymbolicLink() ? 'symlink' : item.isDirectory() ? 'directory' : item.isFile() ? 'file' : 'other';
      entries.push({
        name,
        type,
        path: relative ? `${relative}/${name}` : name,
        sizeBytes: item.isFile() ? item.size : null,
        modifiedAt: item.mtime.toISOString(),
      });
    }
    const truncated = remaining.length > entries.length;
    return {
      entries,
      nextCursor: truncated && entries.length ? encodeBrowseCursor({ accountId, rootRef: requestedRoot, path: relative, generation, after: entries.at(-1).name }) : null,
      truncated,
    };
  }

  descriptorPath(versionId) {
    assertVersionId(versionId);
    return path.join(this.versionsRoot, versionId, 'descriptor.json');
  }

  async encryptObject({ input, dek, context }) {
    const temporary = path.join(this.temporaryRoot, `${process.pid}.${randomUUID()}.partial`);
    try {
      const sealed = await sealObject({ input, dek, context, temporaryFile: temporary });
      // Local publishing re-hashes the sealed bytes and reuses the digest as
      // the object path, so a same-digest conflict can never overwrite bytes.
      const published = await this.publishObject(temporary);
      return {
        ...published,
        plaintextDigest: sealed.plaintextDigest,
        plaintextSize: sealed.plaintextSize,
      };
    } catch (error) {
      await rm(temporary, { force: true }).catch(() => {});
      throw error;
    }
  }

  async encryptBuffer({ value, dek, context }) {
    const bytes = Buffer.isBuffer(value) ? value : Buffer.from(value);
    return this.encryptObject({ input: Readable.from([bytes]), dek, context });
  }

  async publishObject(temporary) {
    const { digest, size } = await hashFile(temporary);
    const objectRef = digestObjectRef(digest);
    const destination = this.objectPath(objectRef);
    await mkdir(path.dirname(destination), { recursive: true, mode: 0o700 });
    let reused = false;
    try {
      // Atomic no-replace publication. A rename here would introduce a
      // check-to-publish race that could overwrite an existing object.
      await link(temporary, destination);
      await fsyncDirectory(path.dirname(destination));
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      const existing = await hashFile(destination);
      if (existing.digest !== digest || existing.size !== size) {
        throw new AgentError('OBJECT_CONFLICT', '同路径对象内容不匹配；现有对象未被覆盖');
      }
      reused = true;
    }
    await unlink(temporary);
    return { objectRef, ciphertextDigest: digest, ciphertextSize: size, reused };
  }

  async decryptObject({ dek, context, objectRef, expectedDigest, expectedSize, output, maxPlaintextBytes }) {
    // Local-fs keeps its own invariant: the object reference IS the ciphertext
    // digest path. Remote providers with opaque references must not copy this.
    if (digestObjectRef(expectedDigest) !== objectRef) {
      throw new AgentError('CHECKSUM_MISMATCH', '对象引用与密文摘要不一致');
    }
    return readSealedObject({
      file: this.objectPath(objectRef),
      dek,
      context,
      expectedDigest,
      expectedSize,
      output,
      maxPlaintextBytes,
    });
  }

  async verifyObject(options) {
    return verifySealedObject({ ...options, file: this.objectPath(options.objectRef) });
  }

  async decryptObjectToBuffer(options) {
    return readSealedObjectToBuffer({ ...options, file: this.objectPath(options.objectRef) });
  }

  async inspectObjectPath(layout, objectRef) {
    if (typeof objectRef !== 'string' || !OBJECT_REF.test(objectRef)) {
      throw new AgentError('INVALID_FORMAT', '对象引用格式无效');
    }
    const [, first, second, filename] = objectRef.split('/');
    const firstDirectory = path.join(layout.objectsRoot, first);
    const secondDirectory = path.join(firstDirectory, second);
    const absolute = path.join(secondDirectory, filename);
    const firstStat = await inspectPhysicalDirectory(firstDirectory, {
      rootReal: layout.root, rootDev: layout.rootDev, label: '对象一级目录', allowMissing: true,
    });
    if (!firstStat) return null;
    const secondStat = await inspectPhysicalDirectory(secondDirectory, {
      rootReal: layout.root, rootDev: layout.rootDev, label: '对象二级目录', allowMissing: true,
    });
    if (!secondStat) return null;
    const stat = await inspectPhysicalFile(absolute, {
      rootReal: layout.root, rootDev: layout.rootDev, label: '对象文件',
    });
    if (!stat) return null;
    return { absolute, stat, signature: statSignature(stat) };
  }

  /**
   * Collect every object referenced by one remaining version. Encrypted
   * manifests keep their file object refs inside the authenticated ciphertext,
   * so GC must decrypt them with the master key before deleting any object.
   * Any missing key or malformed manifest stops the whole GC pass.
   */
  async collectReferencedObjectRefs(descriptor, versionId, versionDirectory, masterKey, options = {}) {
    const { layout = null, filterRefs = null, identity = null } = options;
    assertDescriptorIdentity(descriptor, versionId);
    const encryption = descriptorEncryption(descriptor);
    if (encryption === 'none') {
      return this.collectPlaintextObjectRefs(descriptor, versionId, versionDirectory, { layout, identity });
    }
    const manifestMeta = descriptor.manifest;
    if (typeof manifestMeta.objectRef !== 'string' || !OBJECT_REF.test(manifestMeta.objectRef)
      || typeof manifestMeta.ciphertextDigest !== 'string' || !SHA256_DIGEST.test(manifestMeta.ciphertextDigest)
      || manifestMeta.objectRef !== digestObjectRef(manifestMeta.ciphertextDigest)
      || !Number.isSafeInteger(manifestMeta.ciphertextSize) || manifestMeta.ciphertextSize < 0) {
      throw new AgentError('INVALID_FORMAT', `版本 ${versionId} 加密描述符缺少可核验的清单坐标；已停止对象回收`);
    }
    if (!Buffer.isBuffer(masterKey) || masterKey.length !== 32) {
      throw new AgentError('INVALID_CONFIG', `版本 ${versionId} 已加密，删除请求未提供主密钥；已停止对象回收`);
    }
    let manifestLocation = null;
    if (layout) {
      manifestLocation = await this.inspectObjectPath(layout, manifestMeta.objectRef);
      if (!manifestLocation) {
        throw new AgentError('INVALID_FORMAT', `版本 ${versionId} 加密清单对象不存在；已停止对象回收`);
      }
    }
    const baseContext = {
      nodeId: descriptor.nodeId,
      taskId: descriptor.taskId,
      runId: descriptor.runId,
      versionId,
    };
    const manifestContext = encryptionContext({ ...baseContext, role: 'manifest', relativePath: '' });
    const dek = unwrapDataKey(masterKey, descriptor.wrappedKey, manifestContext, descriptor.manifestDigest);
    try {
      let manifestObject;
      try {
        manifestObject = await this.decryptObjectToBuffer({
          dek,
          context: manifestContext,
          objectRef: manifestMeta.objectRef,
          expectedDigest: manifestMeta.ciphertextDigest,
          expectedSize: manifestMeta.ciphertextSize,
          maxPlaintextBytes: MAX_MANIFEST_BYTES,
        });
      } catch (error) {
        throw new AgentError('INVALID_FORMAT', `版本 ${versionId} 加密清单无法读取或解密；已停止对象回收`, { cause: error });
      }
      if (manifestObject.plaintextDigest !== descriptor.manifestDigest) {
        throw new AgentError('CHECKSUM_MISMATCH', `版本 ${versionId} 加密清单摘要不一致；已停止对象回收`);
      }
      let manifest;
      try {
        manifest = JSON.parse(manifestObject.value.toString('utf8'));
      } catch (error) {
        throw new AgentError('INVALID_FORMAT', `版本 ${versionId} 加密清单不是有效 JSON；已停止对象回收`, { cause: error });
      }
      const referenced = new Set();
      const addReference = (ref) => {
        if (!filterRefs || filterRefs.has(ref)) referenced.add(ref);
      };
      addReference(manifestMeta.objectRef);
      parseGcManifest(manifest, versionId, descriptor, addReference);
      if (identity) {
        let manifestAfter = manifestLocation;
        if (layout) {
          manifestAfter = await this.inspectObjectPath(layout, manifestMeta.objectRef);
          if (!manifestAfter) {
            throw retryableStateError(`版本 ${versionId} 加密清单对象在校验期间消失；已停止对象回收`);
          }
          if (manifestLocation && manifestAfter.signature !== manifestLocation.signature) {
            throw retryableStateError(`版本 ${versionId} 加密清单对象在校验期间发生变化；已停止对象回收`);
          }
        }
        identity.encryption = 'AES-256-GCM';
        identity.manifestObjectRef = manifestMeta.objectRef;
        identity.manifestCiphertextDigest = manifestMeta.ciphertextDigest;
        identity.manifestCiphertextSize = manifestMeta.ciphertextSize;
        identity.manifestStatSignature = manifestAfter?.signature ?? null;
      }
      return referenced;
    } finally {
      dek.fill(0);
    }
  }

  async collectPlaintextObjectRefs(descriptor, versionId, versionDirectory, options = {}) {
    const { layout = null, identity = null } = options;
    assertNoPlaintextEncryptionArtifacts(descriptor);
    const manifestMeta = descriptor.manifest;
    if (manifestMeta.archivePath !== 'manifest.json'
      || manifestMeta.plaintextDigest !== descriptor.manifestDigest
      || !Number.isSafeInteger(manifestMeta.plaintextSize) || manifestMeta.plaintextSize < 0
      || manifestMeta.plaintextSize > MAX_MANIFEST_BYTES) {
      throw new AgentError('INVALID_FORMAT', `版本 ${versionId} 明文描述符清单坐标无效；已停止对象回收`);
    }
    const manifestPath = path.join(versionDirectory, 'manifest.json');
    const manifestStat = layout
      ? await inspectPhysicalFile(manifestPath, {
        rootReal: layout.root, rootDev: layout.rootDev,
        label: `版本 ${versionId} 明文清单`, maxBytes: MAX_MANIFEST_BYTES,
      })
      : await pathLstat(manifestPath);
    if (!manifestStat) {
      throw new AgentError('INVALID_STATE', `版本 ${versionId} 缺少明文清单；已停止对象回收`);
    }
    if (!manifestStat.isFile() || manifestStat.isSymbolicLink() || manifestStat.size > MAX_MANIFEST_BYTES) {
      throw new AgentError('INVALID_FORMAT', `版本 ${versionId} 明文清单类型或大小不安全；已停止对象回收`);
    }
    if (manifestStat.size !== manifestMeta.plaintextSize) {
      throw new AgentError('CHECKSUM_MISMATCH', `版本 ${versionId} 明文清单大小不一致；已停止对象回收`);
    }
    const bytes = await readFile(manifestPath);
    const manifestAfter = layout
      ? await inspectPhysicalFile(manifestPath, {
        rootReal: layout.root, rootDev: layout.rootDev,
        label: `版本 ${versionId} 明文清单`, maxBytes: MAX_MANIFEST_BYTES,
      })
      : await pathLstat(manifestPath);
    if (!manifestAfter || statSignature(manifestAfter) !== statSignature(manifestStat)) {
      throw retryableStateError(`版本 ${versionId} 明文清单在校验期间发生变化；已停止对象回收`);
    }
    if (contentDigest(bytes) !== descriptor.manifestDigest) {
      throw new AgentError('CHECKSUM_MISMATCH', `版本 ${versionId} 明文清单摘要不一致；已停止对象回收`);
    }
    let manifest;
    try {
      manifest = JSON.parse(bytes.toString('utf8'));
    } catch (error) {
      throw new AgentError('INVALID_FORMAT', `版本 ${versionId} 明文清单不是有效 JSON；已停止对象回收`, { cause: error });
    }
    if (!isRecord(manifest) || manifest.format !== 'backup-format/1'
      || manifest.versionId !== versionId || manifest.runId !== descriptor.runId
      || manifest.nodeId !== descriptor.nodeId || manifest.taskId !== descriptor.taskId
      || manifest.createdAt !== descriptor.createdAt
      || manifest.encryption !== descriptor.encryption || manifest.encrypted !== descriptor.encrypted) {
      throw new AgentError('INVALID_FORMAT', `版本 ${versionId} 明文清单身份或加密模式不匹配；已停止对象回收`);
    }
    assertNoPlaintextEncryptionArtifacts(manifest);
    if (!Array.isArray(manifest.entries)) {
      throw new AgentError('INVALID_FORMAT', `版本 ${versionId} 明文清单 entries 必须是数组；已停止对象回收`);
    }
    const archivePaths = new Set(['descriptor.json', 'manifest.json']);
    let fileCount = 0;
    let sizeBytes = 0;
    for (const entry of manifest.entries) {
      if (!isRecord(entry) || !['file', 'directory'].includes(entry.type)) {
        throw new AgentError('INVALID_FORMAT', `版本 ${versionId} 明文清单条目类型无效；已停止对象回收`);
      }
      validateEntryPathModeAndTime(entry);
      if (entry.type === 'directory') continue;
      fileCount += 1;
      if (!Number.isSafeInteger(entry.size) || entry.size < 0
        || typeof entry.plaintextDigest !== 'string' || !SHA256_DIGEST.test(entry.plaintextDigest)
        || typeof entry.archivePath !== 'string' || entry.archivePath !== `files/${entry.path}`) {
        throw new AgentError('INVALID_FORMAT', `版本 ${versionId} 明文清单文件条目无效；已停止对象回收`);
      }
      if (archivePaths.has(entry.archivePath)) {
        throw new AgentError('INVALID_FORMAT', `版本 ${versionId} 明文清单 ZIP 条目冲突；已停止对象回收`);
      }
      archivePaths.add(entry.archivePath);
      sizeBytes += entry.size;
    }
    assertUniqueManifestPaths(manifest.entries);
    if (descriptor.fileCount !== fileCount || descriptor.sizeBytes !== sizeBytes) {
      throw new AgentError('CHECKSUM_MISMATCH', `版本 ${versionId} 明文描述符统计与清单不一致；已停止对象回收`);
    }
    if (identity) {
      identity.encryption = 'none';
      identity.manifestPath = manifestPath;
      identity.manifestDigest = descriptor.manifestDigest;
      identity.manifestStatSignature = statSignature(manifestAfter);
    }
    return new Set();
  }

  async readDescriptor(versionId) {
    const file = this.descriptorPath(versionId);
    let text;
    try {
      text = await readFile(file, 'utf8');
    } catch (error) {
      if (error.code === 'ENOENT') throw new AgentError('VERSION_NOT_FOUND', `版本描述符不存在: ${versionId}`);
      throw error;
    }
    if (Buffer.byteLength(text) > 1024 * 1024) throw new AgentError('INVALID_FORMAT', '描述符过大');
    try {
      return JSON.parse(text);
    } catch (error) {
      throw new AgentError('INVALID_FORMAT', '版本描述符不是有效 JSON', { cause: error });
    }
  }

  async publishDescriptor(versionId, descriptor) {
    const destination = this.descriptorPath(versionId);
    const directory = path.dirname(destination);
    await mkdir(directory, { recursive: true, mode: 0o700 });
    const temporary = path.join(directory, `.descriptor.${process.pid}.${randomUUID()}.tmp`);
    let handle;
    try {
      handle = await open(temporary, 'wx', 0o600);
      await handle.writeFile(`${JSON.stringify(descriptor, null, 2)}\n`);
      await handle.sync();
      await handle.close();
      handle = undefined;
      try {
        // Atomic, no-replace publication: readers see either no descriptor or a
        // completely fsynced one. EEXIST means another run won the same runId.
        await link(temporary, destination);
        await fsyncDirectory(directory);
        return true;
      } catch (error) {
        if (error.code === 'EEXIST') return false;
        throw error;
      }
    } finally {
      await handle?.close().catch(() => {});
      await rm(temporary, { force: true }).catch(() => {});
    }
  }

  /**
   * Delete one committed version. The complete validation plan (target
   * manifest, every retained manifest and the exact object paths to reclaim)
   * is computed before any descriptor or object is touched, so missing keys,
   * wrong keys, corrupt manifests or concurrent repository changes preserve
   * every byte. Before mutation the published version set and already-read
   * descriptor/manifest identities are checked again. Only objects proven to
   * belong to the target and unreferenced by retained versions are reclaimed;
   * unknown or in-flight objects from a concurrent unpublished backup are
   * never scanned or removed.
   */
  async deleteVersion({ versionId, subdirectory = '', masterKey } = {}) {
    if (subdirectory !== '') {
      assertRelativePath(subdirectory, 'subdirectory');
      const rootInfo = await inspectRepositoryRoot(this.root);
      let current = rootInfo.root;
      for (const segment of subdirectory.split('/')) {
        current = path.join(current, segment);
        const stat = await inspectPhysicalDirectory(current, {
          rootReal: rootInfo.root, rootDev: rootInfo.rootDev,
          label: `任务子目录 ${segment}`, allowMissing: true,
        });
        if (!stat) return { remoteDeleted: true, removed: 0 };
      }
      for (const child of ['versions', 'objects', '.tmp']) {
        await inspectPhysicalDirectory(path.join(current, child), {
          rootReal: rootInfo.root, rootDev: rootInfo.rootDev,
          label: `任务子目录 ${child}`, allowMissing: true,
        });
      }
      const effective = await LocalFsProvider.open(current);
      const resolved = await realpath(current);
      if (effective.root !== resolved || path.resolve(current) !== resolved
        || !isWithin(rootInfo.root, resolved)) {
        throw new AgentError('UNSAFE_PATH', '任务子目录不在允许的物理仓库内');
      }
      return effective.deleteVersion({ versionId, masterKey });
    }
    assertVersionId(versionId);
    const layout = await inspectRepositoryLayout(this);
    const initialVersionEntries = await readdir(layout.versionsRoot, { withFileTypes: true });
    const initialVersionSnapshot = snapshotVersionEntries(initialVersionEntries);
    const directory = path.join(layout.versionsRoot, versionId);
    if (path.dirname(directory) !== layout.versionsRoot) throw new AgentError('UNSAFE_PATH', '版本目录越界');
    const targetStat = await pathLstat(directory);
    if (!targetStat) return { remoteDeleted: true, removed: 0 };
    await inspectPhysicalDirectory(directory, {
      rootReal: layout.root, rootDev: layout.rootDev, label: '待删除版本目录',
    });
    const targetEntries = await readdir(directory);
    if (targetEntries.some((name) => name !== 'descriptor.json')) {
      throw retryableStateError('版本目录包含未知文件，拒绝递归删除并保全现场');
    }
    const targetDescriptorPath = path.join(directory, 'descriptor.json');
    const targetDescriptorStat = await inspectPhysicalFile(targetDescriptorPath, {
      rootReal: layout.root, rootDev: layout.rootDev, label: '待删除版本描述符', maxBytes: 1024 * 1024,
    });
    if (!targetDescriptorStat) {
      throw retryableStateError('版本目录存在但描述符尚未发布；已保全在途目录');
    }
    let targetDescriptorBytes;
    try {
      targetDescriptorBytes = await readFile(targetDescriptorPath);
    } catch (error) {
      throw new AgentError('INVALID_FORMAT', '待删除版本描述符无法读取；已停止删除', { cause: error });
    }
    if (targetDescriptorBytes.length > 1024 * 1024) {
      throw new AgentError('INVALID_FORMAT', '待删除版本描述符过大；已停止删除');
    }
    let targetDescriptor;
    try {
      targetDescriptor = JSON.parse(targetDescriptorBytes.toString('utf8'));
    } catch (error) {
      throw new AgentError('INVALID_FORMAT', '待删除版本描述符不是有效 JSON；已停止删除', { cause: error });
    }
    const versionRecords = [];
    const targetIdentity = {};
    const targetReferences = await this.collectReferencedObjectRefs(
      targetDescriptor, versionId, directory, masterKey, { layout, identity: targetIdentity },
    );
    versionRecords.push({
      versionId,
      descriptorPath: targetDescriptorPath,
      descriptorDigest: contentDigest(targetDescriptorBytes),
      identity: targetIdentity,
    });

    const retainedTargetReferences = new Set();
    for (const entry of initialVersionEntries) {
      if (entry.name === versionId) continue;
      const versionDirectory = path.join(layout.versionsRoot, entry.name);
      const stat = await lstat(versionDirectory);
      if (stat.isSymbolicLink()) throw new AgentError('UNSAFE_PATH', '版本目录不得包含符号链接');
      if (!stat.isDirectory()) continue;
      await inspectPhysicalDirectory(versionDirectory, {
        rootReal: layout.root, rootDev: layout.rootDev, label: '保留版本目录',
      });
      assertVersionId(entry.name);
      const descriptorPath = path.join(versionDirectory, 'descriptor.json');
      const descriptorStat = await inspectPhysicalFile(descriptorPath, {
        rootReal: layout.root, rootDev: layout.rootDev, label: '保留版本描述符', maxBytes: 1024 * 1024,
      });
      if (!descriptorStat) {
        throw new AgentError('INVALID_STATE', '剩余版本缺少描述符，无法确认对象引用；已停止对象回收');
      }
      let descriptorBytes;
      try {
        descriptorBytes = await readFile(descriptorPath);
      } catch (error) {
        throw new AgentError('INVALID_FORMAT', '剩余版本描述符无法读取；已停止对象回收', { cause: error });
      }
      if (descriptorBytes.length > 1024 * 1024) {
        throw new AgentError('INVALID_FORMAT', '剩余版本描述符过大；已停止对象回收');
      }
      let parsed;
      try {
        parsed = JSON.parse(descriptorBytes.toString('utf8'));
      } catch (error) {
        throw new AgentError('INVALID_FORMAT', '剩余版本描述符不是有效 JSON；已停止对象回收', { cause: error });
      }
      const identity = {};
      const versionRefs = await this.collectReferencedObjectRefs(
        parsed, entry.name, versionDirectory, masterKey,
        { layout, filterRefs: targetReferences, identity },
      );
      for (const ref of versionRefs) retainedTargetReferences.add(ref);
      versionRecords.push({
        versionId: entry.name,
        descriptorPath,
        descriptorDigest: contentDigest(descriptorBytes),
        identity,
      });
    }

    const deletable = [];
    for (const ref of targetReferences) {
      if (retainedTargetReferences.has(ref)) continue;
      const location = await this.inspectObjectPath(layout, ref);
      if (!location) continue;
      deletable.push({ ref, signature: location.signature });
    }

    let tempContainer = null;
    let movedDirectory = null;
    let currentLayout = null;
    try {
      tempContainer = await createGcTempDirectory(layout, versionId);
      currentLayout = await inspectRepositoryLayout(this);
      await inspectPhysicalDirectory(tempContainer, {
        rootReal: currentLayout.root, rootDev: currentLayout.rootDev, label: 'GC 临时目录',
      });
      movedDirectory = path.join(tempContainer, 'version');
      if (await pathLstat(movedDirectory)) {
        throw retryableStateError('GC 临时目标路径已存在，拒绝覆盖');
      }
      const currentVersionEntries = await readdir(currentLayout.versionsRoot, { withFileTypes: true });
      if (!sameStringList(initialVersionSnapshot, snapshotVersionEntries(currentVersionEntries))) {
        throw retryableStateError('已发布版本集合在校验期间发生变化；已停止删除');
      }
      const currentTargetEntries = await readdir(directory);
      if (currentTargetEntries.length !== 1 || currentTargetEntries[0] !== 'descriptor.json') {
        throw retryableStateError('待删除版本目录在校验期间发生变化；已停止删除');
      }
      await inspectPhysicalDirectory(directory, {
        rootReal: currentLayout.root, rootDev: currentLayout.rootDev, label: '待删除版本目录',
      });
      for (const record of versionRecords) {
        const descriptorStat = await inspectPhysicalFile(record.descriptorPath, {
          rootReal: currentLayout.root, rootDev: currentLayout.rootDev,
          label: '版本描述符核验', maxBytes: 1024 * 1024,
        });
        if (!descriptorStat) {
          throw retryableStateError(`版本 ${record.versionId} 描述符在校验期间消失；已停止删除`);
        }
        let bytes;
        try {
          bytes = await readFile(record.descriptorPath);
        } catch (error) {
          throw retryableStateError(`版本 ${record.versionId} 描述符在校验期间无法读取；已停止删除`);
        }
        if (contentDigest(bytes) !== record.descriptorDigest) {
          throw retryableStateError(`版本 ${record.versionId} 描述符在校验期间发生变化；已停止删除`);
        }
        if (record.identity.encryption === 'none') {
          const manifestStat = await inspectPhysicalFile(record.identity.manifestPath, {
            rootReal: currentLayout.root, rootDev: currentLayout.rootDev,
            label: '明文清单核验', maxBytes: MAX_MANIFEST_BYTES,
          });
          if (!manifestStat || statSignature(manifestStat) !== record.identity.manifestStatSignature) {
            throw retryableStateError(`版本 ${record.versionId} 明文清单在校验期间发生变化；已停止删除`);
          }
          let manifestBytes;
          try {
            manifestBytes = await readFile(record.identity.manifestPath);
          } catch (error) {
            throw retryableStateError(`版本 ${record.versionId} 明文清单在校验期间无法读取；已停止删除`);
          }
          if (contentDigest(manifestBytes) !== record.identity.manifestDigest) {
            throw retryableStateError(`版本 ${record.versionId} 明文清单在校验期间发生变化；已停止删除`);
          }
        } else {
          const location = await this.inspectObjectPath(currentLayout, record.identity.manifestObjectRef);
          if (!location || location.signature !== record.identity.manifestStatSignature) {
            throw retryableStateError(`版本 ${record.versionId} 清单对象在校验期间发生变化；已停止删除`);
          }
        }
      }
      await rename(directory, movedDirectory);
    } catch (error) {
      if (tempContainer) await rmdir(tempContainer).catch(() => {});
      throw error;
    }
    await fsyncDirectory(currentLayout.versionsRoot);
    await fsyncDirectory(tempContainer);
    try {
      const movedDescriptorPath = path.join(movedDirectory, 'descriptor.json');
      const movedDescriptorStat = await pathLstat(movedDescriptorPath);
      if (movedDescriptorStat?.isFile() && !movedDescriptorStat.isSymbolicLink()) {
        const movedBytes = await readFile(movedDescriptorPath);
        if (contentDigest(movedBytes) === versionRecords[0].descriptorDigest) {
          await unlink(movedDescriptorPath);
          await fsyncDirectory(movedDirectory);
        }
      }
      await rmdir(movedDirectory);
      await rmdir(tempContainer);
      await fsyncDirectory(currentLayout.temporaryRoot);
    } catch {
      // 只尝试移除已知描述符与空目录；未知残留留在隔离的 .tmp 目录，绝不递归清理。
    }

    for (const { ref, signature } of deletable) {
      const location = await this.inspectObjectPath(currentLayout, ref);
      if (!location) continue;
      if (location.signature !== signature) continue;
      try {
        await unlink(location.absolute);
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
      }
    }
    return { remoteDeleted: true, removed: 1 };
  }
}
