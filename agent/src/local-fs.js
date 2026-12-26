import path from 'node:path';
import { Readable } from 'node:stream';
import { randomUUID } from 'node:crypto';
import { link, lstat, mkdir, open, readFile, readdir, realpath, rm, rmdir, unlink } from 'node:fs/promises';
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

function collectDescriptorObjectRefs(value, refs) {
  if (Array.isArray(value)) {
    for (const item of value) collectDescriptorObjectRefs(item, refs);
    return;
  }
  if (!value || typeof value !== 'object') return;
  for (const [key, item] of Object.entries(value)) {
    if (key === 'objectRef') {
      if (typeof item !== 'string' || !/^objects\/[0-9a-f]{2}\/[0-9a-f]{2}\/[0-9a-f]{64}\.bin$/.test(item)) {
        throw new AgentError('INVALID_FORMAT', '剩余版本描述符包含无效 objectRef');
      }
      refs.add(item);
    } else {
      collectDescriptorObjectRefs(item, refs);
    }
  }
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

function parseGcManifest(manifestObject, versionId, descriptor) {
  if (descriptor.manifest.manifestDigest !== descriptor.manifestDigest
    || manifestObject.plaintextDigest !== descriptor.manifestDigest) {
    throw new AgentError('CHECKSUM_MISMATCH', '剩余版本加密清单摘要不一致；已停止对象回收');
  }
  let manifest;
  try {
    manifest = JSON.parse(manifestObject.value.toString('utf8'));
  } catch (error) {
    throw new AgentError('INVALID_FORMAT', '剩余版本加密清单不是有效 JSON；已停止对象回收', { cause: error });
  }
  if (manifest?.format !== 'backup-format/1' || manifest.versionId !== versionId
    || manifest.runId !== descriptor.runId || manifest.nodeId !== descriptor.nodeId
    || manifest.taskId !== descriptor.taskId || manifest.createdAt !== descriptor.createdAt) {
    throw new AgentError('INVALID_FORMAT', '剩余版本加密清单身份不匹配；已停止对象回收');
  }
  if (!Array.isArray(manifest.entries)) {
    throw new AgentError('INVALID_FORMAT', '剩余版本加密清单 entries 必须是数组；已停止对象回收');
  }
  const hasAlgorithm = Object.hasOwn(descriptor, 'encryption');
  if (hasAlgorithm) {
    if (manifest.encryption !== descriptor.encryption || manifest.encrypted !== descriptor.encrypted) {
      throw new AgentError('INVALID_FORMAT', '剩余版本清单与描述符加密模式不一致；已停止对象回收');
    }
  } else if (manifest.encryption !== undefined || manifest.encrypted !== undefined) {
    throw new AgentError('INVALID_FORMAT', '剩余版本旧 AES 描述符不得搭配带加密标志的新清单；已停止对象回收');
  }
  for (const entry of manifest.entries) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)
      || !['file', 'directory'].includes(entry.type)) {
      throw new AgentError('INVALID_FORMAT', '剩余版本加密清单条目无效；已停止对象回收');
    }
    if (entry.type === 'file' && typeof entry.objectRef !== 'string') {
      throw new AgentError('INVALID_FORMAT', '剩余版本加密清单文件条目缺少 objectRef；已停止对象回收');
    }
    if (entry.type === 'directory' && entry.objectRef !== undefined) {
      throw new AgentError('INVALID_FORMAT', '剩余版本加密清单目录条目不得包含 objectRef；已停止对象回收');
    }
  }
  return manifest;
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

  /**
   * Collect every object referenced by one remaining version. Encrypted
   * manifests keep their file object refs inside the authenticated ciphertext,
   * so GC must decrypt them with the master key before deleting any object.
   * Any missing key or malformed manifest stops the whole GC pass.
   */
  async collectReferencedObjectRefs(descriptor, versionId, masterKey) {
    const referenced = new Set();
    collectDescriptorObjectRefs(descriptor, referenced);
    if (descriptorEncryption(descriptor) === 'none') return referenced;
    const manifest = descriptor.manifest;
    if (typeof descriptor.runId !== 'string' || descriptor.runId !== versionId
      || !manifest || typeof manifest !== 'object' || Array.isArray(manifest)
      || typeof manifest.objectRef !== 'string'
      || typeof manifest.ciphertextDigest !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(manifest.ciphertextDigest)
      || !Number.isSafeInteger(manifest.ciphertextSize) || manifest.ciphertextSize < 0
      || typeof descriptor.manifestDigest !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(descriptor.manifestDigest)
      || manifest.manifestDigest !== descriptor.manifestDigest
      || descriptor.wrappedKey === undefined) {
      throw new AgentError('INVALID_FORMAT', `剩余版本 ${versionId} 加密描述符缺少可核验的清单坐标；已停止对象回收`);
    }
    if (!Buffer.isBuffer(masterKey) || masterKey.length !== 32) {
      throw new AgentError('INVALID_CONFIG', `剩余版本 ${versionId} 已加密，删除请求未提供主密钥；已停止对象回收`);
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
          objectRef: manifest.objectRef,
          expectedDigest: manifest.ciphertextDigest,
          expectedSize: manifest.ciphertextSize,
          maxPlaintextBytes: MAX_MANIFEST_BYTES,
        });
      } catch (error) {
        throw new AgentError('INVALID_FORMAT', `剩余版本 ${versionId} 加密清单无法读取或解密；已停止对象回收`, { cause: error });
      }
      const parsed = parseGcManifest(manifestObject, versionId, descriptor);
      collectDescriptorObjectRefs(parsed, referenced);
    } finally {
      dek.fill(0);
    }
    return referenced;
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
   * Delete one committed version and garbage-collect object files that are not
   * referenced by any remaining descriptor. Descriptor deletion precedes GC so
   * a crash can be retried without resurrecting a version or sharing a stale
   * reference set. No symlink is ever traversed.
   */
  async deleteVersion({ versionId, subdirectory = '', masterKey } = {}) {
    if (subdirectory !== '') {
      assertRelativePath(subdirectory, 'subdirectory');
      const effectiveRoot = safeJoin(this.root, subdirectory, 'subdirectory');
      const effective = await LocalFsProvider.open(effectiveRoot);
      return effective.deleteVersion({ versionId, masterKey });
    }
    assertVersionId(versionId);
    const directory = path.join(this.versionsRoot, versionId);
    if (path.dirname(directory) !== this.versionsRoot) throw new AgentError('UNSAFE_PATH', '版本目录越界');
    let removed = 0;
    const targetStat = await pathLstat(directory);
    if (targetStat) {
      if (!targetStat.isDirectory() || targetStat.isSymbolicLink()) {
        throw new AgentError('UNSAFE_PATH', '待删除版本目录类型不安全');
      }
      const entries = await readdir(directory);
      if (entries.some((name) => name !== 'descriptor.json')) {
        throw new AgentError('INVALID_STATE', '版本目录包含未知文件，拒绝递归删除');
      }
      const descriptor = path.join(directory, 'descriptor.json');
      const descriptorStat = await pathLstat(descriptor);
      if (descriptorStat) {
        if (!descriptorStat.isFile() || descriptorStat.isSymbolicLink()) {
          throw new AgentError('UNSAFE_PATH', '待删除描述符类型不安全');
        }
        await unlink(descriptor);
        await fsyncDirectory(directory);
      }
      await rmdir(directory);
      await fsyncDirectory(this.versionsRoot);
      removed = 1;
    }

    const referenced = new Set();
    const versionEntries = await readdir(this.versionsRoot, { withFileTypes: true });
    for (const entry of versionEntries) {
      const versionDirectory = path.join(this.versionsRoot, entry.name);
      const stat = await lstat(versionDirectory);
      if (stat.isSymbolicLink()) throw new AgentError('UNSAFE_PATH', '版本目录不得包含符号链接');
      if (!stat.isDirectory()) continue;
      const descriptor = path.join(versionDirectory, 'descriptor.json');
      const descriptorStat = await pathLstat(descriptor);
      if (!descriptorStat) {
        throw new AgentError('INVALID_STATE', '剩余版本缺少描述符，无法确认对象引用；已停止对象回收');
      }
      if (!descriptorStat.isFile() || descriptorStat.isSymbolicLink() || descriptorStat.size > 1024 * 1024) {
        throw new AgentError('INVALID_FORMAT', '剩余版本描述符类型或大小不安全');
      }
      let parsed;
      try { parsed = JSON.parse(await readFile(descriptor, 'utf8')); } catch (error) {
        throw new AgentError('INVALID_FORMAT', '剩余版本描述符不是有效 JSON；已停止对象回收', { cause: error });
      }
      const versionRefs = await this.collectReferencedObjectRefs(parsed, entry.name, masterKey);
      for (const ref of versionRefs) referenced.add(ref);
    }

    const collectGarbage = async (current, relativeDirectory = '') => {
      const entries = await readdir(current, { withFileTypes: true });
      for (const entry of entries) {
        const absolute = path.join(current, entry.name);
        const relative = relativeDirectory ? `${relativeDirectory}/${entry.name}` : entry.name;
        const stat = await lstat(absolute);
        if (stat.isSymbolicLink()) throw new AgentError('UNSAFE_PATH', '对象仓库不得包含符号链接');
        if (stat.isDirectory()) {
          await collectGarbage(absolute, relative);
          continue;
        }
        if (!stat.isFile()) throw new AgentError('UNSAFE_PATH', '对象仓库包含不支持的文件类型');
        const objectRef = `objects/${relative.split(path.sep).join('/')}`;
        // objectPath performs the strict fixed-depth digest/path validation and
        // is the only permitted conversion from a reference to a local path.
        const safeAbsolute = this.objectPath(objectRef);
        if (safeAbsolute !== absolute || referenced.has(objectRef)) continue;
        await unlink(absolute);
      }
      if (current !== this.objectsRoot && (await readdir(current)).length === 0) await rmdir(current);
    };
    const objectsStat = await pathLstat(this.objectsRoot);
    if (objectsStat) {
      if (!objectsStat.isDirectory() || objectsStat.isSymbolicLink()) {
        throw new AgentError('UNSAFE_PATH', '对象根目录类型不安全');
      }
      await collectGarbage(this.objectsRoot);
    }
    return { remoteDeleted: true, removed };
  }
}
