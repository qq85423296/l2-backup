import path from 'node:path';
import { createReadStream } from 'node:fs';
import { lstat, rm } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { AgentError } from '../errors.js';
import { createBackupZip, extractBackupZipEntry } from '../backup-zip.js';
import { createUnixFetch, requestJson } from './local-http.js';

export { AgentError };

export const REQUIRED_PLUGIN_METHODS = Object.freeze([
  'accountStatus',
  'listDirectory',
  'ensureDirectory',
  'uploadFile',
  'downloadFile',
  'deleteFile',
]);
export const OPTIONAL_PLUGIN_METHODS = Object.freeze(['getDownloadUrl', 'previewFile']);
export const PLUGIN_ACCOUNT_STATUSES = Object.freeze(['READY', 'AUTH_REQUIRED', 'UNVERIFIED']);

export function pluginCapabilities(overrides = {}) {
  return {
    accountStatus: false,
    listDirectory: false,
    ensureDirectory: false,
    uploadFile: false,
    downloadFile: false,
    deleteFile: false,
    getDownloadUrl: false,
    previewFile: false,
    authMode: 'local-app',
    runtimeAuthorized: false,
    unattendedWrite: false,
    physicalDelete: false,
    ...overrides,
    // Runtime authorization is evidence, not a per-drive static declaration.
    runtimeAuthorized: false,
    authMode: 'local-app',
  };
}

/** Canonical cloud paths are POSIX-like, rooted at '/', and never contain dot segments. */
export function normalizeCloudPath(value) {
  if (value === '/') return '/';
  if (typeof value !== 'string' || !value.startsWith('/') || value.length > 4096
    || /[\\\u0000-\u001f\u007f]/.test(value)) {
    throw new AgentError('UNSAFE_PATH', '云盘路径必须是以 / 开头的绝对 POSIX 路径');
  }
  const relative = value.slice(1);
  const segments = relative.split('/');
  if (segments.some((segment) => !segment || segment === '.' || segment === '..')) {
    throw new AgentError('UNSAFE_PATH', '云盘路径包含空段或点段');
  }
  return `/${segments.join('/')}`;
}

export function normalizeSha256(value, { required = true } = {}) {
  if ((value === undefined || value === null || value === '') && !required) return null;
  const text = typeof value === 'string' ? value.replace(/^sha256:/i, '') : '';
  if (!/^[0-9a-fA-F]{64}$/.test(text)) throw new AgentError('INVALID_CONFIG', 'SHA-256 必须是 64 位十六进制');
  return text.toLowerCase();
}

export function normalizeSizeBytes(value, { required = true } = {}) {
  if ((value === undefined || value === null) && !required) return null;
  if (!Number.isSafeInteger(value) || value < 0) throw new AgentError('INVALID_CONFIG', 'sizeBytes 必须是非负安全整数');
  return value;
}

export async function sha256File(filePath, { sizeBytes, sha256 } = {}) {
  if (typeof filePath !== 'string' || !path.isAbsolute(filePath) || /[\u0000\r\n]/.test(filePath)) {
    throw new AgentError('UNSAFE_PATH', '本地文件必须是安全的绝对路径');
  }
  const stat = await lstat(filePath);
  if (!stat.isFile() || stat.isSymbolicLink()) throw new AgentError('UNSAFE_PATH', '本地输入不是普通文件');
  const expectedSize = normalizeSizeBytes(sizeBytes, { required: false });
  const expectedDigest = normalizeSha256(sha256, { required: false });
  if (expectedSize !== null && stat.size !== expectedSize) {
    throw new AgentError('CHECKSUM_MISMATCH', '本地文件大小与预期不一致');
  }
  const hash = createHash('sha256');
  let actualSize = 0;
  for await (const chunk of createReadStream(filePath)) {
    actualSize += chunk.length;
    if (expectedSize !== null && actualSize > expectedSize) {
      throw new AgentError('CHECKSUM_MISMATCH', '本地文件在读取期间增长');
    }
    hash.update(chunk);
  }
  const after = await lstat(filePath);
  if (after.size !== stat.size || after.mtimeMs !== stat.mtimeMs || after.ctimeMs !== stat.ctimeMs) {
    throw new AgentError('CHECKSUM_MISMATCH', '本地文件在读取期间发生变化');
  }
  const digest = hash.digest('hex');
  if (actualSize !== stat.size || (expectedSize !== null && actualSize !== expectedSize)
    || (expectedDigest !== null && digest !== expectedDigest)) {
    throw new AgentError('CHECKSUM_MISMATCH', '本地文件 SHA-256 或大小与预期不一致');
  }
  return { sizeBytes: actualSize, sha256: digest };
}

/** Verifies extracted ZIP bytes as well as the extractor's central-directory checks. */
export async function verifyBackupZipEntry(options = {}) {
  const expectedSize = normalizeSizeBytes(options.sizeBytes ?? options.expectedSize, { required: false });
  const expectedDigest = normalizeSha256(options.sha256 ?? options.expectedSha256, { required: false });
  const outputExisted = typeof options.outputFile === 'string'
    ? Boolean(await lstat(options.outputFile).catch(() => null))
    : false;
  try {
    const extracted = await extractBackupZipEntry({
      ...options,
      expectedSize: expectedSize ?? undefined,
    });
    const actualDigest = extracted.digest.replace(/^sha256:/, '');
    if ((expectedSize !== null && extracted.size !== expectedSize)
      || (expectedDigest !== null && actualDigest !== expectedDigest)) {
      throw new AgentError('CHECKSUM_MISMATCH', '恢复 ZIP 条目 SHA-256 或大小与预期不一致');
    }
    return {
      sizeBytes: extracted.size,
      sha256: actualDigest,
      verified: true,
    };
  } catch (error) {
    if (!outputExisted && typeof options.outputFile === 'string') {
      await rm(options.outputFile, { force: true }).catch(() => {});
    }
    throw error;
  }
}

/**
 * Internal implementation base for built-ins. The registry exposes only the
 * frozen path-based plugin contract, not class-specific methods or fields.
 */
export class BaseCloudDrivePlugin {
  constructor({
    provider,
    socketPath,
    fetchImpl,
    uid,
    now = () => Date.now(),
    timeoutMs = 30_000,
    capabilities = {},
  } = {}) {
    if (typeof provider !== 'string' || !/^[a-z][a-z0-9-]{0,63}$/.test(provider)) {
      throw new AgentError('INVALID_CONFIG', '云盘插件 provider 无效');
    }
    if (!Number.isSafeInteger(uid) || uid <= 0) {
      throw new AgentError('INVALID_CONFIG', '云盘插件 uid 必须是正整数');
    }
    if (typeof now !== 'function') throw new AgentError('INVALID_CONFIG', '云盘插件 now 必须是函数');
    if (fetchImpl !== undefined && typeof fetchImpl !== 'function') {
      throw new AgentError('INVALID_CONFIG', '云盘插件 fetchImpl 必须是函数');
    }
    this.id = provider;
    this.type = 'plugin';
    this.status = 'UNVERIFIED';
    this.capabilities = pluginCapabilities(capabilities);
    this.socketPath = socketPath || '';
    this.uid = uid;
    this.now = now;
    this.origin = `http://${provider}.local`;
    this.fetchImpl = fetchImpl || createUnixFetch({ socketPath, uid, timeoutMs });
  }

  resolveUrl(input) {
    const value = typeof input === 'string' ? input : String(input);
    const url = value.startsWith('/') ? new URL(value, this.origin) : new URL(value);
    if (url.protocol !== 'http:' || url.origin !== this.origin || url.username || url.password || url.hash) {
      throw new AgentError('TARGET_FORBIDDEN', '插件请求必须限制在本插件本地 origin');
    }
    return url.href;
  }

  async fetch(input, init = {}) {
    const headers = new Headers(init.headers || {});
    headers.set('x-trim-userid', String(this.uid));
    return this.fetchImpl(this.resolveUrl(input), { ...init, headers });
  }

  async requestJson(input, init = {}) {
    return requestJson((url, requestInit) => this.fetch(url, requestInit), input, init);
  }

  markAccountStatus(account) {
    if (!account || typeof account.authorized !== 'boolean'
      || !PLUGIN_ACCOUNT_STATUSES.includes(account.status)) {
      throw new AgentError('PROVIDER_PROTOCOL_ERROR', '插件 accountStatus 返回契约无效');
    }
    const authorized = account.authorized && account.status === 'READY';
    this.status = authorized ? 'READY' : account.status;
    this.capabilities = { ...this.capabilities, runtimeAuthorized: authorized };
    if (!authorized) throw new AgentError('AUTH_REQUIRED', '云盘插件账号尚未完成有效授权');
    return account;
  }

  async assertAuthorized() {
    return this.markAccountStatus(await this.accountStatus());
  }

  async accountStatus() { throw this.unsupported('accountStatus'); }
  async listDirectory() { throw this.unsupported('listDirectory'); }
  async ensureDirectory() { throw this.unsupported('ensureDirectory'); }
  async uploadFile() { throw this.unsupported('uploadFile'); }
  async downloadFile() { throw this.unsupported('downloadFile'); }
  async deleteFile() { throw this.unsupported('deleteFile'); }
  async getDownloadUrl() { throw this.unsupported('getDownloadUrl'); }
  async previewFile() { throw this.unsupported('previewFile'); }

  unsupported(operation) {
    return new AgentError('CAPABILITY_UNAVAILABLE', `${this.id} 未实现 ${operation}`);
  }

  async createBackupZip(options) {
    return createBackupZip(options);
  }

  async verifyBackupZipEntry(options) {
    return verifyBackupZipEntry(options);
  }

  async verifyLocalFile(localPath, expected = {}) {
    return sha256File(localPath, expected);
  }

  /** Strong upload evidence: re-download the exact remote path and compare bytes. */
  async verifyUploadedFile({ path: remotePath, localPath, destinationPath, sizeBytes, sha256 }) {
    const cloudPath = normalizeCloudPath(remotePath);
    const local = await sha256File(localPath, { sizeBytes, sha256 });
    const downloaded = await this.downloadFile({ path: cloudPath, destinationPath });
    if (!downloaded || downloaded.verified !== true) {
      throw new AgentError('VERIFY_REQUIRED', '云盘回读没有返回已核验回执');
    }
    const restored = await sha256File(destinationPath, local);
    if (downloaded.path !== cloudPath || downloaded.sizeBytes !== local.sizeBytes || downloaded.sha256 !== local.sha256) {
      throw new AgentError('CHECKSUM_MISMATCH', '云盘回读回执与本地备份不一致');
    }
    return { path: cloudPath, sizeBytes: restored.sizeBytes, sha256: restored.sha256, verified: true };
  }
}
