import path from 'node:path';
import { AgentError } from '../errors.js';
import {
  normalizeCloudPath,
  normalizeSha256,
  normalizeSizeBytes,
  sha256File,
} from './base-plugin.js';

export const DIRECT_AUTH_MODE = 'official-direct';
export const DIRECT_PROVIDER_IDS = Object.freeze([]);
// Open core has no built-in cloud protocols. Signed external modules are
// registered explicitly through CloudDrivePluginRegistry.installExternal().
export const BUILTIN_DIRECT_MODULES = Object.freeze({});

const AUTH_STATUSES = new Set(['AUTH_REQUIRED', 'SUCCEEDED', 'EXPIRED']);
const ACCOUNT_STATUSES = new Set(['READY', 'AUTH_REQUIRED', 'UNVERIFIED']);
const REQUIRED_METHODS = Object.freeze([
  'accountStatus', 'listDirectory', 'ensureDirectory', 'uploadFile', 'downloadFile', 'deleteFile',
]);
const OPTIONAL_METHODS = Object.freeze(['getDownloadUrl', 'previewFile', 'storageQuota']);
const CAPABILITY_METHODS = Object.freeze([...REQUIRED_METHODS, ...OPTIONAL_METHODS]);
const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'prototype', 'constructor']);
const MAX_SESSION_BYTES = 1024 * 1024;
const MAX_CREDENTIAL_EXTRA_BYTES = 256 * 1024;
const MAX_JSON_DEPTH = 16;
const MAX_JSON_NODES = 20_000;

function validProviderId(value) {
  return typeof value === 'string' && /^[a-z][a-z0-9-]{0,63}$/.test(value)
    && !FORBIDDEN_JSON_KEYS.has(value);
}

function providerId(value) {
  if (!validProviderId(value)) throw new AgentError('INVALID_CONFIG', '直接云盘 Provider ID 无效');
  return value;
}

function plainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function protocolError(message, cause) {
  return new AgentError('PROVIDER_PROTOCOL_ERROR', message, cause ? { cause } : {});
}

/**
 * Clone JSON-only trust-boundary data without invoking toJSON or retaining
 * accessors/prototypes. No value is included in validation error messages.
 */
function jsonClone(value, { code, label, maxBytes, depth = 0, counter = { value: 0 } }) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new AgentError(code, `${label} 包含非有限数值`);
    return value;
  }
  if (typeof value !== 'object') throw new AgentError(code, `${label} 必须是可序列化 JSON 数据`);
  counter.value += 1;
  if (counter.value > MAX_JSON_NODES || depth > MAX_JSON_DEPTH) {
    throw new AgentError(code, `${label} 结构过深或项目过多`);
  }
  if (Array.isArray(value)) {
    const output = [];
    for (let index = 0; index < value.length; index += 1) {
      if (!Object.hasOwn(value, index)) throw new AgentError(code, `${label} 数组包含空位`);
      output.push(jsonClone(value[index], { code, label, maxBytes, depth: depth + 1, counter }));
    }
    return output;
  }
  if (!plainObject(value)) throw new AgentError(code, `${label} 只能包含普通对象和数组`);
  if (Object.getOwnPropertySymbols(value).length > 0) {
    throw new AgentError(code, `${label} 不能包含 Symbol 键`);
  }
  const output = {};
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_JSON_KEYS.has(key) || key.length > 512 || /[\u0000-\u001f\u007f]/.test(key)) {
      throw new AgentError(code, `${label} 包含无效键`);
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) {
      throw new AgentError(code, `${label} 不能包含访问器属性`);
    }
    output[key] = jsonClone(descriptor.value, { code, label, maxBytes, depth: depth + 1, counter });
  }
  // JSON.stringify is safe here because every value/key was checked above.
  if (depth === 0) {
    const bytes = Buffer.byteLength(JSON.stringify(output), 'utf8');
    if (bytes > maxBytes) throw new AgentError(code, `${label} 超过大小上限`);
  }
  return output;
}

export function validateDirectSession(value) {
  if (typeof value === 'string') {
    if (!value || value.length > 65_536 || /[\u0000-\u001f\u007f]/.test(value)) {
      throw new AgentError('AUTH_SESSION_INVALID', '直接授权 session 字符串无效');
    }
    return value;
  }
  if (!plainObject(value) || Object.keys(value).length === 0) {
    throw new AgentError('AUTH_SESSION_INVALID', '直接授权 session 必须是非空普通对象或字符串');
  }
  return jsonClone(value, {
    code: 'AUTH_SESSION_INVALID', label: '直接授权 session', maxBytes: MAX_SESSION_BYTES,
  });
}

export function validateDirectCredential(value) {
  if (!plainObject(value)) throw new AgentError('CREDENTIAL_INVALID', '直接云盘凭据必须是普通对象');
  const keys = Reflect.ownKeys(value);
  if (keys.some((key) => typeof key !== 'string' || !['account', 'token', 'extra'].includes(key))
    || !Object.hasOwn(value, 'account') || !Object.hasOwn(value, 'token')) {
    throw new AgentError('CREDENTIAL_INVALID', '直接云盘凭据只能包含 account/token/extra');
  }
  for (const key of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) {
      throw new AgentError('CREDENTIAL_INVALID', '直接云盘凭据不能包含访问器或隐藏属性');
    }
  }
  const { account, token } = value;
  if (typeof account !== 'string' || !account || account.length > 512 || account !== account.trim()
    || /[\u0000-\u001f\u007f]/.test(account)) {
    throw new AgentError('CREDENTIAL_INVALID', '直接云盘凭据 account 无效');
  }
  if (typeof token !== 'string' || !token || token.length > 16_384 || token !== token.trim()
    || /[\u0000-\u001f\u007f]/.test(token)) {
    throw new AgentError('CREDENTIAL_INVALID', '直接云盘凭据 token 无效');
  }
  const output = { account, token };
  if (value.extra !== undefined) {
    if (!plainObject(value.extra)) throw new AgentError('CREDENTIAL_INVALID', '直接云盘凭据 extra 必须是普通对象');
    output.extra = jsonClone(value.extra, {
      code: 'CREDENTIAL_INVALID', label: '直接云盘凭据 extra', maxBytes: MAX_CREDENTIAL_EXTRA_BYTES,
    });
  }
  return output;
}

function clock(now) {
  if (typeof now !== 'function') throw new AgentError('INVALID_CONFIG', '直接云盘 now 必须是函数');
  const value = Number(now());
  if (!Number.isFinite(value)) throw new AgentError('INVALID_CONFIG', '直接云盘时钟返回值无效');
  return value;
}

function transport(options) {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') throw new AgentError('INVALID_CONFIG', '直接云盘缺少 fetch-compatible 传输');
  const now = options.now ?? Date.now;
  clock(now);
  return { fetchImpl, now };
}

function safeError(error, fallbackCode = 'DIRECT_PROVIDER_FAILED') {
  if (error instanceof AgentError) return error;
  const code = typeof error?.code === 'string' && /^[A-Z][A-Z0-9_]{1,63}$/.test(error.code)
    ? error.code
    : fallbackCode;
  // Unknown upstream text is deliberately not propagated: it commonly embeds
  // session handles, cookies or tokens. Known structured errors retain a
  // redacted, bounded message and retryability.
  const message = typeof error?.code === 'string' && typeof error?.message === 'string'
    ? error.message.replace(/https?:\/\/\S+/gi, '[REDACTED_URL]')
      .replace(/\b(token|authorization|credential|cookie|password|secret)(\s*[:=]\s*)\S+/gi, '$1$2[REDACTED]')
      .slice(0, 1000)
    : '直接云盘上游请求失败';
  return new AgentError(code, message, { retryable: error?.retryable === true });
}

function validAuthPageUrl(value, { allowHttp = false } = {}) {
  if (typeof value !== 'string' || !value || value.length > 4096 || /[\u0000-\u001f\u007f]/.test(value)) {
    throw protocolError('直接授权页 URL 无效');
  }
  let parsed;
  try { parsed = new URL(value); } catch (error) { throw protocolError('直接授权页 URL 格式无效', error); }
  if (!['https:', ...(allowHttp ? ['http:'] : [])].includes(parsed.protocol) || !parsed.hostname || parsed.username || parsed.password) {
    throw protocolError(allowHttp ? '该插件声明的授权页只允许受控 HTTP(S) URL' : '直接授权页必须是无 userinfo 的 HTTPS URL');
  }
  return value;
}

function validQrImageDataUri(value) {
  if (typeof value !== 'string' || value.length > 350_000) {
    throw protocolError('直接授权二维码图片过大或格式无效');
  }
  const match = /^data:image\/png;base64,([A-Za-z0-9+/]+={0,2})$/.exec(value);
  if (!match || match[1].length % 4 !== 0) throw protocolError('直接授权二维码必须是 PNG data URI');
  const bytes = Buffer.from(match[1], 'base64');
  if (bytes.length < 100 || bytes.length > 256 * 1024
    || bytes.subarray(0, 8).toString('hex') !== '89504e470d0a1a0a'
    || bytes.toString('base64') !== match[1]) {
    throw protocolError('直接授权二维码 PNG 内容无效');
  }
  return value;
}

function directAuthContract(auth) {
  if (!auth || typeof auth !== 'object' || typeof auth.begin !== 'function' || typeof auth.poll !== 'function') {
    throw protocolError('直接授权工厂必须返回 begin/poll 方法');
  }
  return auth;
}

function directModuleContract(module) {
  if (!module || (typeof module !== 'object' && typeof module !== 'function')) {
    throw new AgentError('INVALID_CONFIG', '直接云盘模块无效');
  }
  return module;
}

function createAuthorizationFromModule(id, module, options) {
  const { fetchImpl, now } = transport(options);
  let auth;
  try {
    auth = directAuthContract(module.createDirectAuth({ ...options, fetchImpl, now }));
  } catch (error) {
    throw safeError(error, 'DIRECT_AUTH_UNAVAILABLE');
  }
  return Object.freeze({
    async begin() {
      let value;
      try { value = await auth.begin(); } catch (error) { throw safeError(error, 'DIRECT_AUTH_BEGIN_FAILED'); }
      if (!plainObject(value) || value.credential !== undefined) {
        throw protocolError(`直接授权 ${id} begin 返回契约无效`);
      }
      const session = validateDirectSession(value.session);
      const expiresAt = value.expiresAt;
      if (!Number.isFinite(expiresAt) || expiresAt <= clock(now)) {
        throw protocolError(`直接授权 ${id} 未返回未来的有效 expiresAt`);
      }
      const output = { session, expiresAt };
      // 受控 HTTP 授权页：仅当模块声明 allowLocalAuthPage 时放行，
      // 由模块声明而非任何供应商 ID 分支决定。
      if (value.authPageUrl !== undefined) {
        output.authPageUrl = validAuthPageUrl(value.authPageUrl, { allowHttp: module.allowLocalAuthPage === true });
      }
      if (value.qrImageDataUri !== undefined) output.qrImageDataUri = validQrImageDataUri(value.qrImageDataUri);
      if (!output.authPageUrl && !output.qrImageDataUri) {
        throw protocolError(`直接授权 ${id} 必须返回授权页或二维码`);
      }
      return output;
    },
    async poll(session) {
      const current = validateDirectSession(session);
      let value;
      try { value = await auth.poll(current); } catch (error) { throw safeError(error, 'DIRECT_AUTH_POLL_FAILED'); }
      if (!plainObject(value) || !AUTH_STATUSES.has(value.status)) {
        throw protocolError(`直接授权 ${id} poll 返回状态无效`);
      }
      const output = { status: value.status, session: validateDirectSession(value.session) };
      if (value.status === 'SUCCEEDED') {
        output.credential = validateDirectCredential(value.credential);
      } else if (value.credential !== undefined) {
        throw protocolError(`直接授权 ${id} 非成功状态不得返回凭据`);
      }
      return output;
    },
  });
}

function safeCursor(value, { nullable = true } = {}) {
  if ((value === null || value === undefined) && nullable) return null;
  if (typeof value !== 'string' || !value || value.length > 8192 || /[\u0000-\u001f\u007f]/.test(value)) {
    throw protocolError('云盘分页游标无效');
  }
  return value;
}

function localFilePath(value, label) {
  if (typeof value !== 'string' || !path.isAbsolute(value) || value.length > 4096 || /[\0\r\n]/.test(value)) {
    throw new AgentError('UNSAFE_PATH', `${label} 必须是安全的绝对路径`);
  }
  return value;
}

function accountResult(value) {
  if (!plainObject(value) || typeof value.authorized !== 'boolean' || !ACCOUNT_STATUSES.has(value.status)
    || (value.accountName !== undefined && (typeof value.accountName !== 'string'
      || value.accountName.length > 512 || /[\u0000-\u001f\u007f]/.test(value.accountName)))) {
    throw protocolError('直接云盘 accountStatus 返回契约无效');
  }
  return {
    authorized: value.authorized,
    status: value.status,
    ...(value.accountName !== undefined ? { accountName: value.accountName } : {}),
  };
}

function listResult(value) {
  if (!plainObject(value) || !Array.isArray(value.items) || value.items.length > 10_000
    || typeof value.truncated !== 'boolean') {
    throw protocolError('直接云盘目录分页返回契约无效');
  }
  const items = value.items.map((item) => {
    if (!plainObject(item) || typeof item.name !== 'string' || !item.name || item.name.length > 255
      || item.name.includes('/') || item.name.includes('\\') || /[\u0000-\u001f\u007f]/.test(item.name)
      || !['directory', 'file'].includes(item.type)) {
      throw protocolError('直接云盘目录项目名称或类型无效');
    }
    const itemPath = normalizeCloudPath(item.path);
    if (item.name !== path.posix.basename(itemPath)) throw protocolError('直接云盘目录项目 path/name 不一致');
    return {
      name: item.name,
      path: itemPath,
      type: item.type,
      sizeBytes: normalizeSizeBytes(item.sizeBytes),
      mtimeMs: normalizeSizeBytes(item.mtimeMs),
    };
  });
  const nextCursor = safeCursor(value.nextCursor);
  if (value.truncated !== Boolean(nextCursor)) throw protocolError('直接云盘目录 truncated/nextCursor 不一致');
  return { items, nextCursor, truncated: value.truncated };
}

function verifiedPathResult(value, expectedPath, operation) {
  if (!plainObject(value) || normalizeCloudPath(value.path) !== expectedPath) {
    throw protocolError(`直接云盘 ${operation} 返回路径不一致`);
  }
  return value;
}

/** Composition keeps the delegate's credential and session fields private. */
class DirectProviderContract {
  #delegate;
  #now;

  constructor(id, delegate, now) {
    if (!delegate || (typeof delegate !== 'object' && typeof delegate !== 'function')) {
      throw protocolError(`直接云盘 ${id} Provider 工厂返回值无效`);
    }
    for (const method of REQUIRED_METHODS) {
      if (typeof delegate[method] !== 'function') {
        throw protocolError(`直接云盘 ${id} 缺少必需方法 ${method}`);
      }
    }
    for (const method of OPTIONAL_METHODS) {
      if (delegate[method] !== undefined && typeof delegate[method] !== 'function') {
        throw protocolError(`直接云盘 ${id} 可选方法 ${method} 无效`);
      }
    }
    this.id = id;
    this.type = 'plugin';
    this.status = 'UNVERIFIED';
    this.#delegate = delegate;
    this.#now = now;
    const declared = plainObject(delegate.capabilities) ? delegate.capabilities : {};
    this.capabilities = {};
    for (const method of CAPABILITY_METHODS) {
      this.capabilities[method] = declared[method] === undefined
        ? typeof delegate[method] === 'function'
        : declared[method] === true;
    }
    this.capabilities.authMode = DIRECT_AUTH_MODE;
    this.capabilities.runtimeAuthorized = false;
    this.capabilities.unattendedWrite = declared.unattendedWrite === true;
    this.capabilities.physicalDelete = declared.physicalDelete === true && this.capabilities.deleteFile;
  }

  async #call(method, args, fallbackCode = 'DIRECT_PROVIDER_FAILED') {
    if (!this.capabilities[method]) throw new AgentError('CAPABILITY_UNAVAILABLE', `${this.id} 未实现 ${method}`);
    try { return await this.#delegate[method](...args); } catch (error) { throw safeError(error, fallbackCode); }
  }

  async accountStatus() {
    const account = accountResult(await this.#call('accountStatus', []));
    const authorized = account.authorized && account.status === 'READY';
    this.status = authorized ? 'READY' : account.status;
    this.capabilities = { ...this.capabilities, runtimeAuthorized: authorized };
    return account;
  }

  async listDirectory(options = {}) {
    if (!plainObject(options)) throw new AgentError('INVALID_COMMAND', '目录浏览参数必须是对象');
    const cloudPath = normalizeCloudPath(options.path);
    const cursor = options.cursor === undefined || options.cursor === null ? null : safeCursor(options.cursor, { nullable: false });
    return listResult(await this.#call('listDirectory', [{ path: cloudPath, cursor }]));
  }

  async ensureDirectory(cloudPath) {
    const normalized = normalizeCloudPath(cloudPath);
    const value = verifiedPathResult(await this.#call('ensureDirectory', [normalized]), normalized, 'ensureDirectory');
    if (value.verified !== true || (value.created !== undefined && typeof value.created !== 'boolean')) {
      throw protocolError('直接云盘 ensureDirectory 缺少明确验证结果');
    }
    return { path: normalized, ...(value.created !== undefined ? { created: value.created } : {}), verified: true };
  }

  async uploadFile(options = {}) {
    if (!plainObject(options)) throw new AgentError('INVALID_COMMAND', '上传参数必须是对象');
    const cloudPath = normalizeCloudPath(options.path);
    const localPath = localFilePath(options.localPath, '上传本地文件');
    const sizeBytes = normalizeSizeBytes(options.sizeBytes);
    const sha256 = normalizeSha256(options.sha256);
    const local = await sha256File(localPath, { sizeBytes, sha256 });
    const value = verifiedPathResult(await this.#call('uploadFile', [{
      path: cloudPath, localPath, ...local,
    }]), cloudPath, 'uploadFile');
    if (value.verified !== true || normalizeSizeBytes(value.sizeBytes) !== local.sizeBytes
      || normalizeSha256(value.sha256) !== local.sha256) {
      throw new AgentError('CHECKSUM_MISMATCH', '直接云盘上传回执与本地文件不一致');
    }
    return { path: cloudPath, ...local, verified: true };
  }

  async downloadFile(options = {}) {
    if (!plainObject(options)) throw new AgentError('INVALID_COMMAND', '下载参数必须是对象');
    const cloudPath = normalizeCloudPath(options.path);
    const destinationPath = localFilePath(options.destinationPath, '下载目标文件');
    const value = verifiedPathResult(await this.#call('downloadFile', [{ path: cloudPath, destinationPath }]), cloudPath, 'downloadFile');
    if (value.verified !== true) throw new AgentError('VERIFY_REQUIRED', '直接云盘下载未返回验证证据');
    const expected = {
      sizeBytes: normalizeSizeBytes(value.sizeBytes),
      sha256: normalizeSha256(value.sha256),
    };
    const restored = await sha256File(destinationPath, expected);
    if (restored.sizeBytes !== expected.sizeBytes || restored.sha256 !== expected.sha256) {
      throw new AgentError('CHECKSUM_MISMATCH', '直接云盘下载回执与实际文件不一致');
    }
    return { path: cloudPath, ...restored, verified: true };
  }

  async deleteFile(options = {}) {
    if (!plainObject(options)) throw new AgentError('INVALID_COMMAND', '删除参数必须是对象');
    const cloudPath = normalizeCloudPath(options.path);
    const value = verifiedPathResult(await this.#call('deleteFile', [{ path: cloudPath }]), cloudPath, 'deleteFile');
    if (value.deleted !== true) throw protocolError('直接云盘 deleteFile 未明确确认删除');
    return { path: cloudPath, deleted: true };
  }

  async getDownloadUrl(options = {}) {
    if (!plainObject(options)) throw new AgentError('INVALID_COMMAND', '直链参数必须是对象');
    const cloudPath = normalizeCloudPath(options.path);
    const value = await this.#call('getDownloadUrl', [{ path: cloudPath }]);
    if (!plainObject(value)) throw protocolError('直接云盘直链返回契约无效');
    const url = validAuthPageUrl(value.url);
    const expiresMs = value.expiresAt instanceof Date
      ? value.expiresAt.getTime()
      : typeof value.expiresAt === 'string' ? Date.parse(value.expiresAt) : Number(value.expiresAt);
    if (!Number.isFinite(expiresMs) || expiresMs <= clock(this.#now)) {
      throw protocolError('直接云盘直链 expiresAt 无效或已过期');
    }
    return { url, expiresAt: value.expiresAt };
  }

  async storageQuota() {
    const value = await this.#call('storageQuota', []);
    if (!plainObject(value)) throw protocolError('直接云盘配额返回契约无效');
    for (const key of ['totalBytes', 'usedBytes', 'freeBytes']) {
      if (!Number.isSafeInteger(value[key]) || value[key] < 0) throw protocolError(`直接云盘配额 ${key} 无效`);
    }
    if (value.usedBytes > value.totalBytes || value.freeBytes > value.totalBytes || value.source !== 'upstream') {
      throw protocolError('直接云盘配额来源或数值关系无效');
    }
    const usedPercent = value.totalBytes === 0 ? 0 : Math.round((value.usedBytes / value.totalBytes) * 10000) / 100;
    if (value.usedPercent !== usedPercent) throw protocolError('直接云盘配额使用百分比无效');
    return { totalBytes: value.totalBytes, usedBytes: value.usedBytes, freeBytes: value.freeBytes, usedPercent, source: 'upstream' };
  }

  async previewFile(options = {}) {
    if (!plainObject(options)) throw new AgentError('INVALID_COMMAND', '预览参数必须是对象');
    const cloudPath = normalizeCloudPath(options.path);
    const maxBytes = options.maxBytes ?? 1024 * 1024;
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > 64 * 1024 * 1024) {
      throw new AgentError('LIMIT_EXCEEDED', '直接云盘预览上限无效');
    }
    const value = await this.#call('previewFile', [{ path: cloudPath, maxBytes }]);
    if (!plainObject(value) || value.kind !== 'content' || typeof value.contentType !== 'string'
      || !value.contentType || value.contentType.length > 255 || /[\u0000-\u001f\u007f]/.test(value.contentType)
      || !(Buffer.isBuffer(value.data) || value.data instanceof Uint8Array)) {
      throw protocolError('直接云盘 previewFile 返回契约无效');
    }
    const data = Buffer.from(value.data);
    if (data.length > maxBytes || normalizeSizeBytes(value.sizeBytes) !== data.length) {
      throw protocolError('直接云盘预览内容超过上限或大小不一致');
    }
    return { kind: 'content', contentType: value.contentType, data, sizeBytes: data.length };
  }
}

async function openProviderFromModule(id, module, options) {
  if (typeof module.createDirectProvider !== 'function') {
    throw new AgentError('CAPABILITY_UNAVAILABLE', `云盘插件 ${id} 未提供直接文件操作`);
  }
  const credential = validateDirectCredential(options.credential);
  const { fetchImpl, now } = transport(options);
  if (options.spoolDir !== undefined
    && (typeof options.spoolDir !== 'string' || !path.isAbsolute(options.spoolDir) || /[\0\r\n]/.test(options.spoolDir))) {
    throw new AgentError('INVALID_CONFIG', '直接云盘 spoolDir 必须是安全的绝对路径');
  }
  const factoryOptions = { ...options, credential, fetchImpl, now };
  delete factoryOptions.authorize;
  let delegate;
  try { delegate = await module.createDirectProvider(factoryOptions); } catch (error) {
    throw safeError(error, 'DIRECT_PROVIDER_FAILED');
  }
  const provider = new DirectProviderContract(id, delegate, now);
  if (options.authorize !== false) {
    const account = await provider.accountStatus();
    if (!account.authorized || account.status !== 'READY') {
      throw new AgentError('AUTH_REQUIRED', `直接云盘 ${id} 凭据未通过 accountStatus 验证`);
    }
  }
  return provider;
}

/** Independent runtimes make the generic contract testable without cross-drive imports. */
export function createDirectRuntime({ modules = BUILTIN_DIRECT_MODULES } = {}) {
  if (!modules || typeof modules !== 'object') throw new AgentError('INVALID_CONFIG', '直接云盘模块表无效');
  const lookup = (id, method) => {
    const normalized = providerId(id);
    if (!Object.hasOwn(modules, normalized)) throw new AgentError('INVALID_CONFIG', `未知直接云盘 Provider: ${normalized}`);
    if (modules[normalized] === null) {
      throw new AgentError('CAPABILITY_UNAVAILABLE', `云盘插件 ${normalized} 的直接模块未安装`);
    }
    const module = directModuleContract(modules[normalized]);
    if (typeof module[method] !== 'function') {
      throw new AgentError('CAPABILITY_UNAVAILABLE', `云盘插件 ${normalized} 未提供 ${method}`);
    }
    return module;
  };
  return Object.freeze({
    hasDirectAuthorization(id) {
      return validProviderId(id) && Object.hasOwn(modules, id)
        && typeof modules[id]?.createDirectAuth === 'function';
    },
    hasDirectProvider(id) {
      return validProviderId(id) && Object.hasOwn(modules, id)
        && typeof modules[id]?.createDirectProvider === 'function';
    },
    directAuthorizationProviders() {
      return Object.keys(modules).filter((id) => validProviderId(id)
        && typeof modules[id]?.createDirectAuth === 'function').sort();
    },
    directProviderIds() {
      return Object.keys(modules).filter((id) => validProviderId(id)
        && typeof modules[id]?.createDirectProvider === 'function').sort();
    },
    createDirectAuthorization(id, options = {}) {
      if (!plainObject(options)) throw new AgentError('INVALID_CONFIG', '直接授权工厂选项必须是对象');
      const module = lookup(id, 'createDirectAuth');
      return createAuthorizationFromModule(id, module, options);
    },
    async openDirectProvider(id, options = {}) {
      if (!plainObject(options)) throw new AgentError('INVALID_CONFIG', '直接 Provider 工厂选项必须是对象');
      const module = lookup(id, 'createDirectProvider');
      return openProviderFromModule(id, module, options);
    },
  });
}

const builtinRuntime = createDirectRuntime();

export function hasDirectAuthorization(id) { return builtinRuntime.hasDirectAuthorization(id); }
export function hasDirectProvider(id) { return builtinRuntime.hasDirectProvider(id); }
export function directAuthorizationProviders() { return builtinRuntime.directAuthorizationProviders(); }
export function directProviderIds() { return builtinRuntime.directProviderIds(); }
export function createDirectAuthorization(id, options = {}) { return builtinRuntime.createDirectAuthorization(id, options); }
export async function openDirectProvider(id, options = {}) { return builtinRuntime.openDirectProvider(id, options); }
