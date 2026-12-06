import http from 'node:http';
import path from 'node:path';
import { once } from 'node:events';
import { Readable } from 'node:stream';
import { AgentError } from '../errors.js';

const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_JSON_BYTES = 1024 * 1024;
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

export function pluginEnvPrefix(provider) {
  if (typeof provider !== 'string' || !/^[a-z][a-z0-9-]{0,63}$/.test(provider)) {
    throw new AgentError('INVALID_CONFIG', '云盘插件 ID 无效');
  }
  return `AGENT_PLUGIN_${provider.replaceAll('-', '_').toUpperCase()}`;
}

function requiredSocketPath(value) {
  if (typeof value !== 'string' || !path.isAbsolute(value) || value.length > 4095 || CONTROL_CHARS.test(value)) {
    throw new AgentError('INVALID_CONFIG', '云盘插件 socketPath 必须是安全的绝对路径');
  }
  return value;
}

function requiredUid(value) {
  const text = typeof value === 'number' ? String(value) : value;
  if (typeof text !== 'string' || !/^[1-9][0-9]{0,15}$/.test(text)) {
    throw new AgentError('INVALID_CONFIG', '云盘插件 uid 必须是正整数');
  }
  const uid = Number(text);
  if (!Number.isSafeInteger(uid) || uid <= 0) {
    throw new AgentError('INVALID_CONFIG', '云盘插件 uid 必须是正整数');
  }
  return uid;
}

/** Reads only a fixed, non-secret local environment allowlist. */
export function readPluginLocalConfig(provider, env = process.env) {
  const prefix = pluginEnvPrefix(provider);
  const enabled = env?.[`${prefix}_ENABLED`] === 'true';
  if (!enabled) return { enabled: false };
  const socketPath = requiredSocketPath(env?.[`${prefix}_SOCKET_PATH`]);
  const uid = requiredUid(env?.[`${prefix}_UID`]);
  const rawTimeout = env?.[`${prefix}_TIMEOUT_MS`];
  const timeoutMs = rawTimeout === undefined || rawTimeout === '' ? DEFAULT_TIMEOUT_MS : Number(rawTimeout);
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 300_000) {
    throw new AgentError('INVALID_CONFIG', `${prefix}_TIMEOUT_MS 必须在 100..300000 之间`);
  }
  return { enabled: true, socketPath, uid, timeoutMs };
}

function localPath(input) {
  if (typeof input !== 'string' && !(input instanceof URL)) {
    throw new AgentError('INVALID_CONFIG', '本地 HTTP 请求需要路径或 URL');
  }
  const text = String(input);
  let parsed;
  if (text.startsWith('/')) {
    if (text.includes('#') || CONTROL_CHARS.test(text)) {
      throw new AgentError('INVALID_CONFIG', '本地 HTTP 请求路径无效');
    }
    parsed = new URL(text, 'http://unix.local');
  } else {
    try { parsed = new URL(text); } catch (error) {
      throw new AgentError('INVALID_CONFIG', '本地 HTTP 请求 URL 无效', { cause: error });
    }
  }
  if (parsed.protocol !== 'http:' || parsed.username || parsed.password || parsed.hash) {
    throw new AgentError('TARGET_FORBIDDEN', '本地 Unix HTTP 只接受无凭据的 HTTP 路径');
  }
  return `${parsed.pathname}${parsed.search}`;
}

function responseHeaders(raw) {
  const headers = new Headers();
  for (let index = 0; index < raw.length; index += 2) {
    const name = raw[index];
    const value = raw[index + 1];
    if (name && value !== undefined) {
      try { headers.append(name, value); } catch { /* Ignore invalid upstream header lines. */ }
    }
  }
  return headers;
}

async function writeRequestBody(request, body) {
  if (body === undefined || body === null) {
    request.end();
    return;
  }
  if (typeof body === 'string' || Buffer.isBuffer(body) || body instanceof Uint8Array) {
    request.end(body);
    return;
  }
  if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) {
    request.end(Buffer.from(body.buffer || body, body.byteOffset || 0, body.byteLength));
    return;
  }
  if (typeof Blob !== 'undefined' && body instanceof Blob) {
    request.end(Buffer.from(await body.arrayBuffer()));
    return;
  }
  if (typeof body[Symbol.asyncIterator] === 'function' || typeof body.getReader === 'function') {
    const stream = body instanceof Readable ? body : Readable.from(body);
    for await (const chunk of stream) {
      if (request.destroyed || request.writableEnded) break;
      if (!request.write(chunk)) await once(request, 'drain');
    }
    if (!request.destroyed && !request.writableEnded) request.end();
    return;
  }
  request.destroy(new AgentError('INVALID_CONFIG', '不支持的本地 HTTP 请求体类型'));
}

/**
 * A small fetch-compatible transport backed exclusively by node:http and one
 * caller-supplied Unix socket. It never resolves DNS or opens a TCP socket.
 */
export function createUnixFetch({
  socketPath,
  uid,
  username = '',
  isAdmin = false,
  timeoutMs = DEFAULT_TIMEOUT_MS,
} = {}) {
  const socket = requiredSocketPath(socketPath);
  const trustedUid = requiredUid(uid);
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 300_000) {
    throw new AgentError('INVALID_CONFIG', '本地 HTTP 超时配置无效');
  }
  if (typeof username !== 'string' || username.length > 1024 || CONTROL_CHARS.test(username)) {
    throw new AgentError('INVALID_CONFIG', '本地 HTTP username 无效');
  }

  return async function unixFetch(input, init = {}) {
    const requestPath = localPath(input);
    const headers = new Headers(init.headers || {});
    // Identity is process-local configuration, never caller/request payload.
    headers.delete('x-trim-userid');
    headers.delete('x-trim-username');
    headers.delete('x-trim-isadmin');
    headers.set('x-trim-userid', String(trustedUid));
    if (username) headers.set('x-trim-username', encodeURIComponent(username));
    headers.set('x-trim-isadmin', isAdmin === true ? 'true' : 'false');
    headers.set('host', 'unix.local');
    if (!headers.has('accept')) headers.set('accept', '*/*');

    return new Promise((resolve, reject) => {
      let settled = false;
      const fail = (error) => {
        if (settled) return;
        settled = true;
        if (error instanceof AgentError) reject(error);
        else reject(new AgentError('NETWORK_ERROR', '本地云盘 Unix Socket 请求失败', {
          cause: error,
          retryable: true,
        }));
      };
      const request = http.request({
        socketPath: socket,
        path: requestPath,
        method: init.method || (init.body === undefined || init.body === null ? 'GET' : 'POST'),
        headers: Object.fromEntries(headers),
        agent: false,
      });
      request.once('response', (response) => {
        settled = true;
        const method = String(init.method || 'GET').toUpperCase();
        const bodyless = method === 'HEAD' || [101, 204, 304].includes(response.statusCode);
        if (bodyless) response.resume();
        const body = bodyless ? null : Readable.toWeb(response);
        resolve(new Response(body, {
          status: response.statusCode,
          statusText: response.statusMessage,
          headers: responseHeaders(response.rawHeaders),
        }));
      });
      request.once('error', fail);
      request.setTimeout(timeoutMs, () => {
        request.destroy(new AgentError('NETWORK_ERROR', '本地云盘 Unix Socket 请求超时', { retryable: true }));
      });
      const signal = init.signal;
      const abort = () => request.destroy(new AgentError('ABORTED', '本地云盘请求已取消'));
      if (signal?.aborted) abort();
      else signal?.addEventListener('abort', abort, { once: true });
      request.once('close', () => signal?.removeEventListener('abort', abort));
      writeRequestBody(request, init.body).catch((error) => {
        request.destroy(error);
        fail(error);
      });
    });
  };
}

export class LocalHttpClient {
  constructor(options = {}) {
    this.fetch = createUnixFetch(options);
  }

  async request(input, init = {}) {
    return this.fetch(input, init);
  }

  async requestJson(input, init = {}) {
    return requestJson(this.fetch, input, init);
  }
}

async function boundedBuffer(response, maxBytes) {
  if (!response.body) return Buffer.alloc(0);
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = Buffer.from(value);
      size += chunk.length;
      if (size > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new AgentError('LIMIT_EXCEEDED', '本地云盘 JSON 响应超过安全上限');
      }
      chunks.push(chunk);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, size);
}

export function normalizeLocalHttpError(error, { status = 0, code, message } = {}) {
  if (error instanceof AgentError) return error;
  const text = String(message || error?.message || '本地云盘请求失败').replace(/https?:\/\/\S+/gi, '[REDACTED_URL]').slice(0, 1000);
  const providerCode = String(code ?? '');
  let normalized = 'TRANSIENT_PROVIDER_ERROR';
  let retryable = false;
  if (status === 401 || status === 403 && /SESSION|AUTH/i.test(providerCode)) normalized = 'AUTH_REQUIRED';
  else if (status === 403) normalized = 'TARGET_FORBIDDEN';
  else if (status === 404 || /^-?205$/.test(providerCode)) normalized = 'TARGET_NOT_FOUND';
  else if (status === 409) normalized = 'UPLOAD_CONFLICT';
  else if (status === 429) normalized = 'RATE_LIMITED';
  else if (status === 507 || /QUOTA/i.test(providerCode)) normalized = 'QUOTA_EXCEEDED';
  else if (status >= 500) retryable = true;
  else if (status === 0) {
    normalized = 'NETWORK_ERROR';
    retryable = true;
  }
  return new AgentError(normalized, text, { cause: error, retryable });
}

/** Unwraps the documented `{code:0,msg,data}` local application envelope. */
export async function requestJson(fetchImpl, input, init = {}, { maxBytes = DEFAULT_JSON_BYTES } = {}) {
  if (typeof fetchImpl !== 'function') throw new AgentError('INVALID_CONFIG', '缺少 fetch-compatible 本地传输');
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) throw new AgentError('INVALID_CONFIG', 'JSON 响应上限无效');
  let response;
  try { response = await fetchImpl(input, init); }
  catch (error) { throw normalizeLocalHttpError(error); }
  if (!response || typeof response.status !== 'number' || typeof response.headers?.get !== 'function') {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', '本地云盘传输未返回 fetch-compatible Response');
  }
  const bytes = await boundedBuffer(response, maxBytes);
  let envelope;
  try { envelope = JSON.parse(bytes.toString('utf8')); }
  catch (error) {
    if (response.status < 200 || response.status >= 300) {
      throw normalizeLocalHttpError(error, {
        status: response.status,
        message: `本地云盘返回非 JSON 错误响应 (HTTP ${response.status})`,
      });
    }
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', `本地云盘返回非 JSON 响应 (HTTP ${response.status})`, { cause: error });
  }
  if (!envelope || typeof envelope !== 'object' || !Object.hasOwn(envelope, 'code')) {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', '本地云盘响应缺少统一 code 信封');
  }
  if (response.status < 200 || response.status >= 300 || envelope.code !== 0) {
    throw normalizeLocalHttpError(null, {
      status: response.status,
      code: envelope.code,
      message: envelope.msg || envelope.message,
    });
  }
  return envelope.data;
}
