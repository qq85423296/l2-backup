import http from 'node:http';
import path from 'node:path';
import { AgentError } from './errors.js';

function unixFetch(socketPath) {
  return (url, options = {}) => new Promise((resolve, reject) => {
    const target = new URL(url);
    if (target.protocol !== 'http:') {
      reject(new Error('Unix 控制面只支持 http URL'));
      return;
    }
    const body = options.body === undefined || options.body === null ? undefined : String(options.body);
    const headers = { ...(options.headers || {}) };
    if (body !== undefined) headers['content-length'] = String(Buffer.byteLength(body));
    const request = http.request({
      socketPath,
      path: `${target.pathname}${target.search}`,
      method: options.method || 'GET',
      headers,
    }, (response) => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('error', reject);
      response.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve({
          ok: response.statusCode >= 200 && response.statusCode < 300,
          status: response.statusCode,
          text: async () => text,
        });
      });
    });
    const signal = options.signal;
    if (signal) {
      if (signal.aborted) {
        request.destroy(new Error('aborted'));
        reject(new Error('aborted'));
        return;
      }
      signal.addEventListener('abort', () => request.destroy(new Error('aborted')), { once: true });
    }
    request.on('error', reject);
    if (body !== undefined) request.write(body);
    request.end();
  });
}

export class ControlClient {
  constructor({ baseUrl, getToken, timeoutMs = 30_000, fetchImpl, socketPath = '' }) {
    let url;
    try { url = new URL(baseUrl); } catch (error) { throw new AgentError('INVALID_CONFIG', 'CONTROL_URL 无效', { cause: error }); }
    if (!['http:', 'https:'].includes(url.protocol)) throw new AgentError('INVALID_CONFIG', 'CONTROL_URL 仅支持 HTTP(S)');
    this.baseUrl = url.origin;
    this.getToken = getToken;
    this.timeoutMs = timeoutMs;
    const abstractSocket = typeof socketPath === 'string' && socketPath.startsWith('\0');
    if (abstractSocket && (socketPath.length < 2 || socketPath.length > 100 || socketPath.includes('/'))) {
      throw new AgentError('INVALID_CONFIG', '控制面抽象套接字名称无效');
    }
    if (socketPath && !abstractSocket && !path.isAbsolute(socketPath)) throw new AgentError('INVALID_CONFIG', '控制面 Unix 套接字必须是绝对路径');
    this.socketPath = abstractSocket ? socketPath : (socketPath ? path.resolve(socketPath) : '');
    this.fetch = fetchImpl || (this.socketPath ? unixFetch(this.socketPath) : fetch);
  }

  async request(route, body, { authenticated = true } = {}) {
    const headers = { 'content-type': 'application/json', 'accept': 'application/json' };
    if (authenticated) {
      const token = this.getToken();
      if (!token) throw new AgentError('AUTH_REQUIRED', 'Agent 尚未注册');
      headers.authorization = `Bearer ${token}`;
    }
    let response;
    try {
      response = await this.fetch(`${this.baseUrl}${route}`, {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (error) {
      throw new AgentError('CONTROL_UNREACHABLE', '控制面请求失败或超时', { retryable: true, cause: error });
    }
    const text = await response.text();
    if (Buffer.byteLength(text) > 16 * 1024 * 1024) throw new AgentError('INVALID_CONTROL_RESPONSE', '控制面响应过大');
    let envelope;
    try { envelope = text ? JSON.parse(text) : {}; } catch (error) {
      throw new AgentError('INVALID_CONTROL_RESPONSE', `控制面返回非 JSON (${response.status})`, { cause: error });
    }
    if (!response.ok) {
      throw new AgentError(envelope.code || 'CONTROL_HTTP_ERROR', envelope.message || `控制面 HTTP ${response.status}`, {
        retryable: response.status === 429 || response.status >= 500,
        details: { status: response.status, requestId: envelope.requestId },
      });
    }
    if (envelope.code !== undefined && envelope.code !== 'OK') {
      throw new AgentError(envelope.code, envelope.message || '控制面返回失败');
    }
    return envelope.code === 'OK' ? envelope.data : envelope;
  }

  enroll({ nodeId, enrollmentToken, enrollmentNonce }) {
    return this.request('/api/agent/v1/enroll', { nodeId, enrollmentToken, enrollmentNonce, protocolVersion: '1.0' }, { authenticated: false });
  }

  heartbeat(payload) {
    return this.request('/api/agent/v1/heartbeat', payload);
  }

  registerOfflineRun(payload) {
    return this.request('/api/agent/v1/offline-runs:register', payload);
  }

  pullConfig(nodeId) {
    return this.request('/api/agent/v1/config/pull', { nodeId });
  }

  ackConfig(payload) {
    return this.request('/api/agent/v1/config/ack', payload);
  }

  pullCommands(nodeId) {
    return this.request('/api/agent/v1/commands/pull', { nodeId });
  }

  ackCommand(id, payload) {
    return this.request(`/api/agent/v1/commands/${encodeURIComponent(id)}/ack`, payload);
  }

  sendEvents(nodeId, batchId, events) {
    return this.request('/api/agent/v1/runs/events:batch', { nodeId, batchId, events });
  }
}
