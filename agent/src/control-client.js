import { AgentError } from './errors.js';

export class ControlClient {
  constructor({ baseUrl, getToken, timeoutMs = 30_000, fetchImpl = fetch }) {
    let url;
    try { url = new URL(baseUrl); } catch (error) { throw new AgentError('INVALID_CONFIG', 'CONTROL_URL 无效', { cause: error }); }
    if (!['http:', 'https:'].includes(url.protocol)) throw new AgentError('INVALID_CONFIG', 'CONTROL_URL 仅支持 HTTP(S)');
    this.baseUrl = url.origin;
    this.getToken = getToken;
    this.timeoutMs = timeoutMs;
    this.fetch = fetchImpl;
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
