import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { BackupAgent } from '../src/agent.js';

const AGENT_ENTRY = fileURLToPath(new URL('../src/index.js', import.meta.url));

/** 声明 generation 为 64 位十六进制字符串（与真实控制面契约一致）。 */
const GENERATION = '3'.repeat(64);

const CRC_TABLE = (() => {
  const table = new Int32Array(256);
  for (let index = 0; index < 256; index += 1) {
    let crc = index;
    for (let bit = 0; bit < 8; bit += 1) crc = (crc & 1) ? 0xedb88320 ^ (crc >>> 1) : crc >>> 1;
    table[index] = crc;
  }
  return table;
})();

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

/** 无压缩（method 0）ZIP 构造器：与共享校验器 parseZip 的读取契约一致。 */
function zipStored(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name, 'utf8');
    const source = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data, 'utf8');
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x800, 6);
    local.writeUInt16LE(0, 8);
    local.writeUInt32LE(crc32(source), 14);
    local.writeUInt32LE(source.length, 18);
    local.writeUInt32LE(source.length, 22);
    local.writeUInt16LE(name.length, 26);
    localParts.push(local, name, source);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE((3 << 8) | 20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x800, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt32LE(crc32(source), 16);
    central.writeUInt32LE(source.length, 20);
    central.writeUInt32LE(source.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE((0o100644 << 16) >>> 0, 38);
    central.writeUInt32LE(offset, 42);
    centralParts.push(central, name);
    offset += local.length + name.length + source.length;
  }
  const centralDirectory = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDirectory.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localParts, centralDirectory, eocd]);
}

function pluginModuleSource(id, version) {
  return `export const providerDefinition = { id: ${JSON.stringify(id)}, version: ${JSON.stringify(version)}, authMode: 'local-app' };
export function registerL2Plugin(registry) {
  registry.register(${JSON.stringify(id)}, () => ({
    id: ${JSON.stringify(id)}, type: 'plugin', status: 'UNVERIFIED',
    capabilities: { runtimeAuthorized: false },
    async accountStatus() { return { authorized: true, status: 'READY' }; },
    async listDirectory() { return { items: [], nextCursor: null, truncated: false }; },
    async ensureDirectory(directory) { return { path: directory, verified: true }; },
    async uploadFile() {}, async downloadFile() {}, async deleteFile() {},
  }));
}
`;
}

/** 构造可通过共享校验器的真实 local-unsigned 插件 ZIP（纯测试夹具）。 */
function buildPluginPackage({ id = 'cloud-x', version = '1.0.0', compatibility = null } = {}) {
  const files = new Map([
    ['agent/index.js', Buffer.from(pluginModuleSource(id, version))],
    ['agent/package.json', Buffer.from('{"type":"module"}\n')],
    ['server/provider.json', Buffer.from(`${JSON.stringify({
      id, version, name: '测试插件', authMode: 'local-app', capabilities: {},
    })}\n`)],
  ]);
  const manifest = {
    app: 'l2-backup', kind: 'storage-plugin', apiVersion: 1,
    id, version, name: '测试插件', entry: 'agent/index.js', signature: 'local-unsigned',
    files: Object.fromEntries([...files].map(([name, bytes]) =>
      [name, createHash('sha256').update(bytes).digest('hex')])),
    ...(compatibility ? { compatibility } : {}),
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest));
  const zip = zipStored([
    { name: 'manifest.json', data: manifestBytes },
    ...[...files].map(([name, data]) => ({ name, data })),
  ]);
  const manifestSha256 = createHash('sha256').update(manifestBytes).digest('hex');
  return {
    zip,
    declarationItem: {
      id, version, manifestSha256,
      enabled: true, runtimeEnabled: true, distributable: true,
      signatureStatus: 'LOCAL_UNSIGNED',
    },
  };
}

/** 测试节点夹具：真实状态目录 + 外部插件目录 + 清空的 L2_PLUGIN_DIR 环境。 */
async function loopFixture(t) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-plugin-loop-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const sourceRoot = path.join(base, 'source');
  await mkdir(sourceRoot, { recursive: true });
  await writeFile(path.join(sourceRoot, 'data.txt'), 'loop fixture payload');
  const pluginDir = path.join(base, 'plugins');
  await mkdir(pluginDir, { recursive: true });
  const previousPluginEnv = process.env.L2_PLUGIN_DIR;
  delete process.env.L2_PLUGIN_DIR;
  t.after(() => {
    if (previousPluginEnv === undefined) delete process.env.L2_PLUGIN_DIR;
    else process.env.L2_PLUGIN_DIR = previousPluginEnv;
  });
  const config = {
    controlUrl: 'http://control.invalid',
    nodeId: 'node-loop',
    enrollmentToken: 'one-time-loop-token',
    stateDir: path.join(base, 'state'),
    sourceRoots: [sourceRoot],
    repositoryRoot: path.join(base, 'repository'),
    restoreRoot: path.join(base, 'restore'),
    masterKey: Buffer.alloc(32, 5),
    agentVersion: '0.9.9-loop',
    requestTimeoutMs: 1000,
    pollIntervalMs: 100,
  };
  return { base, sourceRoot, pluginDir, config };
}

function fakeControl(fixture, { heartbeatData = {}, order = [] } = {}) {
  const calls = { heartbeats: [], configAcks: [], commandAcks: [], eventBatches: [], enrolls: 0 };
  return {
    calls,
    async enroll() {
      order.push('enroll');
      calls.enrolls += 1;
      return {
        agentToken: 'loop-agent-token-0123456789abcdef',
        node: { id: fixture.config.nodeId, name: 'loop-node' },
        configVersion: 1,
      };
    },
    async heartbeat(payload) {
      order.push('heartbeat');
      calls.heartbeats.push(payload);
      return heartbeatData;
    },
    async pullConfig() { order.push('pullConfig'); return { configVersion: 1, tasks: [] }; },
    async ackConfig(payload) { calls.configAcks.push(payload); return {}; },
    async pullCommands() { order.push('pullCommands'); return { commands: [] }; },
    async ackCommand(id, payload) { calls.commandAcks.push({ id, ...payload }); return {}; },
    async registerOfflineRun() { return {}; },
    async sendEvents(nodeId, batchId, events) {
      calls.eventBatches.push({ nodeId, batchId, events });
      return { results: events.map(({ runId, sequence }) => ({ runId, sequence, status: 'ACCEPTED' })) };
    },
  };
}

async function readHealth(config) {
  return JSON.parse(await readFile(path.join(config.stateDir, 'health.json'), 'utf8'));
}

test('心跳声明插件在 syncConfig 之前同步且同步选项完整', async (t) => {
  const f = await loopFixture(t);
  const order = [];
  const declaration = {
    generation: GENERATION,
    items: [{
      id: 'cloud-a', version: '1.0.0', manifestSha256: 'a'.repeat(64),
      enabled: true, runtimeEnabled: true,
    }],
  };
  const control = fakeControl(f, { heartbeatData: { pluginSync: declaration }, order });
  const syncOptions = [];
  const agent = new BackupAgent({
    config: f.config,
    controlClient: control,
    pluginSyncDir: f.pluginDir,
    pluginSyncImpl: async (options) => {
      syncOptions.push(options);
      order.push('pluginSync');
      return {
        ok: true, state: '同步完成',
        results: [{ id: 'cloud-a', action: '已安装', version: '1.0.0', previousVersion: null, enabled: true, runtimeEnabled: true }],
      };
    },
  });
  const result = await agent.runOnce();
  assert.equal(result.online, true);
  assert.deepEqual(order, ['enroll', 'heartbeat', 'pluginSync', 'pullConfig', 'pullCommands']);
  assert.equal(syncOptions.length, 1);
  assert.equal(syncOptions[0].pluginDir, f.pluginDir);
  assert.equal(syncOptions[0].controlUrl, f.config.controlUrl);
  assert.deepEqual(syncOptions[0].declaration, declaration);
  assert.equal(await syncOptions[0].getToken(), 'loop-agent-token-0123456789abcdef');
  assert.equal(syncOptions[0].registry, agent.pluginRegistry);
  assert.equal(syncOptions[0].coreVersion, '0.9.9-loop');
  const health = await readHealth(f.config);
  assert.equal(health.status, 'OK');
  assert.equal(health.pluginSync.state, '同步完成');
  assert.equal(health.pluginSync.ok, true);
  assert.ok(Number.isFinite(Date.parse(health.pluginSync.updatedAt)));
  assert.equal(JSON.stringify(health).includes('loop-agent-token'), false, '令牌不得进入健康文件');
});

test('心跳响应没有声明时仍调用同步并携带空声明', async (t) => {
  const f = await loopFixture(t);
  const control = fakeControl(f, { heartbeatData: {} });
  const syncOptions = [];
  const agent = new BackupAgent({
    config: f.config,
    controlClient: control,
    pluginSyncDir: f.pluginDir,
    pluginSyncImpl: async (options) => {
      syncOptions.push(options);
      return { ok: true, state: '无插件声明', results: [] };
    },
  });
  await agent.runOnce();
  assert.equal(syncOptions.length, 1);
  assert.equal(syncOptions[0].declaration, undefined);
  const health = await readHealth(f.config);
  assert.equal(health.pluginSync.state, '无插件声明');
  assert.equal(health.pluginSync.ok, true);
});

test('未配置插件目录的测试节点跳过插件同步', async (t) => {
  const f = await loopFixture(t);
  const control = fakeControl(f, { heartbeatData: { pluginSync: { generation: GENERATION, items: [] } } });
  let syncCalls = 0;
  const agent = new BackupAgent({
    config: f.config,
    controlClient: control,
    pluginSyncImpl: async () => {
      syncCalls += 1;
      return { ok: true, state: '同步完成', results: [] };
    },
  });
  await agent.runOnce();
  assert.equal(syncCalls, 0);
  const healthText = await readFile(path.join(f.config.stateDir, 'health.json'), 'utf8');
  assert.equal(healthText.includes('pluginSync'), false);
});

test('插件同步失败不打断同周期配置同步并如实写入健康状态', async (t) => {
  const f = await loopFixture(t);
  const order = [];
  const control = fakeControl(f, {
    heartbeatData: { pluginSync: { generation: GENERATION, items: [{ id: 'cloud-a', version: '2.0.0', manifestSha256: 'c'.repeat(64), enabled: true, runtimeEnabled: true }] } },
    order,
  });
  const originalError = console.error;
  const logs = [];
  console.error = (...args) => { logs.push(args.map(String).join(' ')); };
  let syncCalls = 0;
  const agent = new BackupAgent({
    config: f.config,
    controlClient: control,
    pluginSyncDir: f.pluginDir,
    pluginSyncImpl: async () => {
      syncCalls += 1;
      order.push('pluginSync');
      return {
        ok: false, state: '部分失败', code: 'PLUGIN_SYNC_DOWNLOAD_FAILED', message: '控制面插件包下载失败，已保留当前插件',
        results: [{ id: 'cloud-a', action: '失败', version: null, previousVersion: '1.0.0', enabled: true, runtimeEnabled: true, code: 'PLUGIN_SYNC_DOWNLOAD_FAILED', message: '下载失败', retryable: false }],
      };
    },
  });
  try {
    const result = await agent.runOnce();
    assert.equal(result.online, true);
  } finally {
    console.error = originalError;
  }
  assert.equal(syncCalls, 1);
  assert.ok(order.indexOf('pluginSync') < order.indexOf('pullConfig'), '失败后同周期仍执行配置同步');
  assert.equal(logs.filter((line) => line.includes('PLUGIN_SYNC_DOWNLOAD_FAILED')).length, 1);
  const health = await readHealth(f.config);
  assert.equal(health.status, 'OK');
  assert.equal(health.pluginSync.ok, false);
  assert.equal(health.pluginSync.state, '部分失败');
  assert.equal(health.pluginSync.code, 'PLUGIN_SYNC_DOWNLOAD_FAILED');
  assert.equal(health.pluginSync.failures[0].id, 'cloud-a');
  assert.equal(health.pluginSync.failures[0].action, '失败');
});

test('同步实现抛异常时主循环兜底继续', async (t) => {
  const f = await loopFixture(t);
  const control = fakeControl(f, { heartbeatData: { pluginSync: { generation: GENERATION, items: [] } } });
  const originalError = console.error;
  const logs = [];
  console.error = (...args) => { logs.push(args.map(String).join(' ')); };
  const agent = new BackupAgent({
    config: f.config,
    controlClient: control,
    pluginSyncDir: f.pluginDir,
    pluginSyncImpl: async () => { throw new Error('sync exploded'); },
  });
  try {
    const result = await agent.runOnce();
    assert.equal(result.online, true);
  } finally {
    console.error = originalError;
  }
  assert.ok(logs.some((line) => line.includes('INTERNAL_ERROR')), '违约抛错按内部错误记录');
  const health = await readHealth(f.config);
  assert.equal(health.pluginSync.ok, false);
  assert.equal(health.pluginSync.state, '同步未完成');
  assert.equal(health.pluginSync.code, 'INTERNAL_ERROR');
});

/** 子进程测试控制面：只实现 Agent 真实调用的既有路由；插件包可配置真实 ZIP。
 * 服务器只统计 nodeId 与本夹具一致的请求：同机并发运行的其它套件实例可能
 * 在端口释放后复用同段 37xxx 端口，外来请求一律不计数（仍正常响应），
 * 断言因此对跨套件噪声免疫，同时缺号计数仍能暴露真实的节点身份缺陷。 */
function controlServer({
  heartbeatData, expectedNodeId, agentToken = 'fresh-agent-token-0123456789',
  packageZip = null, dropFirstEnrollResponse = false,
} = {}) {
  const calls = {
    heartbeats: [], downloads: [], enrolls: [], bearers: [], droppedEnrolls: 0,
  };
  const server = createServer((request, response) => {
    const url = new URL(request.url, 'http://control.invalid');
    calls.bearers.push(request.headers.authorization || '');
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => {
      let body;
      try { body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); } catch { body = {}; }
      const send = (status, payload) => {
        response.writeHead(status, { 'content-type': 'application/json' });
        response.end(JSON.stringify(payload));
      };
      if (request.method === 'POST' && url.pathname === '/api/agent/v1/enroll') {
        if (body.nodeId === expectedNodeId) {
          calls.enrolls.push({
            nodeId: body.nodeId,
            token: body.enrollmentToken,
            nonce: body.enrollmentNonce,
            protocolVersion: body.protocolVersion,
          });
          if (dropFirstEnrollResponse && calls.droppedEnrolls === 0) {
            // 模拟注册已到达但响应丢失：连接在响应前断开，令牌可能已被消耗。
            calls.droppedEnrolls += 1;
            request.socket.destroy();
            return;
          }
        }
        return send(200, {
          code: 'OK',
          data: { agentToken, node: { id: body.nodeId, name: 'sub' }, configVersion: 0 },
        });
      }
      if (request.method === 'POST' && url.pathname === '/api/agent/v1/heartbeat') {
        if (body.nodeId === expectedNodeId) {
          calls.heartbeats.push({ body, authorization: request.headers.authorization });
        }
        return send(200, { code: 'OK', data: heartbeatData });
      }
      if (request.method === 'POST' && url.pathname === '/api/agent/v1/config/pull') {
        return send(200, { code: 'OK', data: { configVersion: 1, validUntil: new Date(Date.now() + 3_600_000).toISOString(), tasks: [] } });
      }
      if (request.method === 'POST' && url.pathname === '/api/agent/v1/config/ack') {
        return send(200, { code: 'OK', data: {} });
      }
      if (request.method === 'POST' && url.pathname === '/api/agent/v1/commands/pull') {
        return send(200, { code: 'OK', data: { commands: [] } });
      }
      if (request.method === 'POST' && url.pathname === '/api/agent/v1/offline-runs:register') {
        return send(200, { code: 'OK', data: {} });
      }
      if (request.method === 'POST' && url.pathname === '/api/agent/v1/runs/events:batch') {
        return send(200, { code: 'OK', data: { results: [] } });
      }
      if (request.method === 'GET' && url.pathname.startsWith('/api/agent/v1/plugins/')) {
        if (url.pathname.startsWith(`/api/agent/v1/plugins/${expectedNodeId}/`)) {
          calls.downloads.push({ url: url.pathname, authorization: request.headers.authorization });
        }
        if (!packageZip) return send(404, { code: 'NOT_FOUND', message: '测试控制面未提供插件包' });
        response.writeHead(200, {
          'content-type': 'application/zip',
          'content-length': String(packageZip.length),
        });
        response.end(packageZip);
        return undefined;
      }
      return send(404, { code: 'NOT_FOUND', message: '测试控制面未实现该路由' });
    });
  });
  return { server, calls };
}

/** 按项目约定在 37000–37999 范围内选择可用端口；以进程 PID 错开起始端口，
 * 避免同机并发运行的多个测试套件实例系统性争抢 37000 起始段。 */
function listenInRange(server, port = 37000 + (process.pid % 900)) {
  return new Promise((resolve, reject) => {
    const attempt = (candidate) => {
      if (candidate > 37999) {
        reject(new Error('37xxx 范围内没有可用监听端口'));
        return;
      }
      const onListenError = (error) => {
        server.removeListener('error', onListenError);
        if (error?.code === 'EADDRINUSE') attempt(candidate + 1);
        else reject(error);
      };
      server.once('error', onListenError);
      server.listen(candidate, '127.0.0.1', () => {
        server.removeListener('error', onListenError);
        resolve(candidate);
      });
    };
    attempt(Math.min(Math.max(port, 37000), 37999));
  });
}

function runAgentOnce(env) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [AGENT_ENTRY, '--once'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('error', () => resolve({ code: -1, stdout, stderr }));
    child.on('close', (code) => resolve({ code, stdout, stderr }));
    // 兜底：任何意外挂起（例如等待不可达控制面重试）都不允许泄漏子进程。
    const guard = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch { /* already exited */ }
    }, 60_000);
    child.on('close', () => clearTimeout(guard));
  });
}

async function subprocessFixture(t, {
  heartbeatData, provider, identity, nodeId,
  agentToken, packageZip = null, dropFirstEnrollResponse = false,
  omitEnrollmentToken = false, pluginEnv = false,
} = {}) {
  const f = await loopFixture(t);
  const { server: control, calls } = controlServer({
    heartbeatData, expectedNodeId: nodeId, ...(agentToken ? { agentToken } : {}),
    packageZip, dropFirstEnrollResponse,
  });
  const port = await listenInRange(control);
  t.after(() => new Promise((resolve) => {
    control.closeAllConnections?.();
    control.close(() => resolve());
  }));
  const origin = `http://127.0.0.1:${port}`;
  const stateDir = path.join(f.base, 'state');
  const providerPrefix = provider ? `AGENT_PLUGIN_${provider.replaceAll('-', '_').toUpperCase()}` : null;
  const env = {
    CONTROL_URL: origin,
    AGENT_NODE_ID: nodeId,
    AGENT_STATE_DIR: stateDir,
    AGENT_SOURCE_ROOTS: f.sourceRoot,
    AGENT_RESTORE_ROOT: path.join(f.base, 'restore'),
    AGENT_REPOSITORY_ROOT: path.join(f.base, 'repository'),
    BACKUP_MASTER_KEY: Buffer.alloc(32, 3).toString('base64'),
    L2_PLUGIN_DIR: f.pluginDir,
    AGENT_POLL_INTERVAL_MS: '100',
    ...(omitEnrollmentToken ? {} : { AGENT_ENROLLMENT_TOKEN: 'subprocess-enrollment-token-123456' }),
    ...(provider ? { AGENT_PROVIDER: provider } : {}),
    // local-app 外部插件被主循环 openProvider 显式启用时才需要这三项；
    // 引导阶段（插件尚未安装）不需要。
    ...(pluginEnv && providerPrefix ? {
      [`${providerPrefix}_ENABLED`]: 'true',
      [`${providerPrefix}_SOCKET_PATH`]: path.join(f.base, 'plugin.sock'),
      [`${providerPrefix}_UID`]: '1000',
    } : {}),
  };
  if (identity) {
    await mkdir(stateDir, { recursive: true });
    await writeFile(
      path.join(stateDir, 'identity.json'),
      JSON.stringify({ nodeId: identity.nodeId, agentToken: identity.agentToken, protocolVersion: '1.0' }),
      { mode: 0o600 },
    );
  }
  return { f, calls, env, pluginDir: f.pluginDir };
}

test('Provider 插件缺失时以持久身份引导心跳取声明，安装失败则原样失败不降级', async (t) => {
  const declaration = {
    generation: GENERATION,
    items: [{
      id: 'cloud-x', version: '1.2.0', manifestSha256: 'b'.repeat(64),
      enabled: true, runtimeEnabled: true, distributable: true,
      signatureStatus: 'LOCAL_UNSIGNED',
      downloadPath: '/api/agent/v1/plugins/node-boot/cloud-x/1.2.0/package',
    }],
  };
  const { f, calls, env, pluginDir } = await subprocessFixture(t, {
    heartbeatData: { accepted: true, pluginSync: declaration },
    provider: 'cloud-x',
    identity: { nodeId: 'node-boot', agentToken: 'boot-token-abcdef0123456789' },
    nodeId: 'node-boot',
  });
  const outcome = await runAgentOnce(env);
  assert.equal(outcome.code, 1, '插件未安装时不得以任何降级形态启动');
  const lastLine = outcome.stderr.trimEnd().split('\n').filter(Boolean).pop();
  const failure = JSON.parse(lastLine);
  assert.equal(failure.status, 'ERROR');
  assert.equal(failure.error.code, 'INVALID_CONFIG');
  assert.match(failure.error.message, /AGENT_PROVIDER 只能是/);
  assert.equal(calls.heartbeats.length, 1, '引导阶段恰好一次心跳');
  assert.equal(calls.heartbeats[0].authorization, 'Bearer boot-token-abcdef0123456789');
  assert.equal(calls.heartbeats[0].body.nodeId, 'node-boot');
  assert.equal(calls.heartbeats[0].body.provider.type, 'cloud-x');
  assert.equal(calls.heartbeats[0].body.provider.status, '待授权');
  assert.ok(outcome.stderr.includes('声明插件安装未完成'), '引导日志必须如实报告安装未完成');
  assert.equal(calls.downloads.length, 1, '声明已驱动真实插件包下载');
  assert.equal(calls.downloads[0].url, '/api/agent/v1/plugins/node-boot/cloud-x/1.2.0/package');
  assert.equal(calls.downloads[0].authorization, 'Bearer boot-token-abcdef0123456789',
    '插件包下载必须携带节点身份');
  const installed = await readdir(pluginDir).catch(() => []);
  assert.deepEqual(installed, ['cloud-x'])
  assert.deepEqual(await readdir(path.join(pluginDir, 'cloud-x')), ['.write-lock.sqlite'],
    '失败安装不得残留版本、current.json 或可执行 payload；只允许固定锁元数据')
  assert.equal(outcome.stdout.includes('"status":"OK"'), false, '主循环未启动');
  assert.equal(calls.enrolls.length, 0);
  assert.equal(JSON.stringify(failure).includes('boot-token'), false, '令牌不得进入错误输出');
  assert.equal(outcome.stderr.includes('boot-token-abcdef0123456789'), false, '令牌不得进入任何日志');
  assert.equal(await readFile(path.join(f.config.stateDir, 'identity.json'), 'utf8')
    .then((text) => text.includes('boot-token-abcdef0123456789')), true, '持久身份保持原样');
});

test('控制面未返回插件声明时按原配置错误失败，不降级', async (t) => {
  const { calls, env } = await subprocessFixture(t, {
    heartbeatData: { accepted: true },
    provider: 'cloud-y',
    identity: { nodeId: 'node-nodecl', agentToken: 'boot-token-abcdef0123456789' },
    nodeId: 'node-nodecl',
  });
  const outcome = await runAgentOnce(env);
  assert.equal(outcome.code, 1);
  const failure = JSON.parse(outcome.stderr.trimEnd().split('\n').filter(Boolean).pop());
  assert.equal(failure.error.code, 'INVALID_CONFIG');
  assert.match(failure.error.message, /AGENT_PROVIDER 只能是/);
  assert.equal(calls.heartbeats.length, 1);
  assert.equal(calls.enrolls.length, 0, '已有同节点持久身份不得重复注册');
  assert.equal(calls.downloads.length, 0);
});

test('未注册且无一次性注册令牌的节点不能引导插件声明，按原配置错误失败', async (t) => {
  const { calls, env } = await subprocessFixture(t, {
    heartbeatData: { accepted: true, pluginSync: { generation: GENERATION, items: [] } },
    provider: 'cloud-z',
    identity: null,
    nodeId: 'node-fresh',
    omitEnrollmentToken: true,
  });
  const outcome = await runAgentOnce(env);
  assert.equal(outcome.code, 1);
  const failure = JSON.parse(outcome.stderr.trimEnd().split('\n').filter(Boolean).pop());
  assert.equal(failure.error.code, 'INVALID_CONFIG');
  assert.match(failure.error.message, /AGENT_PROVIDER 只能是/);
  assert.ok(outcome.stderr.includes('无法获取插件声明'), '缺少注册令牌时必须如实报告引导不可用');
  assert.equal(calls.enrolls.length, 0, '无注册令牌不得发起注册');
  assert.equal(calls.heartbeats.length, 0, '无持久身份不得发起心跳');
  assert.equal(calls.downloads.length, 0);
});

test('基础配置无效时引导在注册前失败，不消耗一次性注册令牌', async (t) => {
  const fixture = await subprocessFixture(t, {
    heartbeatData: { accepted: true, pluginSync: { generation: GENERATION, items: [] } },
    provider: 'cloud-x',
    identity: null,
    nodeId: 'node-badcfg',
  });
  // 刻意破坏一个 Provider 之外的必需配置：无效的主密钥必须按真实原因失败，
  // 且绝不发起注册或心跳（一次性令牌不被消耗）。
  const env = { ...fixture.env, BACKUP_MASTER_KEY: 'not-valid-base64!!' };
  const outcome = await runAgentOnce(env);
  assert.equal(outcome.code, 1);
  const failure = JSON.parse(outcome.stderr.trimEnd().split('\n').filter(Boolean).pop());
  // 探测校验如实报告主密钥错误（INVALID_MASTER_KEY），而非 Provider 白名单错误。
  assert.equal(failure.error.code, 'INVALID_MASTER_KEY');
  assert.doesNotMatch(failure.error.message, /AGENT_PROVIDER 只能是/, '必须报告真实失效字段而非 Provider 白名单');
  assert.match(failure.error.message, /BACKUP_MASTER_KEY|主密钥/);
  assert.ok(outcome.stderr.includes('基础配置校验未通过'), '引导日志必须记录探测校验失败');
  assert.equal(fixture.calls.enrolls.length, 0, '无效配置不得消耗一次性注册令牌');
  assert.equal(fixture.calls.heartbeats.length, 0);
  assert.equal(fixture.calls.downloads.length, 0);
});

test('local-fs 测试节点正常启动并完成一次周期，不触发引导', async (t) => {
  const { calls, env } = await subprocessFixture(t, {
    heartbeatData: {},
    provider: null,
    identity: null,
    nodeId: 'node-once',
  });
  const outcome = await runAgentOnce(env);
  assert.equal(outcome.code, 0);
  const output = JSON.parse(outcome.stdout.trim());
  assert.equal(output.status, 'OK');
  assert.equal(output.online, true);
  assert.equal(calls.enrolls.length, 1);
  assert.equal(calls.heartbeats.length, 1);
  assert.equal(calls.downloads.length, 0);
});

test('首次注册引导：一次性令牌换取持久身份后完成插件安装与完整启动闭环', async (t) => {
  const pkg = buildPluginPackage();
  const declaration = { generation: GENERATION, items: [pkg.declarationItem] };
  const { f, calls, env, pluginDir } = await subprocessFixture(t, {
    heartbeatData: { accepted: true, pluginSync: declaration },
    provider: 'cloud-x',
    identity: null,
    nodeId: 'node-closure',
    agentToken: 'closure-agent-token-0123456789abcdef',
    packageZip: pkg.zip,
    pluginEnv: true,
  });
  const outcome = await runAgentOnce(env);
  assert.equal(outcome.code, 0, '注册、安装与主循环必须全部走通');
  const output = JSON.parse(outcome.stdout.trim());
  assert.equal(output.status, 'OK');
  assert.equal(output.online, true);
  // 注册恰好一次：令牌经 stdin POST 体提交，响应凭据持久化为节点身份。
  assert.equal(calls.enrolls.length, 1);
  assert.equal(calls.enrolls[0].nodeId, 'node-closure');
  assert.equal(calls.enrolls[0].token, 'subprocess-enrollment-token-123456');
  assert.match(calls.enrolls[0].nonce, /^[a-f0-9]{64}$/, '防重放 nonce 必须是持久化摘要');
  const identityFile = JSON.parse(await readFile(path.join(f.config.stateDir, 'identity.json'), 'utf8'));
  assert.equal(identityFile.nodeId, 'node-closure');
  assert.equal(identityFile.agentToken, 'closure-agent-token-0123456789abcdef');
  // 引导心跳 + 主循环心跳都使用注册得到的新凭据。
  assert.equal(calls.heartbeats.length, 2);
  assert.ok(calls.heartbeats.every((beat) => beat.authorization === 'Bearer closure-agent-token-0123456789abcdef'));
  // 插件按节点绑定端点下载，凭据与心跳一致。
  assert.equal(calls.downloads.length, 1);
  assert.equal(calls.downloads[0].url, '/api/agent/v1/plugins/node-closure/cloud-x/1.0.0/package');
  assert.equal(calls.downloads[0].authorization, 'Bearer closure-agent-token-0123456789abcdef');
  // 真实安装落盘：版本目录与指针都在，且主循环重试配置后按声明插件运行。
  const entryFile = path.join(pluginDir, 'cloud-x', '1.0.0', 'agent', 'index.js');
  const entryStat = await readFile(entryFile, 'utf8');
  assert.match(entryStat, /registerL2Plugin/);
  const pointer = JSON.parse(await readFile(path.join(pluginDir, 'cloud-x', 'current.json'), 'utf8'));
  assert.equal(pointer.id, 'cloud-x');
  assert.equal(pointer.version, '1.0.0');
  const health = JSON.parse(await readFile(path.join(f.config.stateDir, 'health.json'), 'utf8'));
  assert.equal(health.status, 'OK');
  assert.equal(health.pluginSync.state, '同步完成');
  assert.equal(health.pluginSync.ok, true);
  // 令牌不得进入任何输出。
  assert.equal(outcome.stdout.includes('subprocess-enrollment-token'), false);
  assert.equal(outcome.stderr.includes('subprocess-enrollment-token'), false);
  assert.equal(outcome.stderr.includes('closure-agent-token'), false);
});

test('注册响应丢失后重启复用同一防重放 nonce 完成注册', async (t) => {
  const { calls, env, f } = await subprocessFixture(t, {
    heartbeatData: {
      accepted: true,
      pluginSync: {
        generation: GENERATION,
        items: [{ id: 'cloud-x', version: '1.2.0', manifestSha256: 'b'.repeat(64), enabled: true, runtimeEnabled: true, distributable: true, signatureStatus: 'LOCAL_UNSIGNED' }],
      },
    },
    provider: 'cloud-x',
    identity: null,
    nodeId: 'node-nonce',
    agentToken: 'nonce-retry-agent-token-0123456789',
    dropFirstEnrollResponse: true,
  });
  const first = await runAgentOnce(env);
  assert.equal(first.code, 1, '响应丢失时按原配置错误退出，不降级');
  assert.ok(first.stderr.includes('节点注册未完成'), '注册失败必须如实记录');
  assert.equal(JSON.parse(await readFile(path.join(f.config.stateDir, 'identity.json'), 'utf8')
    .then((identity) => identity.agentToken, () => null)), null, '响应丢失时不得写入身份');
  const second = await runAgentOnce(env);
  assert.equal(second.code, 1, '插件包 404 时最终仍按原配置错误退出');
  assert.ok(second.stderr.includes('声明插件安装未完成'), '第二次运行已完成注册并进入安装阶段');
  assert.equal(calls.enrolls.length, 2);
  assert.equal(calls.droppedEnrolls, 1);
  assert.ok(calls.enrolls[0].nonce, '第一次注册必须携带 nonce');
  assert.equal(calls.enrolls[1].nonce, calls.enrolls[0].nonce,
    '进程重启后的注册必须复用已持久化的同一 nonce（防重放协议）');
  assert.equal(calls.enrolls[1].token, 'subprocess-enrollment-token-123456');
  const identity = JSON.parse(await readFile(path.join(f.config.stateDir, 'identity.json'), 'utf8'));
  assert.equal(identity.nodeId, 'node-nonce');
  assert.equal(identity.agentToken, 'nonce-retry-agent-token-0123456789');
  assert.equal(calls.heartbeats.length, 1, '仅第二次运行完成心跳');
  assert.equal(calls.heartbeats[0].authorization, 'Bearer nonce-retry-agent-token-0123456789');
  assert.equal(calls.downloads.length, 1);
  // 令牌不得进入任何输出。
  assert.equal(first.stderr.includes('subprocess-enrollment-token'), false);
  assert.equal(second.stderr.includes('subprocess-enrollment-token'), false);
});

test('持久身份属于其他节点时不复用：用本节点令牌重新注册', async (t) => {
  const { calls, env, f } = await subprocessFixture(t, {
    heartbeatData: {
      accepted: true,
      pluginSync: {
        generation: GENERATION,
        items: [{ id: 'cloud-x', version: '1.2.0', manifestSha256: 'b'.repeat(64), enabled: true, runtimeEnabled: true, distributable: true, signatureStatus: 'LOCAL_UNSIGNED' }],
      },
    },
    provider: 'cloud-x',
    identity: { nodeId: 'other-node', agentToken: 'stale-identity-token-abcdef0123456789' },
    nodeId: 'node-boot',
    agentToken: 'rebound-agent-token-0123456789abcdef',
  });
  const outcome = await runAgentOnce(env);
  assert.equal(outcome.code, 1, '插件包 404 时按原配置错误退出');
  assert.equal(calls.enrolls.length, 1, '身份不匹配必须重新注册');
  assert.equal(calls.enrolls[0].nodeId, 'node-boot', '注册必须携带配置节点的 ID');
  assert.equal(calls.enrolls[0].token, 'subprocess-enrollment-token-123456');
  assert.ok(!calls.bearers.includes('Bearer stale-identity-token-abcdef0123456789'),
    '其他节点的旧凭据不得出现在任何请求中');
  assert.equal(calls.heartbeats.length, 1);
  assert.equal(calls.heartbeats[0].authorization, 'Bearer rebound-agent-token-0123456789abcdef');
  const identity = JSON.parse(await readFile(path.join(f.config.stateDir, 'identity.json'), 'utf8'));
  assert.equal(identity.nodeId, 'node-boot');
  assert.equal(identity.agentToken, 'rebound-agent-token-0123456789abcdef',
    '旧身份必须被新注册身份覆盖');
  assert.equal(outcome.stderr.includes('stale-identity-token'), false, '旧凭据不得进入日志');
});

test('声明 core 兼容范围的插件在引导安装时使用真实核心版本校验', async (t) => {
  // manifest 声明 compatibility.core：共享校验器在 coreVersion 缺失时对
  // 该包 fail closed（PLUGIN_CORE_VERSION_UNKNOWN）。本测试端到端通过即证明
  // 引导路径把真实的 agent 包版本传给了同步模块。
  const pkg = buildPluginPackage({ compatibility: { core: '>=0.2.0' } });
  const declaration = { generation: GENERATION, items: [pkg.declarationItem] };
  const { calls, env, pluginDir } = await subprocessFixture(t, {
    heartbeatData: { accepted: true, pluginSync: declaration },
    provider: 'cloud-x',
    identity: null,
    nodeId: 'node-compat',
    agentToken: 'compat-agent-token-0123456789abcdef',
    packageZip: pkg.zip,
    pluginEnv: true,
  });
  const outcome = await runAgentOnce(env);
  assert.equal(outcome.code, 0, '兼容范围匹配真实核心版本时必须完成完整闭环');
  assert.equal(outcome.stderr.includes('PLUGIN_CORE_VERSION_UNKNOWN'), false, '核心版本未知属于接线缺陷');
  assert.equal(outcome.stderr.includes('核心版本'), false);
  const output = JSON.parse(outcome.stdout.trim());
  assert.equal(output.status, 'OK');
  assert.equal(calls.enrolls.length, 1);
  assert.equal(calls.downloads.length, 1);
  const pointer = JSON.parse(await readFile(path.join(pluginDir, 'cloud-x', 'current.json'), 'utf8'));
  assert.equal(pointer.version, '1.0.0');
});
