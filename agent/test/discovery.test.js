import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { setTimeout as delay } from 'node:timers/promises';
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { BackupAgent } from '../src/agent.js';
import { StateStore } from '../src/state.js';
import { LocalFsProvider } from '../src/local-fs.js';
import { sourceFingerprint } from '../src/backup.js';
import { AgentError } from '../src/errors.js';

function quietWatch() {
  return { on() { return this; }, close() {} };
}

async function waitFor(predicate, timeoutMs = 4000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await delay(20);
  }
  throw new Error('等待自动发现超时');
}

async function fixture(t, { watchImpl, stableWindowMs = 40, validUntilMs = 60 * 60 * 1000, watchReconcileMs = 60_000 } = {}) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-discovery-'));
  const sourceRoot = path.join(base, 'source');
  const repositoryRoot = path.join(base, 'repository');
  const stateDir = path.join(base, 'state');
  const restoreRoot = path.join(base, 'restore');
  await mkdir(sourceRoot, { recursive: true });
  await writeFile(path.join(sourceRoot, 'existing.txt'), 'existing');
  const state = await new StateStore(stateDir).init();
  const task = {
    taskId: 'task-watch', configVersion: 1, enabled: true,
    sourcePaths: [sourceRoot], subdirectory: 'authorized-target',
    filters: {
      include: ['**/*.txt'], exclude: ['**/*.part'], stableWindowMs,
      watchEnabled: true, watchDebounceMs: 1000,
    },
  };
  await state.applyConfig({
    configVersion: 1,
    validUntil: new Date(Date.now() + validUntilMs).toISOString(),
    tasks: [task],
  });
  const registrations = [];
  const acks = [];
  const control = {
    registerOfflineRun: async (payload) => { registrations.push(payload); return { duplicate: false }; },
    ackCommand: async (id, payload) => { acks.push({ id, payload }); return {}; },
  };
  const provider = await LocalFsProvider.open(repositoryRoot);
  const agent = new BackupAgent({
    config: {
      stateDir, nodeId: 'node-watch', sourceRoots: [sourceRoot], repositoryRoot, restoreRoot,
      masterKey: `base64:${Buffer.alloc(32, 31).toString('base64')}`,
      maxBackupFiles: 100, maxBackupBytes: 1024 * 1024, offlineLeaseHours: 72,
      watchReconcileMs, healthFile: path.join(stateDir, 'health.json'),
    },
    stateStore: state, controlClient: control, provider, watchImpl,
  });
  t.after(async () => {
    agent.stopDiscovery();
    await agent.drainDiscovery();
    await rm(base, { recursive: true, force: true });
  });
  return { base, sourceRoot, repositoryRoot, stateDir, restoreRoot, state, task, agent, control, registrations, acks };
}

test('真实 fs.watch 发现新文件与修改文件，重复事件不重复生成版本', async (t) => {
  const f = await fixture(t, { stableWindowMs: 120 });
  const initial = await f.agent.reconcileAutomaticDiscovery({ online: true });
  assert.deepEqual(initial, [{ taskId: 'task-watch', mode: 'watch', fallbackReason: null }]);
  assert.equal(Object.keys(f.state.snapshot().commands).length, 0, '初始基线不备份既有文件');

  await writeFile(path.join(f.sourceRoot, 'new.txt'), 'first stable payload');
  await delay(70);
  assert.equal(Object.keys(f.state.snapshot().commands).length, 0, '稳定窗口内不得创建 run');
  await waitFor(() => Object.values(f.state.snapshot().commands)[0]?.state === 'SUCCEEDED').catch((error) => {
    const watcher = f.agent.discoveryWatchers.get('task-watch');
    throw new Error(`${error.message}: ${JSON.stringify({ eventCount: watcher?.eventCount, handles: watcher?.handles.length, listeners: watcher?.handles.map((handle) => handle.listenerCount('event')), lastError: watcher?.lastError, lastScanAt: watcher?.lastScanAt, baseline: f.state.getDiscoveryBaseline('task-watch') })}`);
  });
  const [command] = Object.values(f.state.snapshot().commands);
  assert.equal(command.state, 'SUCCEEDED', JSON.stringify(command.result));
  assert.equal(command.result.fileCount, 2);
  assert.match(command.runId, /^scheduled-task-watch-/);
  assert.equal(command.payload.occurrenceKey.startsWith('scheduled:'), true);
  assert.equal(f.registrations.length, 1, '在线时先复用离线登记通道');
  assert.equal(f.registrations[0].runId, command.runId);
  assert.equal(f.registrations[0].payload.subdirectory, 'authorized-target');
  const versions = await readdir(path.join(command.result.repositoryRoot, 'versions'));
  assert.deepEqual(versions, [command.runId]);

  await Promise.all([
    f.agent.requestDiscovery('task-watch', 'watch'),
    f.agent.requestDiscovery('task-watch', 'watch'),
    f.agent.requestDiscovery('task-watch', 'reconcile'),
  ]);
  await delay(100);
  assert.equal(Object.keys(f.state.snapshot().commands).length, 1, '重复事件/对账不得重复 run');
  assert.equal(f.registrations.length, 1);

  await writeFile(path.join(f.sourceRoot, 'new.txt'), 'modified payload creates exactly one later version');
  await waitFor(() => {
    const commands = Object.values(f.state.snapshot().commands);
    return commands.length === 2 && commands.every((item) => item.state === 'SUCCEEDED');
  });
  assert.equal(f.registrations.length, 2, '真实内容修改生成一个新登记');
  const modified = Object.values(f.state.snapshot().commands).find((item) => item.id !== command.id);
  assert.notEqual(modified.runId, command.runId);

  f.agent.stopDiscovery();
  await f.agent.drainDiscovery();
  const restartedState = await new StateStore(f.stateDir).init();
  const restarted = new BackupAgent({
    config: f.agent.config, stateStore: restartedState, controlClient: f.control, provider: f.provider,
  });
  await restarted.reconcileAutomaticDiscovery({ online: true });
  assert.equal(Object.keys(restartedState.snapshot().commands).length, 2, '重启沿用持久指纹基线，不重复两个既有版本');
  assert.equal(f.registrations.length, 2);
  restarted.stopDiscovery();
  await restarted.drainDiscovery();
});

test('watch 不可用时明示 polling 降级，定期全量对账仍发现新文件', async (t) => {
  t.mock.method(console, 'warn', () => {});
  const unavailable = new AgentError('ERR_FEATURE_UNAVAILABLE_ON_PLATFORM', 'injected watch unavailable');
  const f = await fixture(t, {
    watchImpl: () => { throw unavailable; },
    stableWindowMs: 0,
    watchReconcileMs: 30,
  });
  const [status] = await f.agent.reconcileAutomaticDiscovery({ online: true });
  assert.equal(status.mode, 'polling');
  assert.match(status.fallbackReason, /injected watch unavailable/);
  await writeFile(path.join(f.sourceRoot, 'periodic.txt'), 'found without a watch event');
  await waitFor(() => Object.values(f.state.snapshot().commands)[0]?.state === 'SUCCEEDED');
  const [command] = Object.values(f.state.snapshot().commands);
  assert.equal(command.payload.discovery.reason, 'reconcile', '必须来自真实周期对账而非伪造 watch 事件');
  assert.equal(command.result.fileCount, 2);
  await f.agent.writeHealth('DEGRADED');
  const health = JSON.parse(await readFile(path.join(f.stateDir, 'health.json'), 'utf8'));
  assert.equal(health.discovery[0].mode, 'polling');
  assert.match(health.discovery[0].fallbackReason, /watch unavailable/);
});

test('在线登记连接失败时在有效租约内离线执行并保留补报事件', async (t) => {
  const f = await fixture(t, { stableWindowMs: 0 });
  f.control.registerOfflineRun = async () => { throw new AgentError('CONTROL_UNREACHABLE', 'injected registration disconnect'); };
  await f.agent.reconcileAutomaticDiscovery({ online: true });
  await writeFile(path.join(f.sourceRoot, 'offline-watch.txt'), 'durable offline result');
  const result = await f.agent.requestDiscovery('task-watch', 'watch');
  assert.equal(result.scheduled, 1);
  assert.equal(result.mode, 'offline');
  assert.equal(f.agent.controlOnline, false);
  assert.equal(f.state.getCommand(result.commandId).state, 'SUCCEEDED');
  assert.deepEqual(f.state.snapshot().outbox.filter(event => event.type !== 'PROGRESS').map(event => event.type), ['STARTED', 'SUCCEEDED']);
  assert.equal(f.state.snapshot().outbox.filter(event => event.type === 'PROGRESS').length, 3);
});

test('租约失效或中心拒绝坐标时不创建自动备份', async (t) => {
  const expired = await fixture(t, { stableWindowMs: 0, validUntilMs: -1000, watchImpl: quietWatch });
  await expired.agent.reconcileAutomaticDiscovery({ online: false });
  await writeFile(path.join(expired.sourceRoot, 'blocked.txt'), 'must not run');
  const skipped = await expired.agent.requestDiscovery('task-watch', 'reconcile');
  assert.deepEqual(skipped.skipped, ['OFFLINE_CONFIG_EXPIRED']);
  assert.equal(Object.keys(expired.state.snapshot().commands).length, 0);

  const rejected = await fixture(t, { stableWindowMs: 0, watchImpl: quietWatch });
  rejected.control.registerOfflineRun = async () => { throw new AgentError('OFFLINE_COORDINATE_MISMATCH', 'rejected'); };
  await rejected.agent.reconcileAutomaticDiscovery({ online: true });
  await writeFile(path.join(rejected.sourceRoot, 'blocked.txt'), 'must not run');
  await assert.rejects(rejected.agent.requestDiscovery('task-watch', 'watch'), { code: 'OFFLINE_COORDINATE_MISMATCH' });
  const rejectedCommands = Object.values(rejected.state.snapshot().commands);
  assert.equal(rejectedCommands.length, 1);
  assert.equal(rejectedCommands[0].state, 'FAILED');
  assert.deepEqual(await readdir(path.join(rejected.repositoryRoot, 'versions')), []);
});

test('瞬时备份失败不推进基线，修复后同指纹会重试', async (t) => {
  const f = await fixture(t, { stableWindowMs: 0, watchImpl: quietWatch });
  await f.agent.reconcileAutomaticDiscovery({ online: true });
  f.agent.config.masterKey = 'invalid-master-key';
  await writeFile(path.join(f.sourceRoot, 'retry.txt'), 'retry after fixing key');
  await f.agent.requestDiscovery('task-watch', 'watch');
  const failed = Object.values(f.state.snapshot().commands).find((command) => command.state === 'FAILED');
  assert.ok(failed, '第一次无效密钥应留下失败命令');
  assert.equal(failed.result.fileCount, undefined);

  f.agent.config.masterKey = `base64:${Buffer.alloc(32, 31).toString('base64')}`;
  const retry = await f.agent.requestDiscovery('task-watch', 'reconcile');
  assert.equal(retry.scheduled, 1);
  const succeeded = f.state.getCommand(retry.commandId);
  assert.equal(succeeded.state, 'SUCCEEDED');
  assert.notEqual(succeeded.runId, failed.runId);
  assert.equal(f.registrations.length, 2, '失败与修复后的重试是两个不同代次，不会漏掉');
});

test('登记成功后的崩溃复用同一 occurrence，不重复登记', async (t) => {
  const f = await fixture(t, { stableWindowMs: 0, watchImpl: quietWatch });
  await f.agent.reconcileAutomaticDiscovery({ online: true });
  const original = f.agent.processCommand;
  let crash = true;
  f.agent.processCommand = async (...args) => {
    if (crash) {
      crash = false;
      throw new AgentError('CONTROL_UNREACHABLE', 'simulated crash after registration');
    }
    return original.apply(f.agent, args);
  };
  await writeFile(path.join(f.sourceRoot, 'crash-intent.txt'), 'persisted occurrence');
  await assert.rejects(f.agent.requestDiscovery('task-watch', 'watch'), { code: 'CONTROL_UNREACHABLE' });
  const [pending] = Object.values(f.state.snapshot().commands);
  assert.equal(pending.state, 'RECEIVED');
  assert.equal(f.registrations.length, 1);

  f.agent.processCommand = original;
  const resumed = await f.agent.resumeStoredCommands();
  assert.equal(resumed.resumed, 1);
  const finished = f.state.getCommand(pending.id);
  assert.equal(finished.state, 'SUCCEEDED');
  assert.equal(finished.runId, f.registrations[0].runId);
  const again = await f.agent.reconcileDiscoveredTask('task-watch', 'restart');
  assert.equal(again.unchanged, true);
  assert.equal(f.registrations.length, 1, '重启后不得换 occurrence 再登记');
});

test('登记等待期间配置或租约变化时禁止执行旧配置', async (t) => {
  const f = await fixture(t, { stableWindowMs: 0, watchImpl: quietWatch });
  await f.agent.reconcileAutomaticDiscovery({ online: true });
  f.control.registerOfflineRun = async () => {
    await f.state.applyConfig({
      configVersion: 2,
      validUntil: new Date(Date.now() - 1000).toISOString(),
      tasks: [{ ...f.task, enabled: false, configVersion: 2 }],
    });
    throw new AgentError('CONTROL_UNREACHABLE', 'disconnect after config changed');
  };
  await writeFile(path.join(f.sourceRoot, 'stale.txt'), 'must not execute stale config');
  const result = await f.agent.requestDiscovery('task-watch', 'watch');
  assert.equal(result.scheduled, 0);
  assert.ok(result.skipped.length > 0);
  const [command] = Object.values(f.state.snapshot().commands);
  assert.equal(command.state, 'FAILED');
  assert.deepEqual(await readdir(path.join(f.repositoryRoot, 'versions')), []);
});

test('崩溃后过期或禁用的 RECEIVED intent 不得恢复执行', async (t) => {
  const f = await fixture(t, { stableWindowMs: 0, watchImpl: quietWatch });
  await f.agent.reconcileAutomaticDiscovery({ online: true });
  const original = f.agent.processCommand;
  f.agent.processCommand = async () => { throw new AgentError('CONTROL_UNREACHABLE', 'crash before execute'); };
  await writeFile(path.join(f.sourceRoot, 'expired-intent.txt'), 'must stay blocked');
  await assert.rejects(f.agent.requestDiscovery('task-watch', 'watch'), { code: 'CONTROL_UNREACHABLE' });
  const [pending] = Object.values(f.state.snapshot().commands);
  assert.equal(pending.state, 'RECEIVED');
  await f.state.applyConfig({
    configVersion: 2,
    validUntil: new Date(Date.now() - 1000).toISOString(),
    tasks: [{ ...f.task, enabled: false, configVersion: 2 }],
  });
  f.agent.processCommand = original;
  const resumed = await f.agent.resumeStoredCommands();
  assert.equal(resumed.resumed, 0);
  assert.ok(resumed.skipped.length > 0);
  assert.equal(f.state.getCommand(pending.id).state, 'FAILED');
  assert.deepEqual(await readdir(path.join(f.repositoryRoot, 'versions')), []);
});

test('空目录变化进入指纹并触发自动备份', async (t) => {
  const before = [{ type: 'directory', path: 'source', mode: 0o755, mtimeMs: 1 }];
  const after = [...before, { type: 'directory', path: 'source/empty', mode: 0o755, mtimeMs: 2 }];
  assert.notEqual(sourceFingerprint(before), sourceFingerprint(after));

  const f = await fixture(t, { stableWindowMs: 0, watchImpl: quietWatch });
  await f.agent.reconcileAutomaticDiscovery({ online: true });
  await mkdir(path.join(f.sourceRoot, 'new-empty-directory'));
  const result = await f.agent.requestDiscovery('task-watch', 'watch');
  assert.equal(result.scheduled, 1);
  assert.equal(f.state.getCommand(result.commandId).state, 'SUCCEEDED');
});
