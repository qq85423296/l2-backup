import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { createHash, randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { DatabaseSync } from 'node:sqlite';
import { BackupAgent } from '../src/agent.js';
import { StateStore } from '../src/state.js';
import { AgentError } from '../src/errors.js';
import { loadAgentConfig } from '../src/config.js';
import { directBackup, objectsEvidenceDigest } from '../src/backup.js';
import { LocalFsProvider } from '../src/local-fs.js';
import { encryptionContext, wrapDataKey } from '../src/crypto.js';
import { CloudDrivePluginRegistry } from '../src/plugins/registry.js';

async function agentFixture(t) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-agent-test-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const sourceRoot = path.join(base, 'source');
  await mkdir(sourceRoot, { recursive: true });
  await writeFile(path.join(sourceRoot, 'data.txt'), 'persistent backup payload');
  const config = {
    controlUrl: 'http://control.invalid',
    nodeId: 'node-1',
    enrollmentToken: 'one-time-token',
    stateDir: path.join(base, 'state'),
    sourceRoots: [sourceRoot],
    repositoryRoot: path.join(base, 'repository'),
    restoreRoot: path.join(base, 'restore'),
    masterKey: Buffer.alloc(32, 9),
    agentVersion: '0.1.0',
    requestTimeoutMs: 1000,
    pollIntervalMs: 100,
  };
  const task = { taskId: 'task-1', sourcePaths: [path.join(sourceRoot, 'data.txt')] };
  return { base, sourceRoot, config, task };
}

function fakeControl(fixture, { failEvents = false, command = null, onEnroll } = {}) {
  const calls = { heartbeats: [], configAcks: [], commandAcks: [], eventBatches: [], enrolls: 0 };
  return {
    calls,
    async enroll() {
      calls.enrolls += 1;
      onEnroll?.();
      return { agentToken: 'persistent-agent-token', node: { id: 'node-1', name: 'test' }, configVersion: 1 };
    },
    async heartbeat(payload) { calls.heartbeats.push(payload); return {}; },
    async pullConfig() { return { configVersion: 1, tasks: [fixture.task] }; },
    async ackConfig(payload) { calls.configAcks.push(payload); return {}; },
    async pullCommands() { return { commands: command ? [command] : [] }; },
    async ackCommand(id, payload) { calls.commandAcks.push({ id, ...payload }); return {}; },
    async sendEvents(nodeId, batchId, events) {
      calls.eventBatches.push({ nodeId, batchId, events });
      if (failEvents) throw new AgentError('CONTROL_UNREACHABLE', 'injected disconnect', { retryable: true });
      return { results: events.map(({ runId, sequence }) => ({ runId, sequence, status: 'ACCEPTED' })) };
    },
  };
}

test('StateStore 持久化凭据、配置、命令和 Outbox，重启后仅删除已确认事件', async (t) => {
  const f = await agentFixture(t);
  const store = new StateStore(f.config.stateDir);
  await store.init();
  await store.saveIdentity({ nodeId: 'node-1', agentToken: 'secret-token', protocolVersion: '1.0' });
  await store.applyConfig({ configVersion: 3, tasks: [f.task] });
  await store.receiveCommand({ id: 'command-1', type: 'BACKUP_RUN', payload: { runId: 'run-1' } });
  await store.beginCommand('command-1', 'run-1');
  await store.finishCommand('command-1', {
    succeeded: true,
    result: { versionId: 'run-1' },
    message: 'done',
    runId: 'run-1',
    eventPayload: { versionId: 'run-1', verification: '强核验' },
  });

  let database = new DatabaseSync(path.join(f.config.stateDir, 'local.db'));
  assert.equal(database.prepare('PRAGMA journal_mode').get().journal_mode, 'wal');
  assert.equal(database.prepare('PRAGMA synchronous').get().synchronous, 2);
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM inbox').get().count, 1);
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM outbox').get().count, 2);
  assert.equal(database.prepare('PRAGMA integrity_check').get().integrity_check, 'ok');
  database.close();

  let restarted = new StateStore(f.config.stateDir);
  await restarted.init();
  assert.equal(restarted.getIdentity().agentToken, 'secret-token');
  assert.equal(restarted.snapshot().appliedVersion, 3);
  assert.equal(restarted.getCommand('command-1').state, 'SUCCEEDED');
  assert.deepEqual(restarted.snapshot().outbox.map((event) => event.type), ['STARTED', 'SUCCEEDED']);
  await restarted.acknowledgeOutbox([restarted.snapshot().outbox[0].eventKey]);

  restarted = new StateStore(f.config.stateDir);
  await restarted.init();
  assert.deepEqual(restarted.snapshot().outbox.map((event) => event.type), ['SUCCEEDED']);
  database = new DatabaseSync(path.join(f.config.stateDir, 'local.db'));
  assert.deepEqual(database.prepare('SELECT event_key FROM outbox ORDER BY ordinal').all().map((row) => row.event_key), ['run-1:2']);
  database.close();
});

test('旧 state.json 只导入一次，之后 local.db 是唯一权威状态', async (t) => {
  const f = await agentFixture(t);
  await mkdir(f.config.stateDir, { recursive: true });
  const legacy = {
    ...{
      format: 'agent-state/1', configVersion: 7, appliedVersion: 7, config: { configVersion: 7, tasks: [f.task] },
      configReceivedAt: null, previousConfig: null, runs: {
        'run-legacy': { runId: 'run-legacy', sequence: 1, status: 'RUNNING', updatedAt: '2026-01-01T00:00:00.000Z' },
      }, discovery: {},
    },
    commands: {
      'command-legacy': {
        id: 'command-legacy', type: 'BACKUP_RUN', payload: { runId: 'run-legacy' }, state: 'RUNNING',
        runId: 'run-legacy', receivedAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z',
      },
    },
    outbox: [{
      eventKey: 'run-legacy:1', batchId: 'legacy-batch', runId: 'run-legacy', sequence: 1, type: 'STARTED',
      occurredAt: '2026-01-01T00:00:00.000Z', payload: { commandId: 'command-legacy' },
    }],
  };
  await writeFile(path.join(f.config.stateDir, 'state.json'), JSON.stringify(legacy), { mode: 0o600 });
  const migrated = await new StateStore(f.config.stateDir).init();
  assert.equal(migrated.snapshot().appliedVersion, 7);
  assert.equal(migrated.getCommand('command-legacy').state, 'RUNNING');
  assert.equal(migrated.snapshot().outbox[0].eventKey, 'run-legacy:1');

  await writeFile(path.join(f.config.stateDir, 'state.json'), JSON.stringify({ ...legacy, configVersion: 0, appliedVersion: 0, commands: {}, outbox: [] }));
  const restarted = await new StateStore(f.config.stateDir).init();
  assert.equal(restarted.snapshot().appliedVersion, 7);
  assert.equal(restarted.getCommand('command-legacy').state, 'RUNNING');
  assert.equal(restarted.snapshot().outbox.length, 1);
  await writeFile(path.join(f.config.stateDir, 'state.json'), '{ corrupted legacy json');
  const withCorruptLegacy = await new StateStore(f.config.stateDir).init();
  assert.equal(withCorruptLegacy.snapshot().appliedVersion, 7);
  assert.equal(withCorruptLegacy.snapshot().outbox.length, 1);
  await withCorruptLegacy.finishCommand('command-legacy', {
    succeeded: true, result: { versionId: 'run-legacy' }, runId: 'run-legacy', eventPayload: {},
  });
  assert.deepEqual(withCorruptLegacy.snapshot().outbox.map((event) => [event.sequence, event.type]), [[1, 'STARTED'], [2, 'SUCCEEDED']]);
  await assert.rejects(withCorruptLegacy.mutate((draft) => {
    draft.appliedVersion = 99;
    draft.outbox[0].payload = { tampered: true };
  }), { code: 'EVENT_SEQUENCE_CONFLICT' });
  assert.equal(withCorruptLegacy.snapshot().appliedVersion, 7);
  const afterRollback = await new StateStore(f.config.stateDir).init();
  assert.equal(afterRollback.snapshot().appliedVersion, 7);
  assert.deepEqual(afterRollback.snapshot().outbox[0].payload, { commandId: 'command-legacy' });
});

test('Outbox 仅删除逐项确认事件，部分确认换批且相同剩余列表重试同批', async (t) => {
  const f = await agentFixture(t);
  const calls = [];
  const control = {
    async ackCommand() { return {}; },
    async sendEvents(nodeId, batchId, events) {
      calls.push({ nodeId, batchId, events });
      if (calls.length === 1) return { results: [
        { runId: 'run-a', sequence: 1, status: 'REJECTED', reason: 'DEFERRED' },
        { runId: 'run-a', sequence: 2, status: 'ACCEPTED' },
        { runId: 'run-b', sequence: 1, status: 'REJECTED', reason: 'DEFERRED' },
      ] };
      if (calls.length === 2) throw new AgentError('CONTROL_UNREACHABLE', 'injected response loss', { retryable: true });
      if (calls.length < 4) return { results: [] };
      return { results: events.map(({ runId, sequence }) => ({ runId, sequence, status: 'DUPLICATE' })) };
    },
  };
  const agent = new BackupAgent({ config: f.config, controlClient: control });
  await agent.state.init();
  await agent.state.receiveCommand({ id: 'command-a', type: 'BACKUP_RUN', payload: { runId: 'run-a' } });
  await agent.state.beginCommand('command-a', 'run-a');
  await agent.state.finishCommand('command-a', { succeeded: true, result: {}, runId: 'run-a', eventPayload: {} });
  await agent.state.receiveCommand({ id: 'command-b', type: 'BACKUP_RUN', payload: { runId: 'run-b' } });
  await agent.state.beginCommand('command-b', 'run-b');

  await agent.flushOutbox();
  assert.deepEqual(agent.state.snapshot().outbox.map((event) => event.eventKey), ['run-a:1', 'run-b:1']);
  await assert.rejects(agent.flushOutbox(), { code: 'CONTROL_UNREACHABLE' });
  await agent.flushOutbox();
  assert.equal(calls[0].events.length, 3);
  assert.deepEqual(calls[1].events.map((event) => `${event.runId}:${event.sequence}`), ['run-a:1', 'run-b:1']);
  assert.notEqual(calls[1].batchId, calls[0].batchId);
  assert.equal(calls[2].batchId, calls[1].batchId);
  assert.deepEqual(calls[2].events, calls[1].events);
  await agent.flushOutbox();
  assert.equal(agent.state.snapshot().outbox.length, 0);
});

test('缺少逐事件结果的 2xx 不得清空 Outbox', async (t) => {
  const f = await agentFixture(t);
  const control = {
    async ackCommand() { return {}; },
    async sendEvents() { return { code: 'OK' }; },
  };
  const agent = new BackupAgent({ config: f.config, controlClient: control });
  await agent.state.init();
  await agent.state.receiveCommand({ id: 'command-no-item-ack', type: 'BACKUP_RUN', payload: { runId: 'run-no-item-ack' } });
  await agent.state.beginCommand('command-no-item-ack', 'run-no-item-ack');
  await assert.rejects(agent.flushOutbox(), { code: 'INVALID_CONTROL_RESPONSE' });
  assert.deepEqual(agent.state.snapshot().outbox.map((event) => event.eventKey), ['run-no-item-ack:1']);
  const restarted = await new StateStore(f.config.stateDir).init();
  assert.deepEqual(restarted.snapshot().outbox.map((event) => event.eventKey), ['run-no-item-ack:1']);
});

test('SQLite 事务提交后真实 SIGKILL，重启保留命令终态与连续 Outbox', async (t) => {
  const f = await agentFixture(t);
  const child = spawn(process.execPath, [fileURLToPath(new URL('../fixtures/state-crash-child.mjs', import.meta.url)), f.config.stateDir], {
    env: { PATH: process.env.PATH }, stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  const exit = await new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('exit', (code, signal) => resolve({ code, signal }));
  });
  assert.equal(exit.signal, 'SIGKILL', stderr);
  const restarted = await new StateStore(f.config.stateDir).init();
  assert.equal(restarted.getCommand('command-crash').state, 'SUCCEEDED');
  assert.equal(restarted.snapshot().runs['run-crash'].sequence, 2);
  assert.deepEqual(restarted.snapshot().outbox.map((event) => [event.sequence, event.type]), [[1, 'STARTED'], [2, 'SUCCEEDED']]);
  const database = new DatabaseSync(path.join(f.config.stateDir, 'local.db'));
  assert.equal(database.prepare('PRAGMA integrity_check').get().integrity_check, 'ok');
  database.close();
});

test('Agent 真实 SIGKILL 后的同 PID 锁可按启动纪元回收，活跃同进程锁仍互斥', async (t) => {
  const f = await agentFixture(t);
  const child = spawn(process.execPath, [fileURLToPath(new URL('../fixtures/lock-crash-child.mjs', import.meta.url)), f.config.stateDir], {
    env: { PATH: process.env.PATH },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  const exit = await new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('exit', (code, signal) => resolve({ code, signal }));
  });
  assert.equal(exit.signal, 'SIGKILL', `锁子进程必须死于 SIGKILL: ${stderr}`);
  const lockFile = path.join(f.config.stateDir, 'agent.lock');
  const previous = JSON.parse(await readFile(lockFile, 'utf8'));
  assert.equal(previous.pid, child.pid);
  assert.ok(previous.token);
  // Reproduce the dangerous case: the stale PID is now a live, different process.
  previous.pid = process.pid;
  await writeFile(lockFile, JSON.stringify(previous), { mode: 0o600 });
  const restarted = new StateStore(f.config.stateDir);
  await restarted.init();
  await restarted.acquireLock();
  const current = JSON.parse(await readFile(lockFile, 'utf8'));
  assert.notEqual(current.token, previous.token);
  assert.equal(current.pid, process.pid);
  if (process.platform === 'linux') assert.ok(current.processStart);
  const contender = new StateStore(f.config.stateDir);
  await contender.init();
  await assert.rejects(contender.acquireLock(), { code: 'ALREADY_RUNNING' });
  await restarted.releaseLock();
  await contender.acquireLock();
  await contender.releaseLock();
});

test('20轮16个真实进程以屏障同时回收 stale 锁，每轮只能有一个持锁者', async (t) => {
  const f = await agentFixture(t);
  await new StateStore(f.config.stateDir).init();
  const fixture = fileURLToPath(new URL('../fixtures/lock-contender-child.mjs', import.meta.url));
  const lockFile = path.join(f.config.stateDir, 'agent.lock');
  const contendersPerRound = 16;
  for (let round = 0; round < 20; round += 1) {
    const barrier = path.join(f.base, `lock-barrier-${round}`);
    await mkdir(barrier);
    const children = Array.from({ length: contendersPerRound }, (_, index) => {
      const child = spawn(process.execPath, [fixture, f.config.stateDir, barrier, String(index)], {
        env: { PATH: process.env.PATH }, stdio: ['ignore', 'ignore', 'pipe'],
      });
      const record = { child, stderr: '', exited: null };
      child.stderr.on('data', (chunk) => { record.stderr += chunk; });
      record.exited = new Promise((resolve, reject) => {
        child.on('error', reject);
        child.on('exit', (code, signal) => resolve({ code, signal }));
      });
      return record;
    });
    const waitForFiles = async (prefix) => {
      const deadline = Date.now() + 15000;
      while (Date.now() < deadline) {
        const files = await readdir(barrier);
        if (files.filter((name) => name.startsWith(prefix)).length === contendersPerRound) return;
        await delay(10);
      }
      throw new Error(`第 ${round + 1} 轮屏障 ${prefix} 超时`);
    };
    let barrierError;
    try {
      await waitForFiles('ready-');
      await writeFile(lockFile, JSON.stringify({
        pid: process.pid, token: `stale-${round}`, processStart: 'stale', bootId: 'stale', createdAt: new Date().toISOString(),
      }));
      await writeFile(path.join(barrier, 'go'), 'go\n');
      // Every winner waits for release. Reaching 16 statuses therefore proves
      // that multiple ACQUIRED records would represent overlapping owners.
      await waitForFiles('status-');
    } catch (error) {
      barrierError = error;
    } finally {
      await writeFile(path.join(barrier, 'go'), 'go\n').catch(() => {});
      await writeFile(path.join(barrier, 'release'), 'release\n').catch(() => {});
    }
    const exits = await Promise.all(children.map(({ exited }) => exited));
    if (barrierError) {
      for (const { child } of children) if (child.exitCode === null) child.kill('SIGKILL');
      throw barrierError;
    }
    assert.ok(exits.every(({ code }) => code === 0 || code === 20), children.map(({ stderr }) => stderr).join('\n'));
    const statuses = await Promise.all((await readdir(barrier))
      .filter((name) => name.startsWith('status-'))
      .map((name) => readFile(path.join(barrier, name), 'utf8').then(JSON.parse)));
    assert.equal(statuses.filter(({ status }) => status === 'ACQUIRED').length, 1, `第 ${round + 1} 轮出现多个或零个真实持锁者`);
    assert.equal(statuses.filter(({ status }) => status === 'ALREADY_RUNNING').length, contendersPerRound - 1);
    assert.equal(statuses.filter(({ status }) => status === 'ERROR').length, 0);
  }
});

test('状态目录无法建立 SQLite/OS 互斥锁时失败关闭且保留诊断锁', async (t) => {
  const f = await agentFixture(t);
  const store = await new StateStore(f.config.stateDir).init();
  await mkdir(path.join(f.config.stateDir, 'agent.lock.sqlite'));
  const lockFile = path.join(f.config.stateDir, 'agent.lock');
  await writeFile(lockFile, JSON.stringify({ pid: process.pid, token: 'must-survive-lock-open-failure' }));
  await assert.rejects(store.acquireLock(), { code: 'LOCK_UNAVAILABLE' });
  assert.equal(JSON.parse(await readFile(lockFile, 'utf8')).token, 'must-survive-lock-open-failure');
  assert.equal(store.lockToken, null);
  assert.equal(store.lockDatabase, null);
});

test('Agent 断网保留终态 Outbox，重启补报且重复命令不重新执行', async (t) => {
  const f = await agentFixture(t);
  const command = { id: 'command-backup', type: 'BACKUP_RUN', payload: { taskId: 'task-1', runId: 'run-agent-restart' } };
  const firstControl = fakeControl(f, { failEvents: true, command });
  const originalAck = firstControl.ackCommand;
  let injectedTerminalDisconnect = false;
  firstControl.ackCommand = async (id, payload) => {
    if (payload.status === 'COMPLETED' && !injectedTerminalDisconnect) {
      injectedTerminalDisconnect = true;
      throw new AgentError('CONTROL_UNREACHABLE', 'injected terminal ACK disconnect');
    }
    return originalAck(id, payload);
  };
  const first = new BackupAgent({ config: f.config, controlClient: firstControl });
  await assert.rejects(first.runOnce(), { code: 'CONTROL_UNREACHABLE' });
  assert.equal(firstControl.calls.enrolls, 1);
  assert.equal(firstControl.calls.heartbeats[0].configVersion, 0);
  assert.equal(firstControl.calls.heartbeats[0].appliedVersion, 0);
  assert.ok(firstControl.calls.configAcks.every((ack) => Number.isInteger(ack.configVersion) && ack.configVersion >= 0));
  const persistedTerminal = first.state.getCommand(command.id);
  assert.equal(persistedTerminal.state, 'SUCCEEDED');
  assert.equal(persistedTerminal.result.versionId, 'run-agent-restart');
  assert.equal(persistedTerminal.result.verification, '强核验');
  const descriptor = path.join(f.config.repositoryRoot, 'versions', 'run-agent-restart', 'descriptor.json');
  const before = await readFile(descriptor, 'utf8');
  const firstState = new StateStore(f.config.stateDir);
  await firstState.init();
  assert.equal(firstState.snapshot().outbox.filter(event => event.type !== 'PROGRESS').length, 2);
  assert.equal(firstState.snapshot().outbox.filter(event => event.type === 'PROGRESS').length, 3);

  const secondControl = fakeControl(f, {
    command,
    onEnroll: () => { throw new Error('持久凭据存在时不应重新 enroll'); },
  });
  const second = new BackupAgent({ config: f.config, controlClient: secondControl });
  await second.runOnce();
  assert.equal(secondControl.calls.enrolls, 0);
  assert.equal(secondControl.calls.eventBatches.length, 1, '启动后先补报旧 Outbox');
  assert.deepEqual(secondControl.calls.eventBatches[0].events.filter(event => event.type !== 'PROGRESS').map(event => event.type), ['STARTED', 'SUCCEEDED']);
  const successMetadata = secondControl.calls.eventBatches[0].events.find((event) => event.type === 'SUCCEEDED').payload;
  assert.equal(typeof successMetadata.summary, 'string');
  assert.ok(successMetadata.summary.length > 0);
  assert.equal(successMetadata.versionId, 'run-agent-restart');
  assert.match(successMetadata.manifestDigest, /^sha256:[a-f0-9]{64}$/);
  assert.equal(successMetadata.verification, '强核验');
  assert.equal(secondControl.calls.commandAcks.length, 2);
  assert.equal(secondControl.calls.commandAcks[0].status, 'COMPLETED', '事件前先补持久终态 ACK');
  assert.equal(secondControl.calls.commandAcks[0].payload.versionId, 'run-agent-restart');
  assert.equal(secondControl.calls.commandAcks[1].status, 'COMPLETED', '重复命令直接返回已存终态，不再次 ACCEPTED/执行');
  assert.equal(await readFile(descriptor, 'utf8'), before);
  assert.deepEqual(await readdir(path.join(f.config.repositoryRoot, 'versions')), ['run-agent-restart']);
  assert.equal(second.state.snapshot().outbox.length, 0);
  const healthText = await readFile(path.join(f.config.stateDir, 'health.json'), 'utf8');
  const health = JSON.parse(healthText);
  assert.equal(health.status, 'OK');
  assert.equal(health.nodeId, 'node-1');
  assert.ok(Number.isFinite(Date.parse(health.updatedAt)));
  assert.equal(healthText.includes('persistent-agent-token'), false);
  assert.equal(healthText.includes('one-time-token'), false);
});

test('RESTORE 终态 ACK 断网且命令不再重投时，下轮仍先补 ACK', async (t) => {
  const f = await agentFixture(t);
  await directBackup({
    runId: 'run-for-restore-ack',
    nodeId: 'node-1',
    taskId: 'task-1',
    sourcePaths: [path.join(f.sourceRoot, 'data.txt')],
    sourceRoots: [f.sourceRoot],
    repositoryRoot: f.config.repositoryRoot,
    masterKey: f.config.masterKey,
  });
  const command = { id: 'command-restore-ack', type: 'RESTORE', payload: { versionId: 'run-for-restore-ack', targetPath: 'job-restore' } };
  const firstControl = fakeControl(f, { command });
  const originalAck = firstControl.ackCommand;
  let injected = false;
  firstControl.ackCommand = async (id, payload) => {
    if (payload.status === 'COMPLETED' && !injected) {
      injected = true;
      throw new AgentError('CONTROL_UNREACHABLE', 'restore terminal ACK disconnect');
    }
    return originalAck(id, payload);
  };
  const first = new BackupAgent({ config: f.config, controlClient: firstControl });
  await assert.rejects(first.runOnce(), { code: 'CONTROL_UNREACHABLE' });
  assert.equal(first.state.getCommand(command.id).state, 'SUCCEEDED');
  assert.equal(first.state.getCommand(command.id).result.status, 'PENDING_REVIEW');
  assert.equal(first.state.snapshot().outbox.length, 0, 'restore 没有 run events，必须依靠命令终态补报');
  const restoredFile = path.join(f.config.restoreRoot, 'job-restore', 'data.txt');
  assert.equal(await readFile(restoredFile, 'utf8'), 'persistent backup payload');

  const secondControl = fakeControl(f, { command: null });
  const second = new BackupAgent({ config: f.config, controlClient: secondControl });
  await second.runOnce();
  assert.equal(secondControl.calls.commandAcks.length, 1);
  assert.equal(secondControl.calls.commandAcks[0].status, 'COMPLETED');
  assert.equal(secondControl.calls.commandAcks[0].payload.status, 'PENDING_REVIEW');
  assert.equal(secondControl.calls.commandAcks[0].payload.reviewStatus, '待人工复核');
  assert.equal(secondControl.calls.eventBatches.length, 0);
  await second.runOnce();
  assert.equal(secondControl.calls.commandAcks.length, 1, '进程内 confirmed Set 避免重复补 ACK');
  assert.equal(await readFile(restoredFile, 'utf8'), 'persistent backup payload');
});

test('恢复原子发布后真实 SIGKILL，重启仅补验并补报 PENDING_REVIEW 成功终态', async (t) => {
  const f = await agentFixture(t);
  await directBackup({
    runId: 'run-restore-crash',
    nodeId: 'node-1',
    taskId: 'task-1',
    sourcePaths: [path.join(f.sourceRoot, 'data.txt')],
    sourceRoots: [f.sourceRoot],
    repositoryRoot: f.config.repositoryRoot,
    masterKey: f.config.masterKey,
  });
  const command = {
    id: 'command-restore-crash',
    type: 'RESTORE',
    payload: { versionId: 'run-restore-crash', targetPath: 'crash-published' },
  };
  const control = fakeControl(f, { command });
  const agent = new BackupAgent({ config: f.config, controlClient: control });
  await agent.state.init();
  await agent.state.receiveCommand(command);
  await agent.state.beginCommand(command.id);
  const optionsFile = path.join(f.base, 'restore-crash-options.json');
  await writeFile(optionsFile, JSON.stringify({
    repositoryRoot: f.config.repositoryRoot,
    versionId: command.payload.versionId,
    restoreRoot: f.config.restoreRoot,
    targetPath: command.payload.targetPath,
    commandId: command.id,
  }), { mode: 0o600 });
  const child = spawn(process.execPath, [fileURLToPath(new URL('../fixtures/restore-crash-child.mjs', import.meta.url)), optionsFile], {
    env: { PATH: process.env.PATH, BACKUP_MASTER_KEY: `base64:${f.config.masterKey.toString('base64')}` },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  const exit = await new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('exit', (code, signal) => resolve({ code, signal }));
  });
  assert.equal(exit.signal, 'SIGKILL', `崩溃子进程必须死于 SIGKILL: ${stderr}`);
  assert.equal(exit.code, null);
  const restoredFile = path.join(f.config.restoreRoot, command.payload.targetPath, 'data.txt');
  assert.equal(await readFile(restoredFile, 'utf8'), 'persistent backup payload');
  const receipt = JSON.parse(await readFile(path.join(f.config.restoreRoot, command.payload.targetPath, '.yidongyunpan-restore-receipt.json'), 'utf8'));
  assert.equal(receipt.commandId, command.id);

  const restarted = new BackupAgent({ config: f.config, controlClient: control });
  await restarted.state.init();
  assert.equal(restarted.state.getCommand(command.id).state, 'RUNNING');
  await restarted.processCommand(command);
  const stored = restarted.state.getCommand(command.id);
  assert.equal(stored.state, 'SUCCEEDED');
  assert.equal(stored.result.resumed, true);
  assert.equal(stored.result.status, 'PENDING_REVIEW');
  assert.equal(control.calls.commandAcks.at(-1).status, 'COMPLETED');
  assert.equal(control.calls.commandAcks.at(-1).payload.resumed, true);
  assert.equal(control.calls.commandAcks.some((ack) => ack.status === 'FAILED'), false);
  assert.equal(await readFile(restoredFile, 'utf8'), 'persistent backup payload');
});

test('ACCEPTED ACK 断开时不执行备份、不伪造版本或终态', async (t) => {
  const f = await agentFixture(t);
  const command = { id: 'command-disconnected', type: 'BACKUP_RUN', payload: { taskId: 'task-1', runId: 'run-no-fake' } };
  const control = fakeControl(f, { command });
  const originalAck = control.ackCommand;
  control.ackCommand = async (id, payload) => {
    if (payload.status === 'ACCEPTED') throw new AgentError('CONTROL_UNREACHABLE', 'injected ACK disconnect');
    return originalAck(id, payload);
  };
  const agent = new BackupAgent({ config: f.config, controlClient: control });
  await assert.rejects(agent.runOnce(), { code: 'CONTROL_UNREACHABLE' });
  assert.equal(agent.state.getCommand(command.id).state, 'RECEIVED');
  await assert.rejects(readFile(path.join(f.config.repositoryRoot, 'versions', 'run-no-fake', 'descriptor.json')), { code: 'ENOENT' });
  assert.equal(agent.state.snapshot().outbox.length, 0);
  const health = JSON.parse(await readFile(path.join(f.config.stateDir, 'health.json'), 'utf8'));
  assert.equal(health.status, 'ERROR');
  assert.equal(health.error.code, 'CONTROL_UNREACHABLE');
});

test('普通命令 ACCEPTED 失败后，RECEIVED 不得自动恢复执行', async (t) => {
  const f = await agentFixture(t);
  const command = { id: 'command-disconnected', type: 'BACKUP_RUN', payload: { taskId: 'task-1', runId: 'run-no-fake' } };
  const control = fakeControl(f, { command });
  const originalAck = control.ackCommand;
  control.ackCommand = async (id, payload) => {
    if (payload.status === 'ACCEPTED') throw new AgentError('CONTROL_UNREACHABLE', 'injected ACK disconnect');
    return originalAck(id, payload);
  };
  const agent = new BackupAgent({ config: f.config, controlClient: control });
  await assert.rejects(agent.runOnce(), { code: 'CONTROL_UNREACHABLE' });
  const state = await new StateStore(f.config.stateDir).init();
  const restarted = new BackupAgent({ config: f.config, stateStore: state, controlClient: control });
  const resumed = await restarted.resumeStoredCommands();
  assert.equal(resumed.resumed, 0);
  assert.equal(state.getCommand(command.id).state, 'RECEIVED');
  await assert.rejects(readFile(path.join(f.config.repositoryRoot, 'versions', 'run-no-fake', 'descriptor.json')), { code: 'ENOENT' });
});

test('批量配置按每个任务自己的期望版本 ACK，旧任务不阻塞新任务', async (t) => {
  const f = await agentFixture(t);
  const control = fakeControl(f);
  const oldTask = { ...f.task, configVersion: 1 };
  const newTask = { id: 'task-2', sourcePaths: f.task.sourcePaths, subdirectory: 'new-task', configVersion: 2 };
  control.pullConfig = async () => ({ configVersion: 2, tasks: [oldTask, newTask] });
  const agent = new BackupAgent({ config: f.config, controlClient: control });
  await agent.runOnce();
  assert.deepEqual(control.calls.configAcks.map((ack) => [ack.taskId, ack.configVersion, ack.status]), [
    ['task-1', 1, 'APPLIED'],
    ['task-2', 2, 'APPLIED'],
  ]);
  assert.equal(agent.state.snapshot().appliedVersion, 2);
});

test('环境配置支持 AGENT_HEALTH_FILE 且 CONTROL_URL 优先', async (t) => {
  const f = await agentFixture(t);
  const healthFile = path.join(f.base, 'custom-health.json');
  const loaded = loadAgentConfig({
    CONTROL_URL: 'https://primary.example',
    AGENT_CONTROL_URL: 'https://fallback.example',
    AGENT_NODE_ID: 'node-1',
    AGENT_STATE_DIR: f.config.stateDir,
    AGENT_SOURCE_ROOTS: JSON.stringify([f.sourceRoot]),
    AGENT_REPOSITORY_ROOT: f.config.repositoryRoot,
    AGENT_RESTORE_ROOT: f.config.restoreRoot,
    AGENT_HEALTH_FILE: healthFile,
    BACKUP_MASTER_KEY: `base64:${Buffer.alloc(32, 3).toString('base64')}`,
  });
  assert.equal(loaded.controlUrl, 'https://primary.example');
  assert.equal(loaded.healthFile, healthFile);
  const defaults = loadAgentConfig({
    CONTROL_URL: 'https://primary.example',
    AGENT_NODE_ID: 'node-1',
    AGENT_STATE_DIR: f.config.stateDir,
    AGENT_SOURCE_ROOTS: JSON.stringify([f.sourceRoot]),
    AGENT_REPOSITORY_ROOT: f.config.repositoryRoot,
    AGENT_RESTORE_ROOT: f.config.restoreRoot,
    BACKUP_MASTER_KEY: `base64:${Buffer.alloc(32, 3).toString('base64')}`,
  });
  assert.equal(defaults.healthFile, path.join(f.config.stateDir, 'health.json'));
  assert.equal(defaults.backupRetryAttempts, 2);
  assert.equal(defaults.backupRetryBaseMs, 30_000);
  assert.equal(defaults.backupRetryTotalMs, 1_800_000);
  const retryEnv = {
    CONTROL_URL: 'https://primary.example',
    AGENT_NODE_ID: 'node-1',
    AGENT_STATE_DIR: f.config.stateDir,
    AGENT_SOURCE_ROOTS: JSON.stringify([f.sourceRoot]),
    AGENT_REPOSITORY_ROOT: f.config.repositoryRoot,
    AGENT_RESTORE_ROOT: f.config.restoreRoot,
    BACKUP_MASTER_KEY: `base64:${Buffer.alloc(32, 3).toString('base64')}`,
  };
  const retryZero = loadAgentConfig({ ...retryEnv, AGENT_BACKUP_RETRY_ATTEMPTS: '0', AGENT_BACKUP_RETRY_BASE_MS: '123' });
  assert.equal(retryZero.backupRetryAttempts, 0);
  assert.equal(retryZero.backupRetryBaseMs, 123);
  assert.equal(retryZero.backupRetryTotalMs, 1_800_000);
  assert.equal(loadAgentConfig({ ...retryEnv, AGENT_BACKUP_RETRY_TOTAL_MS: '0' }).backupRetryTotalMs, 0);
  assert.equal(loadAgentConfig({ ...retryEnv, AGENT_BACKUP_RETRY_TOTAL_MS: '45000' }).backupRetryTotalMs, 45_000);
  assert.throws(() => loadAgentConfig({ ...retryEnv, AGENT_BACKUP_RETRY_ATTEMPTS: '11' }), { code: 'INVALID_CONFIG' });
  assert.throws(() => loadAgentConfig({ ...retryEnv, AGENT_BACKUP_RETRY_BASE_MS: '600001' }), { code: 'INVALID_CONFIG' });
  assert.throws(() => loadAgentConfig({ ...retryEnv, AGENT_BACKUP_RETRY_TOTAL_MS: '-1' }), { code: 'INVALID_CONFIG' });
  assert.throws(() => loadAgentConfig({ ...retryEnv, AGENT_BACKUP_RETRY_TOTAL_MS: '86400001' }), { code: 'INVALID_CONFIG' });
});

// ---------------------------------------------------------------------------
// Provider 意图隔离回归（通用能力替身，不引入任何供应商分支或品牌名）
// 覆盖：云盘绑定 Agent 上的显式 local-fs 任务/恢复必须保持本地；显式未知
// Provider 必须 fail closed；显式云盘任务仍要求显式 encrypted。

function genericCloudProviderDouble() {
  const calls = { createBackupDraft: 0, readDescriptor: 0, useAccount: 0, downloadBackupArtifact: 0 };
  const provider = {
    id: 'external-drive',
    type: 'plugin',
    displayRoot: '/custom-bound-root',
    capabilities: { backupDraft: true, accountBrowse: true, recoveryDownload: true, runtimeAuthorized: true },
    calls,
    async ensureSpool() {},
    async createBackupDraft() {
      calls.createBackupDraft += 1;
      throw new AgentError('TEST_CLOUD_UNEXPECTED', '云盘替身不应参与本地任务');
    },
    async readDescriptor() {
      calls.readDescriptor += 1;
      throw new AgentError('TEST_CLOUD_UNEXPECTED', '云盘替身不应参与本地恢复');
    },
    async useAccount() {
      calls.useAccount += 1;
      throw new AgentError('TEST_CLOUD_UNEXPECTED', '云盘替身不应切换账号');
    },
    async downloadBackupArtifact() {
      calls.downloadBackupArtifact += 1;
      throw new AgentError('TEST_CLOUD_UNEXPECTED', '云盘替身不应参与本地恢复');
    },
  };
  return provider;
}

function genericControlDouble() {
  return {
    async ackCommand() { return {}; },
    async sendEvents(nodeId, batchId, events) {
      return { results: events.map((event) => ({ runId: event.runId, sequence: event.sequence, status: 'ACCEPTED' })) };
    },
  };
}

async function cloudBoundAgentFixture(t) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-agent-provider-intent-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const sourceRoot = path.join(base, 'source');
  await mkdir(sourceRoot, { recursive: true });
  const sourceFile = path.join(sourceRoot, 'data.txt');
  await writeFile(sourceFile, 'provider intent payload');
  const localRepository = path.join(base, 'local-repository');
  const provider = genericCloudProviderDouble();
  const config = {
    controlUrl: 'http://control.invalid',
    nodeId: 'node-provider-intent',
    stateDir: path.join(base, 'state'),
    sourceRoots: [sourceRoot],
    repositoryRoot: path.join(base, 'bound-repository-unused'),
    restoreRoot: path.join(base, 'restore'),
    masterKey: Buffer.alloc(32, 17),
    provider: 'external-drive',
    healthFile: path.join(base, 'state', 'health.json'),
  };
  const agent = new BackupAgent({ config, controlClient: genericControlDouble(), provider });
  await agent.init();
  return { base, sourceRoot, sourceFile, localRepository, provider, config, agent };
}

const NO_CLOUD_CALLS = { createBackupDraft: 0, readDescriptor: 0, useAccount: 0, downloadBackupArtifact: 0 };

test('云盘绑定 Agent 上的显式 local-fs 任务只写本地仓库，不要求显式 encrypted', async (t) => {
  const f = await cloudBoundAgentFixture(t);
  const task = {
    taskId: 'task-local-on-bound-agent', provider: 'local-fs',
    sourcePaths: [f.sourceFile], account: { rootRef: f.localRepository },
  };
  const command = {
    id: 'command-local-task', type: 'BACKUP_RUN',
    payload: { runId: 'run-local-task', taskId: task.taskId, task, manualTest: true },
  };
  await f.agent.processCommand(command);
  const stored = f.agent.state.getCommand(command.id);
  assert.equal(stored.state, 'SUCCEEDED', JSON.stringify(stored.result));
  assert.equal(stored.result.versionId, 'run-local-task');
  const descriptor = JSON.parse(await readFile(
    path.join(f.localRepository, 'versions', 'run-local-task', 'descriptor.json'), 'utf8'));
  assert.equal(descriptor.versionId, 'run-local-task');
  assert.deepEqual(f.provider.calls, NO_CLOUD_CALLS);
});

test('云盘绑定 Agent 上的显式 local-fs 恢复只读本地仓库，不触云盘 Provider', async (t) => {
  const f = await cloudBoundAgentFixture(t);
  await directBackup({
    runId: 'run-local-restore', nodeId: f.config.nodeId, taskId: 'task-local-on-bound-agent',
    sourcePaths: [f.sourceFile], sourceRoots: [f.sourceRoot],
    repositoryRoot: f.localRepository, masterKey: f.config.masterKey, subdirectory: 'nested',
  });
  const command = {
    id: 'command-local-restore', type: 'RESTORE',
    payload: {
      runId: 'run-local-restore', versionId: 'run-local-restore', targetPath: 'job-local',
      provider: 'local-fs', rootRef: f.localRepository, subdirectory: 'nested',
    },
  };
  await f.agent.processCommand(command);
  const stored = f.agent.state.getCommand(command.id);
  assert.equal(stored.state, 'SUCCEEDED', JSON.stringify(stored.result));
  assert.equal(await readFile(path.join(f.config.restoreRoot, 'job-local', 'data.txt'), 'utf8'), 'provider intent payload');
  assert.deepEqual(f.provider.calls, NO_CLOUD_CALLS);
});

test('显式未知 Provider 的备份任务 fail closed，不回退本地或云盘', async (t) => {
  const f = await cloudBoundAgentFixture(t);
  const task = {
    taskId: 'task-unknown-provider', provider: 'unregistered-drive',
    sourcePaths: [f.sourceFile], account: { rootRef: f.localRepository },
  };
  const command = {
    id: 'command-unknown-provider', type: 'BACKUP_RUN',
    payload: { runId: 'run-unknown-provider', taskId: task.taskId, task, manualTest: true },
  };
  await f.agent.processCommand(command);
  const stored = f.agent.state.getCommand(command.id);
  assert.equal(stored.state, 'FAILED');
  assert.equal(stored.result.error.code, 'CAPABILITY_UNAVAILABLE');
  assert.deepEqual(f.provider.calls, NO_CLOUD_CALLS);
  await assert.rejects(readFile(path.join(f.localRepository, 'versions', 'run-unknown-provider', 'descriptor.json')), { code: 'ENOENT' });
});

test('显式未知 Provider 的恢复任务 fail closed，不打开本地仓库或云盘', async (t) => {
  const f = await cloudBoundAgentFixture(t);
  const command = {
    id: 'command-unknown-restore', type: 'RESTORE',
    payload: { runId: 'run-unknown-restore', versionId: 'run-unknown-restore', targetPath: 'job-unknown', provider: 'unregistered-drive', rootRef: f.localRepository },
  };
  await f.agent.processCommand(command);
  const stored = f.agent.state.getCommand(command.id);
  assert.equal(stored.state, 'FAILED');
  assert.equal(stored.result.error.code, 'CAPABILITY_UNAVAILABLE');
  assert.deepEqual(f.provider.calls, NO_CLOUD_CALLS);
  await assert.rejects(readFile(path.join(f.config.restoreRoot, 'job-unknown', 'data.txt')), { code: 'ENOENT' });
});

test('云盘绑定下显式云盘任务仍要求显式 encrypted，且不写本地仓库', async (t) => {
  const f = await cloudBoundAgentFixture(t);
  const task = { taskId: 'task-cloud-explicit', provider: 'external-drive', sourcePaths: [f.sourceFile] };
  const command = {
    id: 'command-cloud-task', type: 'BACKUP_RUN',
    payload: { runId: 'run-cloud-task', taskId: task.taskId, task, manualTest: true },
  };
  await assert.doesNotReject(f.agent.processCommand(command));
  const stored = f.agent.state.getCommand(command.id);
  assert.equal(stored.state, 'FAILED');
  assert.equal(stored.result.error.code, 'INVALID_CONFIG');
  assert.deepEqual(f.provider.calls, NO_CLOUD_CALLS);
  await assert.rejects(readFile(path.join(f.localRepository, 'versions', 'run-cloud-task', 'descriptor.json')), { code: 'ENOENT' });
});

test('local-fs Agent 按任务已注册能力校验外部 Provider，而非强制全局绑定一致', async (t) => {
  const f = await agentFixture(t);
  const registry = new CloudDrivePluginRegistry({ includeBuiltins: false });
  registry.installExternal('external-drive', {
    version: '1.0.0',
    statefulFactory: async () => { throw new Error('配置校验不得打开云盘或读取凭据'); },
    capabilities: { accountAuth: true, backupDraft: true },
  });
  const agent = new BackupAgent({ config: f.config, controlClient: genericControlDouble(), pluginRegistry: registry });
  await agent.init();
  const task = {
    id: 'multi-provider-config', provider: 'external-drive', targetAccountId: 'account-a',
    sourcePaths: [f.sourceRoot], account: { rootRef: 'external-root', authGeneration: 1 },
    filters: {}, targets: [], enabled: true,
  };
  const errors = await agent.validateConfig({
    configVersion: 1,
    tasks: [task, { ...task, id: 'manual-provider-config', enabled: false, manualOnly: true }],
  });
  assert.equal(errors.size, 0, JSON.stringify([...errors]));

  registry.installExternal('without-backup', {
    version: '1.0.0', statefulFactory: async () => ({}), capabilities: { accountAuth: true },
  });
  registry.installExternal('direct-only', {
    version: '1.0.0', directModule: { createDirectProvider() {} },
    capabilities: { accountAuth: true, backupDraft: true },
  });
  const missing = await agent.validateConfig({
    configVersion: 2,
    tasks: [
      { ...task, id: 'missing-provider', provider: 'not-installed', enabled: false },
      { ...task, id: 'missing-backup', provider: 'without-backup', enabled: false },
      { ...task, id: 'direct-only-backup', provider: 'direct-only', enabled: false },
    ],
  });
  assert.equal(missing.get('missing-provider')?.code, 'CAPABILITY_UNAVAILABLE');
  assert.equal(missing.get('missing-backup')?.code, 'CAPABILITY_UNAVAILABLE');
  assert.equal(missing.get('direct-only-backup')?.code, 'CAPABILITY_UNAVAILABLE');

  const boundAgent = new BackupAgent({
    config: { ...f.config, provider: 'without-backup' },
    controlClient: genericControlDouble(), pluginRegistry: registry,
    provider: {
      id: 'without-backup', type: 'plugin', capabilities: { accountAuth: true },
      validateTaskBinding() {},
    },
  });
  await boundAgent.init();
  const boundErrors = await boundAgent.validateConfig({
    configVersion: 3, tasks: [{ ...task, provider: 'without-backup' }],
  });
  assert.equal(boundErrors.get(task.id)?.code, 'CAPABILITY_UNAVAILABLE');
});

test('立即执行为外部任务打开对应 Provider，并保留 local-fs 全局实例', async (t) => {
  const f = await agentFixture(t);
  const registry = new CloudDrivePluginRegistry({ includeBuiltins: false });
  const calls = { opened: 0, account: 0, binding: 0, lock: 0 };
  let factoryOptions;
  const selected = {
    id: 'external-drive', type: 'plugin',
    capabilities: {
      accountBrowse: true, accountAuth: true, backupDraft: true,
      runtimeAuthorized: false, unattendedWrite: true,
    },
    async accountStatus() { return { authorized: true, status: 'READY' }; },
    async useAccount(input) {
      calls.account += 1;
      assert.equal(input.accountId, 'account-a');
      return {};
    },
    validateTaskBinding({ task }) {
      calls.binding += 1;
      assert.equal(task.provider, 'external-drive');
    },
    async createBackupDraft() { throw new Error('备份锁测试不应进入草稿创建'); },
    async acquireBackupLock() {
      calls.lock += 1;
      throw new AgentError('TEST_SELECTED_PROVIDER', '已在选中的 Provider 到达备份入口');
    },
  };
  registry.installExternal('external-drive', {
    version: '1.0.0',
    statefulFactory: async (options) => { calls.opened += 1; factoryOptions = options; return selected; },
    capabilities: { accountAuth: true, backupDraft: true },
  });
  const agent = new BackupAgent({
    config: f.config, controlClient: genericControlDouble(), pluginRegistry: registry,
    directOptionsEnv: { AGENT_PLUGIN_EXTERNAL_DRIVE_DIRECT_OPTIONS_JSON: '{"channel":"task-provider-env"}' },
  });
  await agent.init();
  const originalProvider = agent.provider;
  const task = {
    id: 'multi-provider-run', provider: 'external-drive', targetAccountId: 'account-a',
    sourcePaths: [f.sourceRoot], account: { rootRef: 'external-root', authGeneration: 1 },
    filters: {}, targets: [], encrypted: true, manualOnly: true,
  };
  await agent.processCommand({
    id: 'multi-provider-run-command', type: 'BACKUP_RUN',
    payload: {
      runId: 'multi-provider-run-id', taskId: task.id, task, provider: 'external-drive',
      accountId: 'account-a', targetAccountId: 'account-a', manualTest: true,
      credential: { account: 'account-a', token: 'test-only-not-a-real-secret' },
    },
  });
  const stored = agent.state.getCommand('multi-provider-run-command');
  assert.equal(stored.result.error?.code, 'TEST_SELECTED_PROVIDER', JSON.stringify(stored.result));
  assert.deepEqual(calls, { opened: 1, account: 1, binding: 1, lock: 1 });
  assert.equal(factoryOptions.credential.account, 'account-a');
  assert.equal(factoryOptions.channel, 'task-provider-env');
  assert.equal(factoryOptions.spoolDir, path.join(f.config.stateDir, 'spool', 'external-drive'));
  assert.ok(path.isAbsolute(factoryOptions.spoolDir));
  assert.equal(agent.provider, originalProvider);
});

test('外部 Provider 打开失败会结束并 ACK 本次运行，不停留在执行中', async (t) => {
  const f = await agentFixture(t);
  const registry = new CloudDrivePluginRegistry({ includeBuiltins: false });
  registry.installExternal('external-drive', {
    version: '1.0.0',
    statefulFactory: async () => { throw new AgentError('AUTH_REQUIRED', '测试凭据已经失效'); },
    capabilities: { accountAuth: true, backupDraft: true },
  });
  const stateDir = path.join(f.base, 'state-open-failure');
  const config = { ...f.config, stateDir, healthFile: path.join(stateDir, 'health.json') };
  const agent = new BackupAgent({ config, controlClient: genericControlDouble(), pluginRegistry: registry });
  await agent.init();
  const task = {
    id: 'provider-open-failure', provider: 'external-drive', targetAccountId: 'account-a',
    sourcePaths: [f.sourceRoot], account: { rootRef: 'external-root', authGeneration: 1 },
    encrypted: true, manualOnly: true,
  };
  await agent.processCommand({
    id: 'provider-open-failure-command', type: 'BACKUP_RUN',
    payload: {
      runId: 'provider-open-failure-run', taskId: task.id, task, provider: 'external-drive',
      accountId: 'account-a', targetAccountId: 'account-a', manualTest: true,
      credential: { account: 'account-a', token: 'test-only-not-a-real-secret' },
    },
  });
  const stored = agent.state.getCommand('provider-open-failure-command');
  assert.equal(stored.state, 'FAILED');
  assert.equal(stored.result.error.code, 'AUTH_REQUIRED');
  assert.equal(stored.result.runId, 'provider-open-failure-run');
  assert.equal(agent.provider.type, 'local-fs');
});

test('备份运行对可重试错误自动重试并在预算耗尽后失败', async (t) => {
  const f = await agentFixture(t);
  const stateDir = path.join(f.base, 'state-retry');
  const registry = new CloudDrivePluginRegistry({ includeBuiltins: false });
  const calls = { opened: 0, account: 0, binding: 0, lock: 0 };
  const events = [];
  const selected = {
    id: 'external-drive', type: 'plugin',
    capabilities: {
      accountBrowse: true, accountAuth: true, backupDraft: true,
      runtimeAuthorized: false, unattendedWrite: true,
    },
    async accountStatus() { return { authorized: true, status: 'READY' }; },
    async useAccount() { calls.account += 1; return {}; },
    validateTaskBinding() { calls.binding += 1; },
    async createBackupDraft() { throw new Error('重试测试不应进入草稿创建'); },
    async acquireBackupLock() {
      calls.lock += 1;
      throw new AgentError('UPSTREAM_ERROR', '模拟临时网络失败', { retryable: true });
    },
  };
  registry.installExternal('external-drive', {
    version: '1.0.0',
    statefulFactory: async () => { calls.opened += 1; return selected; },
    capabilities: { accountAuth: true, backupDraft: true },
  });
  const config = {
    ...f.config,
    stateDir,
    healthFile: path.join(stateDir, 'health.json'),
    backupRetryAttempts: 2,
    backupRetryBaseMs: 0,
  };
  const control = {
    async ackCommand() { return {}; },
    async sendEvents(nodeId, batchId, batch) {
      events.push(...batch);
      return { results: batch.map((event) => ({ runId: event.runId, sequence: event.sequence, status: 'ACCEPTED' })) };
    },
  };
  const agent = new BackupAgent({ config, controlClient: control, pluginRegistry: registry });
  await agent.init();
  const task = {
    id: 'retry-task', provider: 'external-drive', targetAccountId: 'account-a',
    sourcePaths: [f.sourceRoot], account: { rootRef: 'external-root', authGeneration: 1 },
    filters: {}, targets: [], encrypted: true, manualOnly: true,
  };
  await agent.processCommand({
    id: 'retry-command', type: 'BACKUP_RUN',
    payload: {
      runId: 'retry-run', taskId: task.id, task, provider: 'external-drive',
      accountId: 'account-a', targetAccountId: 'account-a', manualTest: true,
      credential: { account: 'account-a', token: 'test-only-not-a-real-secret' },
    },
  });
  const stored = agent.state.getCommand('retry-command');
  assert.equal(stored.state, 'FAILED');
  assert.equal(stored.result.error.code, 'UPSTREAM_ERROR');
  assert.deepEqual(calls, { opened: 1, account: 1, binding: 1, lock: 3 });
  const retries = events
    .filter((event) => event.type === 'PROGRESS' && String(event.payload?.stage || '').startsWith('自动重试'))
    .map((event) => event.payload.stage);
  assert.deepEqual(retries, ['自动重试 1/2', '自动重试 2/2']);
});

// ---------------------------------------------------------------------------
// 运行级重试与成功摘要回归（通用有状态插件替身，不引入任何供应商分支）。
// 内层错误带 retryBudgetExhausted=true 时外层不再重新发起同一次上传；
// 等待、鉴权、配置、校验等非暂态错误不重试；其他暂态错误保留同一
// runId、有限退避与次数，并受总重试时限约束。

function genericStatefulBackupDouble({ onLock = null, onPublishObjects = null, onVerifyObject = null, draftPendingOperation = null } = {}) {
  const calls = {
    useAccount: 0, validateTaskBinding: 0, acquireBackupLock: 0, releaseBackupLock: 0,
    storePlaintextObject: 0, storePlaintextBuffer: 0, createBackupDraft: 0,
    publishBackupObjects: 0, readPlaintextObjectToBuffer: 0, verifyPlaintextObject: 0,
    markObjectsVerified: 0, publishDescriptor: 0, readDescriptor: 0, completeBackup: 0,
  };
  const archive = new Map();
  const committed = new Map();
  let currentDraft = null;
  const digestOf = (bytes) => `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
  const provider = {
    id: 'external-drive',
    type: 'plugin',
    displayRoot: '/external-bound-root',
    capabilities: {
      accountBrowse: true, accountAuth: true, backupDraft: true, plaintextBackup: true,
    },
    calls,
    async ensureSpool() {},
    async accountStatus() { return { authorized: true, status: 'READY' }; },
    async useAccount(input) {
      calls.useAccount += 1;
      return { accountId: input.accountId };
    },
    clearPackageNaming() {},
    usePackageNaming() {},
    validateTaskBinding() { calls.validateTaskBinding += 1; },
    async acquireBackupLock(runId) {
      calls.acquireBackupLock += 1;
      await onLock?.(runId, calls);
    },
    async releaseBackupLock() { calls.releaseBackupLock += 1; },
    async storePlaintextObject({ input, archivePath }) {
      calls.storePlaintextObject += 1;
      const chunks = [];
      for await (const chunk of input) chunks.push(Buffer.from(chunk));
      const bytes = Buffer.concat(chunks);
      archive.set(archivePath, bytes);
      return { archivePath, plaintextDigest: digestOf(bytes), plaintextSize: bytes.length };
    },
    async readPlaintextObject({ archivePath, expectedDigest, expectedSize, output }) {
      const bytes = archive.get(archivePath);
      if (!bytes) throw new AgentError('VERSION_NOT_FOUND', `明文对象不存在: ${archivePath}`);
      const digest = digestOf(bytes);
      if (expectedSize !== bytes.length) throw new AgentError('CHECKSUM_MISMATCH', '明文对象大小不一致');
      if (expectedDigest && digest !== expectedDigest) throw new AgentError('CHECKSUM_MISMATCH', '明文对象摘要不一致');
      if (output) {
        await new Promise((resolve, reject) => {
          output.on('error', reject);
          output.end(bytes, resolve);
        });
      }
      return { archivePath, plaintextDigest: digest, plaintextSize: bytes.length };
    },
    async storePlaintextBuffer({ value, archivePath }) {
      calls.storePlaintextBuffer += 1;
      const bytes = Buffer.from(value);
      archive.set(archivePath, bytes);
      return { archivePath, plaintextDigest: digestOf(bytes), plaintextSize: bytes.length };
    },
    async createBackupDraft({ descriptor, objects }) {
      calls.createBackupDraft += 1;
      currentDraft = { descriptor, objects, ...(draftPendingOperation ? { pendingOperation: draftPendingOperation } : {}) };
      return currentDraft;
    },
    async loadBackupDraft() { return currentDraft; },
    async publishBackupObjects() {
      calls.publishBackupObjects += 1;
      await onPublishObjects?.();
    },
    async readPlaintextObjectToBuffer({ archivePath, expectedDigest, expectedSize }) {
      calls.readPlaintextObjectToBuffer += 1;
      const bytes = archive.get(archivePath);
      if (!bytes) throw new AgentError('VERSION_NOT_FOUND', `明文对象不存在: ${archivePath}`);
      if (expectedSize !== bytes.length) throw new AgentError('CHECKSUM_MISMATCH', '明文对象大小不一致');
      const digest = digestOf(bytes);
      if (expectedDigest && digest !== expectedDigest) throw new AgentError('CHECKSUM_MISMATCH', '明文对象摘要不一致');
      return { value: bytes, plaintextDigest: digest, plaintextSize: bytes.length };
    },
    async verifyPlaintextObject({ archivePath, expectedDigest }) {
      calls.verifyPlaintextObject += 1;
      await onVerifyObject?.();
      const bytes = archive.get(archivePath);
      if (!bytes) throw new AgentError('VERSION_NOT_FOUND', `明文对象不存在: ${archivePath}`);
      const digest = digestOf(bytes);
      if (expectedDigest && digest !== expectedDigest) throw new AgentError('CHECKSUM_MISMATCH', '明文对象摘要不一致');
      return { plaintextDigest: digest, plaintextSize: bytes.length };
    },
    async markObjectsVerified() { calls.markObjectsVerified += 1; },
    async publishDescriptor(runId, descriptor) {
      calls.publishDescriptor += 1;
      committed.set(runId, JSON.stringify(descriptor));
      return true;
    },
    async readDescriptor(runId) {
      calls.readDescriptor += 1;
      const text = committed.get(runId);
      if (text === undefined) throw new AgentError('VERSION_NOT_FOUND', `云端版本不存在: ${runId}`);
      return JSON.parse(text);
    },
    async completeBackup() { calls.completeBackup += 1; },
  };
  return { provider, calls, archive, committed };
}

async function statefulBackupFixture(t, {
  onLock = null, onPublishObjects = null, onVerifyObject = null, draftPendingOperation = null,
  config: configOverrides = {}, now = null,
} = {}) {
  const f = await agentFixture(t);
  const double = genericStatefulBackupDouble({ onLock, onPublishObjects, onVerifyObject, draftPendingOperation });
  const events = [];
  const control = {
    async ackCommand() { return {}; },
    async sendEvents(nodeId, batchId, batch) {
      events.push(...batch);
      return { results: batch.map((event) => ({ runId: event.runId, sequence: event.sequence, status: 'ACCEPTED' })) };
    },
  };
  const config = {
    ...f.config,
    provider: 'external-drive',
    backupRetryAttempts: 2,
    backupRetryBaseMs: 0,
    ...configOverrides,
  };
  const agent = new BackupAgent({
    config, controlClient: control, provider: double.provider, ...(now ? { now } : {}),
  });
  await agent.init();
  const task = {
    id: 'task-stateful-backup', provider: 'external-drive', targetAccountId: 'account-a',
    sourcePaths: [f.sourceRoot], account: { rootRef: 'external-root', authGeneration: 1 },
    filters: {}, targets: [], encrypted: false, manualOnly: true,
  };
  const runCommand = async (overrides = {}) => {
    const runId = overrides.runId || 'run-stateful';
    const command = {
      id: `command-${runId}`, type: 'BACKUP_RUN',
      payload: {
        runId, taskId: task.id, task, provider: 'external-drive',
        accountId: 'account-a', targetAccountId: 'account-a', manualTest: true,
        encrypted: false, ...overrides,
      },
    };
    await agent.processCommand(command);
    await agent.flushOutbox();
    return agent.state.getCommand(command.id);
  };
  return { ...f, double, events, control, agent, task, runCommand };
}

test('executeBackup 明文成功摘要不声称加密，加密摘要保留原文案', async (t) => {
  // 明文批次：通用有状态插件替身完整走完 ZIP 明文备份生命周期。
  const f = await statefulBackupFixture(t);
  const stored = await f.runCommand();
  assert.equal(stored.state, 'SUCCEEDED', JSON.stringify(stored.result));
  assert.equal(stored.result.encrypted, false);
  assert.equal(stored.result.encryption, 'none');
  const succeeded = f.events.find((event) => event.type === 'SUCCEEDED');
  assert.ok(succeeded, JSON.stringify(f.events.map((event) => event.type)));
  assert.match(succeeded.payload.summary, /^1 个文件，\d+ 字节，2 个对象；一致性 BEST_EFFORT$/);
  assert.ok(!succeeded.payload.summary.includes('加密'), '明文成功摘要不得声称加密');

  // 加密批次：local-fs 固定 AES，摘要保留“加密对象”计数。
  const g = await agentFixture(t);
  const control = fakeControl(g);
  const agent = new BackupAgent({ config: g.config, controlClient: control });
  await agent.init();
  await agent.processCommand({
    id: 'command-summary-encrypted', type: 'BACKUP_RUN',
    payload: { taskId: 'task-1', runId: 'run-summary-encrypted', task: g.task },
  });
  await agent.flushOutbox();
  const encStored = agent.state.getCommand('command-summary-encrypted');
  assert.equal(encStored.state, 'SUCCEEDED', JSON.stringify(encStored.result));
  const events = control.calls.eventBatches.flatMap((batch) => batch.events);
  const encSucceeded = events.find((event) => event.type === 'SUCCEEDED');
  assert.ok(encSucceeded, JSON.stringify(events.map((event) => event.type)));
  assert.match(encSucceeded.payload.summary, /^1 个文件，\d+ 字节，2 个加密对象；一致性 BEST_EFFORT$/);
});

test('内层插件重试预算耗尽后外层不再重新发起同一上传', async (t) => {
  const f = await statefulBackupFixture(t, {
    onLock: async () => {
      const error = new AgentError('UPSTREAM_ERROR', '内层已耗尽自身重试预算', { retryable: true });
      error.retryBudgetExhausted = true;
      throw error;
    },
  });
  const stored = await f.runCommand();
  assert.equal(stored.state, 'FAILED');
  assert.equal(stored.result.error.code, 'UPSTREAM_ERROR');
  assert.equal(f.double.calls.acquireBackupLock, 1, '预算耗尽错误只允许一次执行尝试');
  const retryEvents = f.events.filter((event) => event.type === 'PROGRESS'
    && String(event.payload?.stage || '').startsWith('自动重试'));
  assert.deepEqual(retryEvents, [], '不得输出任何自动重试进度');
  for (const event of f.events) assert.equal(event.runId, 'run-stateful');
});

test('上传阶段抛出的预算耗尽错误在深层路径仍被拦截，不重新发起上传', async (t) => {
  // 失败点在 finishCloudBackup 的真实上传入口（publishBackupObjects），
 // 而不是外层锁包装：标记从最深层原样穿透到 executeBackup 的重试判定。
  const f = await statefulBackupFixture(t, {
    onPublishObjects: async () => {
      const error = new AgentError('UPSTREAM_ERROR', '上传阶段已耗尽内层预算', { retryable: true });
      error.retryBudgetExhausted = true;
      throw error;
    },
  });
  const stored = await f.runCommand();
  assert.equal(stored.state, 'FAILED');
  assert.equal(stored.result.error.code, 'UPSTREAM_ERROR');
  assert.equal(f.double.calls.publishBackupObjects, 1, '上传只允许一次执行尝试');
  assert.equal(f.double.calls.createBackupDraft, 1);
  const retryEvents = f.events.filter((event) => event.type === 'PROGRESS'
    && String(event.payload?.stage || '').startsWith('自动重试'));
  assert.deepEqual(retryEvents, [], '深层预算耗尽同样不得触发运行级自动重试');
});

test('回读包装路径不丢失预算耗尽标记：透传原错误时直接失败且不重试', async (t) => {
  // 无挂起云盘操作时 cloudReadbackError 原样透传下层错误：标记保留，
  // executeBackup 拦截后不再重新发起上传。
  const f = await statefulBackupFixture(t, {
    onVerifyObject: async () => {
      const error = new AgentError('PROVIDER_TIMEOUT', '回读超时且内层预算已耗尽', { retryable: true });
      error.retryBudgetExhausted = true;
      throw error;
    },
  });
  const stored = await f.runCommand();
  assert.equal(stored.state, 'FAILED');
  assert.equal(stored.result.error.code, 'PROVIDER_TIMEOUT', '无挂起操作时不得改写为未知结果');
  assert.equal(f.double.calls.verifyPlaintextObject, 1, '回读核验只允许一次执行尝试');
  assert.equal(f.double.calls.publishBackupObjects, 1, '上传不得被重新发起');
  const retryEvents = f.events.filter((event) => event.type === 'PROGRESS'
    && String(event.payload?.stage || '').startsWith('自动重试'));
  assert.deepEqual(retryEvents, []);
});

test('回读包装为未知结果时进入等待核查，同样不重新发起上传', async (t) => {
  // 存在挂起云盘操作时回读错误被包装为 UNKNOWN_OUTCOME（等待类）：
  // 即使标记在包装中丢失，等待语义本身也禁止重新提交同一上传；backup.js
  // 的包装同时保留标记，使契约不依赖错误码分类。
  const f = await statefulBackupFixture(t, {
    onVerifyObject: async () => {
      const error = new AgentError('PROVIDER_TIMEOUT', '回读超时且内层预算已耗尽', { retryable: true });
      error.retryBudgetExhausted = true;
      throw error;
    },
    draftPendingOperation: {
      phase: 'UPLOAD_OBJECTS', operationRef: 'op-budget-wrap', planHash: 'hash-budget-wrap',
      expiresAt: null, sideEffectState: 'EXECUTED_REPORTED_UNVERIFIED',
    },
  });
  const stored = await f.runCommand();
  assert.equal(stored.state, 'WAITING_PROVIDER', JSON.stringify(stored.result));
  assert.equal(stored.result.error.code, 'UNKNOWN_OUTCOME', '有挂起操作时如实报告未知结果');
  assert.equal(f.double.calls.verifyPlaintextObject, 1, '等待核查不得重新发起回读或上传');
  assert.equal(f.double.calls.publishBackupObjects, 1, '上传不得被重新发起');
  const retryEvents = f.events.filter((event) => event.type === 'PROGRESS'
    && String(event.payload?.stage || '').startsWith('自动重试'));
  assert.deepEqual(retryEvents, []);
});

test('鉴权与校验类永久错误不进入运行级自动重试', async (t) => {
  const permanentCases = [
    ['AUTH_REQUIRED', '会话已失效，重试同一凭据无意义'],
    ['INVALID_CONFIG', '任务配置无效'],
    ['CHECKSUM_MISMATCH', '对象摘要冲突'],
  ];
  for (const [code, message] of permanentCases) {
    const f = await statefulBackupFixture(t, {
      onLock: async () => { throw new AgentError(code, message, { retryable: true }); },
    });
    const stored = await f.runCommand({ runId: `run-permanent-${code.toLowerCase()}` });
    assert.equal(stored.state, 'FAILED', code);
    assert.equal(stored.result.error.code, code);
    assert.equal(f.double.calls.acquireBackupLock, 1, `${code} 不得自动重试`);
    const retryEvents = f.events.filter((event) => event.type === 'PROGRESS'
      && String(event.payload?.stage || '').startsWith('自动重试'));
    assert.deepEqual(retryEvents, [], `${code} 不得输出自动重试进度`);
  }
});

test('总重试时限超出后停止重试并按最后一次失败如实上报', async (t) => {
  let clock = 0;
  const now = () => (clock += 500);
  const f = await statefulBackupFixture(t, {
    onLock: async () => { throw new AgentError('UPSTREAM_ERROR', '模拟持续暂态失败', { retryable: true }); },
    now,
    config: { backupRetryAttempts: 5, backupRetryBaseMs: 0, backupRetryTotalMs: 1000 },
  });
  const stored = await f.runCommand();
  assert.equal(stored.state, 'FAILED');
  assert.equal(stored.result.error.code, 'UPSTREAM_ERROR');
  assert.ok(f.double.calls.acquireBackupLock >= 2, '时限生效前仍按暂态错误有限重试');
  assert.ok(f.double.calls.acquireBackupLock < 6, '总时限必须先于次数上限停止重试');
  const stages = f.events.map((event) => event.payload?.stage).filter((stage) => typeof stage === 'string');
  assert.ok(stages.includes('自动重试 1/5'), '首次失败后仍进入有限退避重试');
  assert.ok(stages.includes('自动重试时限已用尽'), '必须留下时限中止的进度证据');
  assert.ok(!stages.includes('自动重试 5/5'), '不得耗尽全部次数预算');
  for (const event of f.events) assert.equal(event.runId, 'run-stateful', '重试全程保留同一 runId');
});

test('退避等待期间重试窗口超限后不得再多发一次尝试', async (t) => {
  // 进度上报与退避等待本身消耗时间（此处用可注入时钟模拟）：预检通过并
  // 已播报重试意图后，若窗口在等待中闭合，必须在再次发起 directBackup 前
  // 复核中止，不得多发一次上传尝试。
  let clock = 0;
  const now = () => (clock += 600);
  const f = await statefulBackupFixture(t, {
    onLock: async () => { throw new AgentError('UPSTREAM_ERROR', '模拟持续暂态失败', { retryable: true }); },
    now,
    config: { backupRetryAttempts: 5, backupRetryBaseMs: 0, backupRetryTotalMs: 1000 },
  });
  const stored = await f.runCommand();
  assert.equal(stored.state, 'FAILED');
  assert.equal(stored.result.error.code, 'UPSTREAM_ERROR');
  assert.equal(f.double.calls.acquireBackupLock, 1, '等待后窗口闭合时不得再发起第二次尝试');
  const stages = f.events.map((event) => event.payload?.stage).filter((stage) => typeof stage === 'string');
  assert.ok(stages.includes('自动重试 1/5'), '预检通过时仍如实播报重试意图');
  assert.ok(stages.includes('自动重试时限已用尽'), '等待后超窗必须留下时限中止证据');
  assert.ok(!stages.includes('自动重试 2/5'), '超窗后不得再播报新的重试');
  for (const event of f.events) assert.equal(event.runId, 'run-stateful', '重试全程保留同一 runId');
});

test('普通暂态错误按有限次数自动重试后成功，全程保留同一 runId', async (t) => {
  let failures = 0;
  const f = await statefulBackupFixture(t, {
    onLock: async () => {
      failures += 1;
      if (failures === 1) throw new AgentError('UPSTREAM_ERROR', '首次暂态失败', { retryable: true });
    },
  });
  const stored = await f.runCommand();
  assert.equal(stored.state, 'SUCCEEDED', JSON.stringify(stored.result));
  assert.equal(f.double.calls.acquireBackupLock, 2);
  const stages = f.events.map((event) => event.payload?.stage).filter((stage) => typeof stage === 'string');
  assert.deepEqual(stages.filter((stage) => stage.startsWith('自动重试')), ['自动重试 1/2']);
  for (const event of f.events) assert.equal(event.runId, 'run-stateful', '重试全程保留同一 runId');
  const succeeded = f.events.find((event) => event.type === 'SUCCEEDED');
  assert.ok(succeeded);
  assert.ok(succeeded.payload.summary.includes('2 个对象'), '重试成功后摘要仍如实表述明文对象');
  assert.ok(!succeeded.payload.summary.includes('加密'));
});

test('等待人工确认的云盘计划不进入自动重试', async (t) => {
  const f = await statefulBackupFixture(t, {
    onLock: async () => {
      throw new AgentError('PROVIDER_CONFIRMATION_REQUIRED', '等待人工确认云盘写入计划', {
        phase: 'UPLOAD_OBJECTS', operationRef: 'op-retry-wait', planHash: 'hash-retry-wait',
        sideEffectState: 'NOT_EXECUTED',
      });
    },
  });
  const stored = await f.runCommand();
  assert.equal(stored.state, 'WAITING_CONFIRMATION', JSON.stringify(stored.result));
  assert.equal(f.double.calls.acquireBackupLock, 1, '等待错误不得自动重试');
  const stages = f.events.map((event) => event.payload?.stage).filter((stage) => typeof stage === 'string');
  assert.ok(!stages.some((stage) => stage.startsWith('自动重试')), '等待不得触发自动重试');
});

test('长任务阻塞主循环时独立保活仍持续心跳且不并发重复上报', async (t) => {
  const f = await agentFixture(t);
  let heartbeatCount = 0;
  let activeHeartbeats = 0;
  let maxActiveHeartbeats = 0;
  const controlClient = {
    async heartbeat() {
      heartbeatCount += 1;
      activeHeartbeats += 1;
      maxActiveHeartbeats = Math.max(maxActiveHeartbeats, activeHeartbeats);
      await delay(35);
      activeHeartbeats -= 1;
      return {};
    },
  };
  const agent = new BackupAgent({
    config: { ...f.config, pollIntervalMs: 20 }, controlClient,
  });
  await agent.init();
  await agent.state.saveIdentity({
    nodeId: f.config.nodeId, agentToken: 'x'.repeat(48), protocolVersion: '1.0',
    configVersion: 0, node: { id: f.config.nodeId, name: '长任务节点' }, enrolledAt: new Date().toISOString(),
  });
  let releaseLongTask;
  const longTask = new Promise(resolve => { releaseLongTask = resolve; });
  let markEntered;
  const entered = new Promise(resolve => { markEntered = resolve; });
  let first = true;
  agent.runOnce = async () => {
    if (first) {
      first = false;
      markEntered();
      await longTask;
    }
    return { online: true, outbox: 0 };
  };
  const running = agent.start();
  await entered;
  await delay(360);
  assert.ok(heartbeatCount >= 2, `长任务期间仅收到 ${heartbeatCount} 次心跳`);
  assert.equal(maxActiveHeartbeats, 1, '保活与主循环不得并发重复心跳');
  agent.stop();
  releaseLongTask();
  await running;
});

test('进度事件写入后立即发往控制面且保留中文阶段', async (t) => {
  const f = await agentFixture(t);
  const sent = [];
  const controlClient = {
    async sendEvents(nodeId, batchId, events) {
      sent.push(...events);
      return { results: events.map(event => ({ runId: event.runId, sequence: event.sequence, status: 'ACCEPTED' })) };
    },
  };
  const agent = new BackupAgent({ config: f.config, controlClient });
  await agent.init();
  await agent.reportRunProgress('run-progress-1', '正在上传备份数据', '正在上传备份对象并等待云端回执', {
    fileCount: 3, sizeBytes: 128,
  });
  assert.equal(sent.length, 1);
  assert.equal(sent[0].type, 'PROGRESS');
  assert.equal(sent[0].payload.stage, '正在上传备份数据');
  assert.equal(sent[0].payload.fileCount, 3);
  assert.equal(sent[0].payload.sizeBytes, 128);
  assert.equal(agent.state.snapshot().outbox.length, 0);
});

// ---------------------------------------------------------------------------
// P0-2 大目录超限：flushOutbox 稳定拆批/重试/旧积压事件，以及 includeObjects
// 大批次展开、逐对象摘要核验与截断回执。全部使用批次内合成数据。

async function seedOutboxEvent(agent, runId, sequence, type, payload) {
  return agent.state.mutate((draft) => {
    draft.runs[runId] = { runId, sequence, status: 'RUNNING', updatedAt: '2026-12-26T00:00:00.000Z' };
    draft.outbox.push({
      eventKey: `${runId}:${sequence}`,
      batchId: `seed-${runId}-${sequence}`,
      runId,
      sequence,
      type,
      occurredAt: '2026-12-26T00:00:00.000Z',
      payload,
    });
  });
}

function requestBodyBytes(attempt) {
  return Buffer.byteLength(JSON.stringify({
    nodeId: attempt.nodeId, batchId: attempt.batchId, events: attempt.events,
  }));
}

test('flushOutbox 按字节预算稳定拆批，逐事件确认只命中当前已发子批', async (t) => {
  const f = await agentFixture(t);
  const calls = [];
  const control = {
    async ackCommand() { return {}; },
    async sendEvents(nodeId, batchId, events) {
      calls.push({ nodeId, batchId, events });
      if (calls.length === 1) {
        // 首批响应额外声称接受了尚未发送的后批事件：不得据此删除未投递事件。
        return { results: [
          ...events.map(({ runId, sequence }) => ({ runId, sequence, status: 'ACCEPTED' })),
          { runId: 'run-big', sequence: 5, status: 'ACCEPTED' },
        ] };
      }
      // 后续批次对该事件如实返回 REJECTED：若首批的越批确认已误删它，
      // 这里将无法再次投递，最终 Outbox 断言会失败。
      return { results: events.map(({ runId, sequence }) => ({
        runId, sequence,
        status: runId === 'run-big' && sequence === 5 ? 'REJECTED' : 'ACCEPTED',
      })) };
    },
  };
  const agent = new BackupAgent({ config: f.config, controlClient: control });
  await agent.state.init();
  const big = (tag) => ({ blob: 'x'.repeat(2_500_000), tag });
  await seedOutboxEvent(agent, 'run-big', 1, 'STARTED', { message: '开始' });
  await seedOutboxEvent(agent, 'run-big', 2, 'SUCCEEDED', big(2));
  await seedOutboxEvent(agent, 'run-big', 3, 'SUCCEEDED', big(3));
  await seedOutboxEvent(agent, 'run-big', 4, 'PROGRESS', { stage: '阶段' });
  await seedOutboxEvent(agent, 'run-big', 5, 'SUCCEEDED', big(5));

  await agent.flushOutbox();
  assert.ok(calls.length >= 3, `多个大事件应拆成多批，实际 ${calls.length} 批`);
  for (const attempt of calls) {
    assert.ok(attempt.events.length <= 500, '每批事件数不得超过中心 500 上限');
    assert.ok(requestBodyBytes(attempt) <= 6 * 1024 * 1024, '每批请求体不得超过中心 6 MiB 上限');
  }
  assert.deepEqual(agent.state.snapshot().outbox.map((event) => event.eventKey), ['run-big:5'],
    '跨批误确认与 REJECTED 都不得删除未确认事件');

  // 剩余单事件重试：先丢响应再成功，重放必须复用同一批次内容与 batchId。
  const beforeRetry = calls.length;
  control.sendEvents = async (nodeId, batchId, events) => {
    calls.push({ nodeId, batchId, events });
    if (calls.length === beforeRetry + 1) throw new AgentError('CONTROL_UNREACHABLE', '注入响应丢失', { retryable: true });
    return { results: events.map(({ runId, sequence }) => ({ runId, sequence, status: 'DUPLICATE' })) };
  };
  await assert.rejects(agent.flushOutbox(), { code: 'CONTROL_UNREACHABLE' });
  await agent.flushOutbox();
  assert.equal(calls[beforeRetry].batchId, calls[beforeRetry + 1].batchId, '相同剩余列表重试必须复用 batchId');
  assert.deepEqual(calls[beforeRetry + 1].events, calls[beforeRetry].events);
  assert.equal(agent.state.snapshot().outbox.length, 0);
});

test('旧版可接受大事件原样重放：内容一致、不按新预算缩减', async (t) => {
  const f = await agentFixture(t);
  const attempts = [];
  const control = {
    async ackCommand() { return {}; },
    async sendEvents(nodeId, batchId, events) {
      attempts.push({ nodeId, batchId, events });
      // 首次响应丢失：服务端可能已经持久接收该事件，重放必须逐字节一致。
      if (attempts.length === 1) throw new AgentError('CONTROL_UNREACHABLE', '注入 ACK 丢失', { retryable: true });
      return { results: events.map(({ runId, sequence }) => ({ runId, sequence, status: 'DUPLICATE' })) };
    },
  };
  const agent = new BackupAgent({ config: f.config, controlClient: control });
  await agent.state.init();
  // 8000 条、约 2.6 MiB：条目 <1 万且单事件含包络 <6 MiB，中心可接受。
  const objects = Array.from({ length: 8000 }, (_, index) => {
    const hex = String(index).padStart(64, '0');
    return {
      id: `objects/ab/cd/${hex}.bin`, name: `${hex}.bin`, path: `objects/ab/cd/${hex}.bin`,
      kind: 'object', sha256: `sha256:${'a'.repeat(64)}`, sizeBytes: 40,
    };
  });
  await seedOutboxEvent(agent, 'run-legacy-ok', 1, 'SUCCEEDED', {
    versionId: 'run-legacy-ok', createdAt: '2026-12-26T00:00:00.000Z', sizeBytes: 1, fileCount: 8000,
    verification: '强核验', manifestDigest: `sha256:${'c'.repeat(64)}`, summary: '旧版事件',
    manifest: [], objects, objectsTruncated: false,
  });

  await assert.rejects(agent.flushOutbox(), { code: 'CONTROL_UNREACHABLE' });
  await agent.flushOutbox();
  assert.equal(attempts.length, 2);
  assert.deepEqual(attempts[1].events, attempts[0].events, '重放内容必须与首次完全一致');
  assert.equal(attempts[1].batchId, attempts[0].batchId);
  for (const attempt of attempts) {
    assert.ok(requestBodyBytes(attempt) < 6 * 1024 * 1024, '单事件含包络必须小于 6 MiB');
  }
  const replayed = attempts[1].events.at(-1).payload;
  assert.equal(replayed.objects.length, 8000, '可接受事件不得被缩减');
  assert.equal(replayed.objectsTruncated, false, '可接受事件不得被改写截断标记');
  assert.equal(agent.state.snapshot().outbox.length, 0);
});

test('旧版绝无可能被接受的事件在途有界化并保留真实完整证据', async (t) => {
  const f = await agentFixture(t);
  const cases = [
    { label: '条目超 1 万', count: 30_000, pad: 56, sizeBytes: 40 },
    { label: '单事件含包络超 6 MiB', count: 9_000, pad: 620, sizeBytes: 40 },
  ];
  for (const { label, count, pad, sizeBytes } of cases) {
    const received = [];
    const control = {
      async ackCommand() { return {}; },
      async sendEvents(nodeId, batchId, events) {
        received.push(...events);
        return { results: events.map(({ runId, sequence }) => ({ runId, sequence, status: 'ACCEPTED' })) };
      },
    };
    const agent = new BackupAgent({ config: f.config, controlClient: control });
    await agent.state.init();
    const objects = Array.from({ length: count }, (_, index) => ({
      id: `objects/ab/cd/${'a'.repeat(pad)}${index}.bin`, name: `${index}.bin`,
      path: `objects/ab/cd/${'a'.repeat(pad)}${index}.bin`,
      kind: 'object', sha256: `sha256:${'a'.repeat(64)}`, sizeBytes,
    }));
    await seedOutboxEvent(agent, `run-legacy-${count}`, 1, 'SUCCEEDED', {
      versionId: `run-legacy-${count}`, createdAt: '2026-12-26T00:00:00.000Z', sizeBytes: 1, fileCount: count,
      verification: '强核验', manifestDigest: `sha256:${'c'.repeat(64)}`, summary: '旧版超限事件',
      manifest: [], objects, objectsTruncated: false,
    });
    assert.equal(agent.state.snapshot().outbox[0].payload.objects.length, count, '持久化事件在缩减前保持原样');

    await agent.flushOutbox();
    assert.equal(received.length, 1, label);
    const payload = received[0].payload;
    assert.ok(payload.objects.length <= 10_000, `${label}：缩减后条目不得超过 1 万`);
    assert.ok(payload.objects.length < count, `${label}：必须实际缩减`);
    assert.equal(payload.objectsTruncated, true, `${label}：必须如实置截断标记`);
    assert.equal(payload.objectsTotal, count, `${label}：完整总数证据保留`);
    assert.match(payload.objectsDigest, /^sha256:[a-f0-9]{64}$/, `${label}：完整摘要证据保留`);
    assert.equal(payload.objectsBytes, count * sizeBytes, `${label}：完整字节证据保留`);
    assert.ok(requestBodyBytes({ nodeId: f.config.nodeId, batchId: `outbox-v1-${'0'.repeat(64)}`, events: received }) <= 6 * 1024 * 1024,
      `${label}：缩减后单事件含包络必须可投递`);
    assert.equal(agent.state.snapshot().outbox.length, 0, `${label}：投递后清空 Outbox`);
  }
});

/**
 * 构造合成加密批次仓库：descriptor.json + 真实密封的加密清单对象 +
 * 可选的真实对象文件。对象内容为合成数据（不含任何真实业务数据或凭据），
 * 清单按 local-fs 备份格式构建，用于验证 includeObjects 展开与整批下载。
 */
async function buildSyntheticRepository({ base, fileCount, writeObjects = true, versionId = 'run-synth' }) {
  const repositoryRoot = path.join(base, 'repository');
  const masterKey = Buffer.alloc(32, 5);
  const nodeId = 'node-synth';
  const taskId = 'task-synth';
  const provider = await LocalFsProvider.open(repositoryRoot);
  const dek = randomBytes(32);
  const manifestContext = encryptionContext({ nodeId, taskId, runId: versionId, versionId, role: 'manifest', relativePath: '' });
  const entries = [];
  const objectFacts = [];
  for (let index = 0; index < fileCount; index += 1) {
    const content = Buffer.from(`synthetic-object-${index}`, 'utf8');
    const hex = createHash('sha256').update(content).digest('hex');
    const objectRef = `objects/${hex.slice(0, 2)}/${hex.slice(2, 4)}/${hex}.bin`;
    if (writeObjects) {
      await mkdir(path.dirname(path.join(repositoryRoot, objectRef)), { recursive: true, mode: 0o700 });
      await writeFile(path.join(repositoryRoot, objectRef), content);
    }
    entries.push({
      type: 'file',
      path: `data/file-${index}.txt`,
      size: content.length,
      plaintextDigest: `sha256:${hex}`,
      objectRef,
      ciphertextDigest: `sha256:${hex}`,
      ciphertextSize: content.length,
      mode: 0o644,
      mtimeMs: 1000,
    });
    objectFacts.push({ objectRef, sizeBytes: content.length, sha256: `sha256:${hex}` });
  }
  const manifest = {
    format: 'backup-format/1',
    encrypted: true,
    encryption: 'AES-256-GCM',
    versionId,
    runId: versionId,
    nodeId,
    taskId,
    createdAt: '2026-12-26T00:00:00.000Z',
    consistency: 'BEST_EFFORT',
    filterStats: {},
    entries,
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest));
  const manifestDigest = `sha256:${createHash('sha256').update(manifestBytes).digest('hex')}`;
  const manifestReceipt = await provider.encryptBuffer({ value: manifestBytes, dek, context: manifestContext });
  const wrappedKey = wrapDataKey(masterKey, dek, manifestContext, manifestDigest);
  const descriptor = {
    format: 'backup-descriptor/1',
    encrypted: true,
    encryption: 'AES-256-GCM',
    versionId,
    runId: versionId,
    nodeId,
    taskId,
    targetSubdirectory: '',
    createdAt: manifest.createdAt,
    manifestDigest,
    manifest: {
      objectRef: manifestReceipt.objectRef,
      ciphertextDigest: manifestReceipt.ciphertextDigest,
      ciphertextSize: manifestReceipt.ciphertextSize,
      manifestDigest,
    },
    wrappedKey,
    fileCount: entries.length,
    sizeBytes: entries.reduce((total, entry) => total + entry.size, 0),
    verification: '强核验',
    verificationLevel: 'FULL_READBACK_SHA256',
  };
  await mkdir(path.join(repositoryRoot, 'versions', versionId), { recursive: true, mode: 0o700 });
  await writeFile(path.join(repositoryRoot, 'versions', versionId, 'descriptor.json'), JSON.stringify(descriptor));
  return { repositoryRoot, masterKey, manifestBytes, manifestReceipt, objectFacts, descriptor };
}

function downloadControlStub(acks) {
  return {
    async ackCommand(id, body) {
      acks.push({ id, status: body.status, message: body.message, payload: body.payload || {} });
      return {};
    },
    async sendEvents() { return { results: [] }; },
  };
}

test('includeObjects 展开读取 16–64 MiB 加密清单且不再限制 500 对象', async (t) => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-expand-64m-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const versionId = 'run-expand-64m';
  const batch = await buildSyntheticRepository({ base, fileCount: 90_000, writeObjects: false, versionId });
  assert.ok(batch.manifestBytes.length > 16 * 1024 * 1024, '合成清单必须大于旧的 16 MiB 读取上限');
  assert.ok(batch.manifestBytes.length <= 64 * 1024 * 1024, '合成清单必须不超过写入侧 64 MiB 上限');
  const agent = new BackupAgent({
    config: {
      controlUrl: 'http://control.invalid', nodeId: 'node-synth',
      stateDir: path.join(base, 'state'), sourceRoots: [path.join(base, 'source')],
      repositoryRoot: batch.repositoryRoot, restoreRoot: path.join(base, 'restore'),
      downloadRoot: path.join(base, 'downloads'), masterKey: batch.masterKey, agentVersion: '0.2.6',
      requestTimeoutMs: 1000, pollIntervalMs: 100, spoolReservedBytes: 0,
    },
    controlClient: downloadControlStub([]),
  });
  await agent.state.init();
  const started = Date.now();
  const expanded = await agent.expandRestoreDownloadBatch('local-fs', { rootRef: batch.repositoryRoot }, versionId, [
    { name: 'descriptor.json', path: `versions/${versionId}/descriptor.json` },
  ]);
  assert.ok(Date.now() - started < 60_000, '大清单展开必须保持线性');
  assert.equal(expanded.length, 90_000 + 2, 'descriptor + 清单 + 全部文件对象');
  assert.equal(expanded[0].name, 'descriptor.json');
  assert.equal(expanded[1].name, batch.manifestReceipt.objectRef);
  assert.equal(expanded[1].sha256, batch.manifestReceipt.ciphertextDigest);
  assert.equal(expanded[1].sizeBytes, batch.manifestReceipt.ciphertextSize);
  const withDigest = expanded.filter((file) => file.sha256);
  assert.equal(withDigest.length, 90_001, '除 descriptor 外全部携带期望密文摘要');
  for (const file of withDigest) {
    assert.match(file.sha256, /^sha256:[a-f0-9]{64}$/);
    assert.ok(Number.isSafeInteger(file.sizeBytes));
  }
});

test('整批下载超过 500 对象逐对象密文摘要核验，完整回执无截断标记', async (t) => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-download-600-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const versionId = 'run-download-600';
  const batch = await buildSyntheticRepository({ base, fileCount: 600, versionId });
  const downloadRoot = path.join(base, 'downloads');
  const acks = [];
  const agent = new BackupAgent({
    config: {
      controlUrl: 'http://control.invalid', nodeId: 'node-synth',
      stateDir: path.join(base, 'state'), sourceRoots: [path.join(base, 'source')],
      repositoryRoot: batch.repositoryRoot, restoreRoot: path.join(base, 'restore'),
      downloadRoot, masterKey: batch.masterKey, agentVersion: '0.2.6',
      requestTimeoutMs: 1000, pollIntervalMs: 100, spoolReservedBytes: 0,
    },
    controlClient: downloadControlStub(acks),
  });
  await agent.state.init();
  await agent.processCommand({
    id: `cmd-${versionId}`,
    type: 'RESTORE_DOWNLOAD',
    payload: {
      restoreJobId: `job-${versionId}`, versionId, runId: versionId, taskId: 'task-synth',
      downloadOnly: true, provider: 'local-fs', includeObjects: true,
      targetPath: 'batch-600', targetRoot: downloadRoot, rootRef: batch.repositoryRoot,
      files: [{ name: 'descriptor.json', path: `versions/${versionId}/descriptor.json` }],
    },
  });
  const ack = acks.find((item) => item.status === 'COMPLETED');
  assert.ok(ack, `下载应完成，实际: ${JSON.stringify(acks.map((a) => [a.status, a.message]))}`);
  assert.equal(ack.payload.files.length, 602, '600 文件对象 + descriptor + 清单');
  assert.equal(ack.payload.filesTruncated, undefined, '回执在预算内不得携带截断标记');
  const expectedBytes = ack.payload.bytesTotal;
  let sum = 0;
  for (const file of ack.payload.files) {
    const repositoryFile = path.join(batch.repositoryRoot, file.repositoryPath);
    const landed = await readFile(file.path);
    const original = await readFile(repositoryFile);
    assert.deepEqual(landed, original, `${file.repositoryPath} 必须与仓库原对象字节一致`);
    assert.equal(file.sizeBytes, original.length);
    sum += file.sizeBytes;
  }
  assert.equal(expectedBytes, sum, '完整回执总字节等于全部文件合计');

  // 破坏一个对象：整批逐对象密文摘要核验必须拒绝，不得伪报成功。
  const tampered = path.join(batch.repositoryRoot, batch.objectFacts[3].objectRef);
  const bytes = await readFile(tampered);
  bytes[0] ^= 0xff;
  await writeFile(tampered, bytes);
  const acks2 = [];
  const agent2 = new BackupAgent({
    config: {
      controlUrl: 'http://control.invalid', nodeId: 'node-synth',
      stateDir: path.join(base, 'state-2'), sourceRoots: [path.join(base, 'source')],
      repositoryRoot: batch.repositoryRoot, restoreRoot: path.join(base, 'restore'),
      downloadRoot: path.join(base, 'downloads-2'), masterKey: batch.masterKey, agentVersion: '0.2.6',
      requestTimeoutMs: 1000, pollIntervalMs: 100, spoolReservedBytes: 0,
    },
    controlClient: downloadControlStub(acks2),
  });
  await agent2.state.init();
  await agent2.processCommand({
    id: `cmd-${versionId}-tamper`,
    type: 'RESTORE_DOWNLOAD',
    payload: {
      restoreJobId: `job-${versionId}-tamper`, versionId, runId: versionId, taskId: 'task-synth',
      downloadOnly: true, provider: 'local-fs', includeObjects: true,
      targetPath: 'batch-tamper', targetRoot: path.join(base, 'downloads-2'), rootRef: batch.repositoryRoot,
      files: [{ name: 'descriptor.json', path: `versions/${versionId}/descriptor.json` }],
    },
  });
  const failed = acks2.find((item) => item.status === 'FAILED');
  assert.ok(failed, '对象被篡改时必须如实失败');
  assert.equal(failed.payload.error.code, 'DOWNLOAD_INCOMPLETE');
  assert.equal(failed.payload.missing[0].code, 'CHECKSUM_MISMATCH', '逐对象密文摘要核验必须命中');
});

test('超大批整批下载回报截断回执：filesTotal 与全量证据摘要如实标记', async (t) => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-download-10k-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const versionId = 'run-download-10k';
  const fileCount = 10_001;
  const batch = await buildSyntheticRepository({ base, fileCount, versionId });
  const downloadRoot = path.join(base, 'downloads');
  const acks = [];
  const agent = new BackupAgent({
    config: {
      controlUrl: 'http://control.invalid', nodeId: 'node-synth',
      stateDir: path.join(base, 'state'), sourceRoots: [path.join(base, 'source')],
      repositoryRoot: batch.repositoryRoot, restoreRoot: path.join(base, 'restore'),
      downloadRoot, masterKey: batch.masterKey, agentVersion: '0.2.6',
      requestTimeoutMs: 1000, pollIntervalMs: 100, spoolReservedBytes: 0,
    },
    controlClient: downloadControlStub(acks),
  });
  await agent.state.init();
  await agent.processCommand({
    id: `cmd-${versionId}`,
    type: 'RESTORE_DOWNLOAD',
    payload: {
      restoreJobId: `job-${versionId}`, versionId, runId: versionId, taskId: 'task-synth',
      downloadOnly: true, provider: 'local-fs', includeObjects: true,
      targetPath: 'batch-10k', targetRoot: downloadRoot, rootRef: batch.repositoryRoot,
      files: [{ name: 'descriptor.json', path: `versions/${versionId}/descriptor.json` }],
    },
  });
  const ack = acks.find((item) => item.status === 'COMPLETED');
  assert.ok(ack, `超大批下载应完成，实际: ${JSON.stringify(acks.map((a) => [a.status, a.message]))}`);
  const files = ack.payload.files;
  assert.ok(files.length <= 10_000, '回执条目不超过中心 1 万上限');
  assert.equal(files.length < fileCount + 2, true, '必须实际截断');
  assert.equal(ack.payload.filesTruncated, true);
  assert.equal(ack.payload.filesTotal, fileCount + 2);
  assert.equal(ack.payload.filesOmitted, fileCount + 2 - files.length);
  assert.equal(files[0].name, 'descriptor.json');
  const reportedBytes = files.reduce((total, file) => total + file.sizeBytes, 0);
  assert.ok(ack.payload.bytesTotal > reportedBytes, '总字节必须是全量字节数而非前缀合计');
  // 全量证据摘要：descriptor 之外的落地对象按 [path, sizeBytes, sha256] 投影。
  const descriptorStat = await readFile(path.join(batch.repositoryRoot, 'versions', versionId, 'descriptor.json'));
  const expectedRecords = [
    [batch.manifestReceipt.objectRef, batch.manifestReceipt.ciphertextSize, batch.manifestReceipt.ciphertextDigest],
    ...batch.objectFacts.map((fact) => [fact.objectRef, fact.sizeBytes, fact.sha256]),
  ];
  assert.equal(ack.payload.filesDigest, objectsEvidenceDigest(expectedRecords));
  assert.equal(ack.payload.bytesTotal, batch.manifestReceipt.ciphertextSize
    + batch.objectFacts.reduce((total, fact) => total + fact.sizeBytes, 0)
    + descriptorStat.length, '总字节等于证据字节合计加 descriptor 实际大小');
  // 已回报文件仍逐对象与仓库原对象一致。
  for (const file of files.slice(0, 50)) {
    assert.deepEqual(await readFile(file.path), await readFile(path.join(batch.repositoryRoot, file.repositoryPath)));
  }
  const allLanded = await readdir(path.join(downloadRoot, 'batch-10k'), { recursive: true });
  assert.ok(allLanded.filter((name) => name.endsWith('.bin')).length > 10_000, '全部对象仍实际落盘');
});
