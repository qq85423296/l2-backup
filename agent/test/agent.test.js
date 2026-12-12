import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { DatabaseSync } from 'node:sqlite';
import { BackupAgent } from '../src/agent.js';
import { StateStore } from '../src/state.js';
import { AgentError } from '../src/errors.js';
import { loadAgentConfig } from '../src/config.js';
import { directBackup } from '../src/backup.js';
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
