import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { BackupAgent } from '../src/agent.js';
import { StateStore } from '../src/state.js';
import { LocalFsProvider } from '../src/local-fs.js';
import { AgentError } from '../src/errors.js';
import { directBackup, verifyVersion } from '../src/backup.js';

async function fixture(t) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-offline-schedule-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const sourceRoot = path.join(base, 'source');
  const repositoryRoot = path.join(base, 'repository');
  const restoreRoot = path.join(base, 'restore');
  const stateDir = path.join(base, 'state');
  await mkdir(sourceRoot, { recursive: true });
  await writeFile(path.join(sourceRoot, 'offline.txt'), 'offline payload');
  const state = await new StateStore(stateDir).init();
  await state.saveIdentity({ nodeId: 'node-offline', agentToken: 'offline-token', protocolVersion: '1.0' });
  const now = Date.now();
  const due = new Date(now - 60 * 60 * 1000).toISOString();
  const expired = new Date(now - 73 * 60 * 60 * 1000).toISOString();
  await state.applyConfig({ configVersion: 1, validUntil: new Date(now + 72 * 60 * 60 * 1000).toISOString(), tasks: [
    { id: 'task-due', name: '租约内任务', sourcePaths: [sourceRoot], subdirectory: 'daily', configVersion: 1, enabled: true, nextRun: due },
    { id: 'task-expired', name: '超过租约任务', sourcePaths: [sourceRoot], subdirectory: 'daily', configVersion: 1, enabled: true, nextRun: expired },
  ] });
  const provider = await LocalFsProvider.open(repositoryRoot);
  const unreachable = async () => { throw new AgentError('CONTROL_UNREACHABLE', 'offline'); };
  const control = {
    registerOfflineRun: unreachable, sendEvents: unreachable, heartbeat: unreachable,
    pullConfig: unreachable, pullCommands: unreachable, ackCommand: unreachable,
  };
  const agent = new BackupAgent({
    config: {
      stateDir, nodeId: 'node-offline', sourceRoots: [sourceRoot], repositoryRoot, restoreRoot,
      masterKey: `base64:${Buffer.alloc(32, 9).toString('base64')}`, offlineLeaseHours: 72,
      maxBackupFiles: 100, maxBackupBytes: 1024 * 1024,
      healthFile: path.join(stateDir, 'health.json'), requestTimeoutMs: 1000,
    },
    stateStore: state,
    controlClient: control,
    provider,
  });
  return { base, sourceRoot, repositoryRoot, restoreRoot, stateDir, state, provider, agent, control, due, expired };
}

test('中心离线时仅执行租约内本地计划，结果保留Outbox且重连先登记', async (t) => {
  const f = await fixture(t);
  const first = await f.agent.runOnce();
  assert.equal(first.online, false);
  const commandId = `scheduled-command-task-due-${f.due.replaceAll(':', '-')}`;
  const command = f.state.getCommand(commandId);
  assert.equal(command.state, 'SUCCEEDED', JSON.stringify(command.result));
  assert.equal(command.payload.offline, true);
  assert.ok(f.state.snapshot().outbox.length > 0);
  const verified = await verifyVersion({ repositoryRoot: command.result.repositoryRoot, masterKey: f.agent.config.masterKey, versionId: command.runId });
  assert.equal(verified.fileCount, 1);
  assert.equal(f.state.getCommand(`scheduled-command-task-expired-${f.expired.replaceAll(':', '-')}`), null);

  const second = await f.agent.scheduleOfflineRuns();
  assert.equal(second.scheduled, 0);
  assert.ok(second.skipped.includes('task-expired:OFFLINE_LEASE_EXPIRED'));

  const registrations = [];
  f.control.registerOfflineRun = async payload => { registrations.push(payload); return { duplicate: false }; };
  const registered = await f.agent.registerOfflineRuns();
  assert.equal(registered.registered, 1);
  assert.equal(registrations[0].nodeId, 'node-offline');
  assert.equal(registrations[0].runId, command.runId);
  assert.equal(registrations[0].commandId, commandId);
  assert.equal(registrations[0].payload.occurrenceKey, `scheduled:${f.due}`);
});

test('中心validUntil或最后同步租约过期时不创建离线工作', async (t) => {
  const f = await fixture(t);
  const now = Date.now();
  await f.state.applyConfig({ configVersion: 1, validUntil: new Date(now - 1000).toISOString(), tasks: [
    { id: 'task-expired-config', sourcePaths: [f.sourceRoot], configVersion: 1, enabled: true, nextRun: new Date(now - 1000).toISOString() },
  ] });
  const result = await f.agent.scheduleOfflineRuns(now);
  assert.equal(result.scheduled, 0);
  assert.ok(result.skipped.includes('OFFLINE_CONFIG_EXPIRED'));
});

test('系统时间回拨到最后同步之前时拒绝离线新工作', async (t) => {
  const f = await fixture(t);
  const now = Date.now();
  await f.state.applyConfig({ configVersion: 1, validUntil: new Date(now + 72 * 60 * 60 * 1000).toISOString(), tasks: [
    { id: 'task-clock-rollback', sourcePaths: [f.sourceRoot], configVersion: 1, enabled: true, nextRun: new Date(now - 1000).toISOString() },
  ] });
  const result = await f.agent.scheduleOfflineRuns(now - 60 * 60 * 1000);
  assert.equal(result.scheduled, 0);
  assert.ok(result.skipped.includes('OFFLINE_CONFIG_EXPIRED'));
});

test('真实备份路径执行文件数和字节预算，超限不提交版本', async (t) => {
  const f = await fixture(t);
  await writeFile(path.join(f.sourceRoot, 'second.txt'), 'second');
  await assert.rejects(directBackup({
    runId: 'budget-run', nodeId: 'node-offline', taskId: 'task-budget',
    sourcePaths: [f.sourceRoot], sourceRoots: [f.sourceRoot], repositoryRoot: f.repositoryRoot,
    masterKey: f.agent.config.masterKey, maxFiles: 1,
  }), { code: 'SCAN_BUDGET_EXCEEDED' });
  await assert.rejects(readFile(path.join(f.repositoryRoot, 'versions', 'budget-run', 'descriptor.json')), { code: 'ENOENT' });
});
