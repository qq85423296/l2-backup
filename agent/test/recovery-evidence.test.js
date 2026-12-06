import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { DatabaseSync } from 'node:sqlite';
import { BackupAgent } from '../src/agent.js';
import { StateStore } from '../src/state.js';

async function fixture(t) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-recovery-evidence-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const stateDir = path.join(base, 'state');
  const restoreRoot = path.join(base, 'restore');
  const target = path.join(restoreRoot, 'job-1');
  await mkdir(path.join(target, 'db'), { recursive: true });
  const db = new DatabaseSync(path.join(target, 'db', 'app.db'));
  db.exec('CREATE TABLE evidence(id INTEGER PRIMARY KEY, value TEXT); INSERT INTO evidence(value) VALUES(\'ok\')');
  db.close();
  await writeFile(path.join(target, 'index.html'), '<html>real restored website</html>');
  const state = await new StateStore(stateDir).init();
  await state.receiveCommand({ id: 'restore-command', type: 'RESTORE', payload: { restoreJobId: 'job-1', targetPath: 'job-1' } });
  await state.beginCommand('restore-command');
  await state.finishCommand('restore-command', { succeeded: true, result: { status: 'PENDING_REVIEW' } });
  const acks = [];
  const agent = new BackupAgent({
    config: { stateDir, nodeId: 'node-evidence', sourceRoots: [base], repositoryRoot: path.join(base, 'repository'), restoreRoot },
    stateStore: state,
    provider: { type: 'local-fs' },
    controlClient: { ackCommand: async (id, payload) => { acks.push({ id, payload }); return {}; } },
  });
  return { base, state, agent, acks, target };
}

test('SQLite只读完整性和网站文件摘要在真实暂存目录执行并ACK', async (t) => {
  const f = await fixture(t);
  await f.agent.processCommand({
    id: 'evidence-sqlite', type: 'RECOVERY_EVIDENCE',
    payload: { evidenceId: 'ev-1', restoreJobId: 'job-1', targetPath: 'job-1', evidenceType: 'sqlite-integrity', input: { databasePath: 'db/app.db' } },
  });
  const sqlite = f.state.getCommand('evidence-sqlite');
  assert.equal(sqlite.state, 'SUCCEEDED');
  assert.equal(sqlite.result.result, 'PASS');
  assert.deepEqual(sqlite.result.report.integrityCheck, ['ok']);
  assert.equal(sqlite.result.report.readOnly, true);

  await f.agent.processCommand({
    id: 'evidence-site', type: 'RECOVERY_EVIDENCE',
    payload: { evidenceId: 'ev-2', restoreJobId: 'job-1', targetPath: 'job-1', evidenceType: 'website-structure', input: { files: ['index.html'] } },
  });
  const website = f.state.getCommand('evidence-site');
  assert.equal(website.state, 'SUCCEEDED');
  assert.equal(website.result.result, 'PASS');
  assert.equal(website.result.report.files[0].sizeBytes, Buffer.byteLength('<html>real restored website</html>'));
  assert.match(website.result.report.files[0].sha256, /^sha256:[a-f0-9]{64}$/);
  assert.equal(f.acks.at(-1).payload.status, 'COMPLETED');
});

test('恢复验证拒绝路径逃逸、不同恢复命令和缺失文件', async (t) => {
  const f = await fixture(t);
  await f.agent.processCommand({
    id: 'evidence-escape', type: 'RECOVERY_EVIDENCE',
    payload: { evidenceId: 'ev-3', restoreJobId: 'job-1', targetPath: 'job-1', evidenceType: 'sqlite-integrity', input: { databasePath: '../outside.db' } },
  });
  assert.equal(f.state.getCommand('evidence-escape').state, 'FAILED');
  assert.equal(f.state.getCommand('evidence-escape').result.result, 'ERROR');

  await f.agent.processCommand({
    id: 'evidence-mismatch', type: 'RECOVERY_EVIDENCE',
    payload: { evidenceId: 'ev-4', restoreJobId: 'job-1', targetPath: 'other', evidenceType: 'website-structure', input: { files: ['index.html'] } },
  });
  assert.equal(f.state.getCommand('evidence-mismatch').result.error.code, 'RESTORE_SCOPE_MISMATCH');

  await f.agent.processCommand({
    id: 'evidence-missing', type: 'RECOVERY_EVIDENCE',
    payload: { evidenceId: 'ev-5', restoreJobId: 'job-1', targetPath: 'job-1', evidenceType: 'website-structure', input: { files: ['missing.html'] } },
  });
  assert.equal(f.state.getCommand('evidence-missing').state, 'FAILED');
});
