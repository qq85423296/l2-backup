import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { previewSources } from '../src/scan-preview.js';
import { BackupAgent } from '../src/agent.js';
import { StateStore } from '../src/state.js';

async function fixture(t) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-scan-preview-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const sourceRoot = path.join(base, 'source');
  const stateDir = path.join(base, 'state');
  const repositoryRoot = path.join(base, 'repository');
  const restoreRoot = path.join(base, 'restore');
  await mkdir(path.join(sourceRoot, 'nested'), { recursive: true });
  await writeFile(path.join(sourceRoot, 'a.txt'), 'alpha');
  await writeFile(path.join(sourceRoot, 'nested', '空文件.bin'), Buffer.alloc(0));
  return { base, sourceRoot, stateDir, repositoryRoot, restoreRoot };
}

test('扫描预览返回真实清单与预算，不读取内容或创建备份版本', async (t) => {
  const f = await fixture(t);
  const result = await previewSources({ sourcePaths: [f.sourceRoot], sourceRoots: [f.sourceRoot], maxFiles: 10, maxBytes: 100 });
  assert.equal(result.fileCount, 2);
  assert.equal(result.totalBytes, 5);
  assert.equal(result.directoryCount, 2);
  assert.ok(result.entries.some((entry) => entry.path.endsWith('/nested/空文件.bin') && entry.sizeBytes === 0));
  assert.ok(result.entries.every((entry) => !('absolute' in entry) && !('scanStat' in entry)));
  await assert.rejects(readFile(path.join(f.base, 'repository', 'descriptor.json')), { code: 'ENOENT' });
});

test('扫描预算、符号链接和私有目录重叠均失败关闭', async (t) => {
  const f = await fixture(t);
  await assert.rejects(previewSources({ sourcePaths: [f.sourceRoot], sourceRoots: [f.sourceRoot], maxFiles: 1 }), { code: 'SCAN_BUDGET_EXCEEDED' });
  await assert.rejects(previewSources({ sourcePaths: [f.sourceRoot], sourceRoots: [f.sourceRoot], maxBytes: 4 }), { code: 'SCAN_BUDGET_EXCEEDED' });
  await symlink(path.join(f.sourceRoot, 'a.txt'), path.join(f.sourceRoot, 'link.txt'));
  await assert.rejects(previewSources({ sourcePaths: [f.sourceRoot], sourceRoots: [f.sourceRoot] }), { code: 'SYMLINK_NOT_ALLOWED' });
  await assert.rejects(previewSources({ sourcePaths: [f.sourceRoot], sourceRoots: [f.sourceRoot], excludedRoots: [f.sourceRoot] }), { code: 'UNSAFE_SOURCE_OVERLAP' });
});

test('SCAN_PREVIEW 命令持久化真实结果并ACK，不进入备份运行', async (t) => {
  const f = await fixture(t);
  const state = await new StateStore(f.stateDir).init();
  const acks = [];
  const agent = new BackupAgent({
    config: { stateDir: f.stateDir, nodeId: 'node-scan', sourceRoots: [f.sourceRoot], repositoryRoot: f.repositoryRoot, restoreRoot: f.restoreRoot },
    stateStore: state,
    provider: { type: 'local-fs' },
    controlClient: { ackCommand: async (id, payload) => { acks.push({ id, payload }); return {}; } },
  });
  await agent.processCommand({ id: 'scan-command-1', type: 'SCAN_PREVIEW', payload: { sourcePaths: [f.sourceRoot], maxFiles: 10, maxBytes: 100 } });
  const stored = state.getCommand('scan-command-1');
  assert.equal(stored.state, 'SUCCEEDED');
  assert.equal(stored.result.fileCount, 2);
  assert.equal(stored.result.totalBytes, 5);
  assert.equal(Object.keys(state.snapshot().runs).length, 0);
  assert.equal(state.snapshot().outbox.length, 0);
  assert.equal(acks.at(-1).payload.status, 'COMPLETED');
});
