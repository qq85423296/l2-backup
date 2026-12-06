import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { assertDirectoryCapacity } from '../src/capacity.js';
import { directBackup } from '../src/backup.js';
import { AgentError } from '../src/errors.js';

test('目录累计预算和非法容量参数失败关闭', async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'ydy-capacity-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(path.join(root, 'a.bin'), Buffer.alloc(5));
  await assertDirectoryCapacity({ root, additionalBytes: 5, maxBytes: 10, reservedBytes: 0 });
  await assert.rejects(assertDirectoryCapacity({ root, additionalBytes: 6, maxBytes: 10, reservedBytes: 0 }), { code: 'CAPACITY_EXCEEDED' });
  await assert.rejects(assertDirectoryCapacity({ root, additionalBytes: -1, maxBytes: 10 }), { code: 'INVALID_CONFIG' });
});

test('空目录和manifest写入前也执行容量检查', async (t) => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-empty-capacity-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const sourceRoot = path.join(base, 'source');
  await mkdir(sourceRoot, { recursive: true });
  let manifestCalls = 0;
  const provider = {
    root: path.join(base, 'repository'),
    async assertSpoolCapacity() { throw new AgentError('CAPACITY_EXCEEDED', '空目录预算不足'); },
    async readDescriptor() { throw new AgentError('VERSION_NOT_FOUND', '尚无版本'); },
    async encryptBuffer() { manifestCalls += 1; throw new Error('不应写入manifest'); },
  };
  await assert.rejects(directBackup({
    runId: 'empty-capacity-run', nodeId: 'node-capacity', taskId: 'task-capacity',
    sourcePaths: [sourceRoot], sourceRoots: [sourceRoot], repositoryRoot: provider.root,
    masterKey: `base64:${Buffer.alloc(32, 4).toString('base64')}`, provider,
  }), { code: 'CAPACITY_EXCEEDED' });
  assert.equal(manifestCalls, 0);
});

test('对象写入前容量拒绝不会调用加密或创建版本', async (t) => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-backup-capacity-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const sourceRoot = path.join(base, 'source');
  await mkdir(sourceRoot, { recursive: true });
  await writeFile(path.join(sourceRoot, 'source.txt'), 'source');
  let encryptCalls = 0;
  const provider = {
    root: path.join(base, 'repository'),
    async assertSpoolCapacity() { throw new AgentError('CAPACITY_EXCEEDED', '测试容量不足'); },
    async readDescriptor() { throw new AgentError('VERSION_NOT_FOUND', '尚无版本'); },
    async encryptObject() { encryptCalls += 1; throw new Error('不应执行'); },
  };
  await assert.rejects(directBackup({
    runId: 'capacity-run', nodeId: 'node-capacity', taskId: 'task-capacity',
    sourcePaths: [sourceRoot], sourceRoots: [sourceRoot], repositoryRoot: provider.root,
    masterKey: `base64:${Buffer.alloc(32, 4).toString('base64')}`, provider,
  }), { code: 'CAPACITY_EXCEEDED' });
  assert.equal(encryptCalls, 0);
});
