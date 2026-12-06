import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { mkdir, mkdtemp, rm, utimes, writeFile } from 'node:fs/promises';
import { compileGlob, normalizeFilters } from '../src/config.js';
import { previewSources } from '../src/scan-preview.js';
import { directBackup, publicVersion, verifyVersion } from '../src/backup.js';

async function fixture(t) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-filters-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const sourceRoot = path.join(base, 'source');
  await mkdir(path.join(sourceRoot, 'nested'), { recursive: true });
  await mkdir(path.join(sourceRoot, 'cache'), { recursive: true });
  await writeFile(path.join(sourceRoot, 'keep.txt'), 'keep');
  await writeFile(path.join(sourceRoot, 'nested', 'note.txt'), 'abc');
  await writeFile(path.join(sourceRoot, 'nested', 'skip.log'), 'x');
  await writeFile(path.join(sourceRoot, 'large.txt'), '0123456789');
  await writeFile(path.join(sourceRoot, 'cache', 'secret.txt'), 'private');
  return {
    base,
    sourceRoot,
    repositoryRoot: path.join(base, 'repository'),
    masterKey: `base64:${Buffer.alloc(32, 21).toString('base64')}`,
  };
}

test('安全 glob 支持 **/*/?、零层目录和正则字面量，拒绝危险模式', () => {
  assert.equal(compileGlob('**/*')('root.txt'), true);
  assert.equal(compileGlob('**/*')('a/b/c.txt'), true);
  assert.equal(compileGlob('*.txt')('root.txt'), true);
  assert.equal(compileGlob('*.txt')('nested/root.txt'), false);
  assert.equal(compileGlob('**/*.txt')('root.txt'), true);
  assert.equal(compileGlob('a/**/b?.txt')('a/b1.txt'), true);
  assert.equal(compileGlob('a/**/b?.txt')('a/x/y/b2.txt'), true);
  assert.equal(compileGlob('a*b*c?.txt')('a12b34c5.txt'), true);
  assert.equal(compileGlob('a*b*c?.txt')('a12b34c55.txt'), false);
  assert.equal(compileGlob('literal[1].txt')('literal[1].txt'), true);
  assert.equal(compileGlob('literal[1].txt')('literal1.txt'), false);
  assert.equal(compileGlob('cache/**')('cache'), true);
  for (const pattern of ['/absolute/**', '../escape', 'a//b', 'a\\b', 'bad\0path']) {
    assert.throws(() => compileGlob(pattern), { code: 'INVALID_CONFIG' });
  }
  assert.deepEqual(normalizeFilters().include, ['**/*']);
  assert.deepEqual(normalizeFilters().exclude, []);
  assert.deepEqual(normalizeFilters({ include: [] }).include, []);
  assert.throws(() => normalizeFilters({ maxFileSizeBytes: -1 }), { code: 'INVALID_CONFIG' });
  assert.throws(() => normalizeFilters({ watchEnabled: 1 }), { code: 'INVALID_CONFIG' });
});

test('预览按 source 内 POSIX 相对路径过滤，超限和未稳定文件跳过且统计可见', async (t) => {
  const f = await fixture(t);
  const old = new Date('2020-01-01T00:00:00Z');
  for (const file of ['keep.txt', 'nested/note.txt', 'nested/skip.log', 'large.txt', 'cache/secret.txt']) {
    await utimes(path.join(f.sourceRoot, file), old, old);
  }
  await writeFile(path.join(f.sourceRoot, 'new.txt'), 'new');
  const result = await previewSources({
    sourcePaths: [f.sourceRoot],
    sourceRoots: [f.sourceRoot],
    filters: {
      include: ['**/*'],
      exclude: ['**/*.log', 'cache/**'],
      maxFileSizeBytes: 5,
      stableWindowMs: 60_000,
    },
  });
  assert.equal(result.fileCount, 2);
  assert.equal(result.totalBytes, 7);
  assert.deepEqual(result.entries.filter((entry) => entry.type === 'file').map((entry) => entry.path), [
    'source/keep.txt', 'source/nested/note.txt',
  ]);
  assert.equal(result.filterStats.excludedExcludeCount, 1);
  assert.equal(result.filterStats.excludedDirectoryCount, 1);
  assert.equal(result.filterStats.oversizedFileCount, 1);
  assert.equal(result.filterStats.oversizedBytes, 10);
  assert.equal(result.filterStats.unstableFileCount, 1);
  assert.equal(result.filterStats.unstableBytes, 3);
  assert.equal(result.skipped.fileCount, 3);
  assert.equal(result.truncated, false);
});

test('真实备份复用同一过滤与超限统计，不把跳过误报为任务失败', async (t) => {
  const f = await fixture(t);
  const old = new Date('2020-01-01T00:00:00Z');
  await utimes(path.join(f.sourceRoot, 'keep.txt'), old, old);
  await utimes(path.join(f.sourceRoot, 'nested', 'note.txt'), old, old);
  const firstNow = Date.now();
  await writeFile(path.join(f.sourceRoot, 'new.txt'), 'new');
  const filters = {
    include: ['**/*.txt'],
    exclude: ['cache/**'],
    maxFileSizeBytes: 5,
    stableWindowMs: 30,
  };
  const first = await directBackup({
    runId: 'run-filtered', nodeId: 'node-filter', taskId: 'task-filter',
    sourcePaths: [f.sourceRoot], sourceRoots: [f.sourceRoot], repositoryRoot: f.repositoryRoot,
    masterKey: f.masterKey, filters, now: () => firstNow,
  });
  assert.equal(first.fileCount, 2);
  assert.equal(first.summary.filterStats.oversizedFileCount, 1);
  assert.equal(first.summary.filterStats.unstableFileCount, 1);
  const verified = await verifyVersion({
    repositoryRoot: f.repositoryRoot, masterKey: f.masterKey, versionId: 'run-filtered',
  });
  assert.deepEqual(verified.manifest.entries.filter((entry) => entry.type === 'file').map((entry) => entry.path), [
    'source/keep.txt', 'source/nested/note.txt',
  ]);
  assert.equal(verified.summary.filterStats.oversizedBytes, 10);

  const second = await directBackup({
    runId: 'run-filtered-stable', nodeId: 'node-filter', taskId: 'task-filter',
    sourcePaths: [f.sourceRoot], sourceRoots: [f.sourceRoot], repositoryRoot: f.repositoryRoot,
    masterKey: f.masterKey, filters, now: () => firstNow + 1000,
  });
  assert.equal(second.fileCount, 3);
  assert.equal(second.summary.filterStats.unstableFileCount, 0);
});

test('真实事件清单有 10k 截断标记且不泄露内部对象引用', () => {
  const entries = Array.from({ length: 10001 }, (_, index) => ({
    type: 'file', path: `data/file-${index}.txt`, size: 1,
    plaintextDigest: `sha256:${'a'.repeat(64)}`, objectRef: `objects/private-${index}`,
    ciphertextDigest: `sha256:${'b'.repeat(64)}`, ciphertextSize: 99, mode: 420, mtimeMs: 1,
  }));
  const result = publicVersion({
    versionId: 'run-manifest-cap', runId: 'run-manifest-cap', nodeId: 'node', taskId: 'task',
    createdAt: new Date().toISOString(), sizeBytes: 1, fileCount: entries.length,
    manifestDigest: `sha256:${'c'.repeat(64)}`, manifestCiphertextDigest: `sha256:${'d'.repeat(64)}`,
    manifest: { entries }, summary: { fileCount: entries.length },
  }, '/repository');
  assert.ok(result.manifest.length < entries.length && result.manifest.length <= 10000, '应按 1.5MiB 字节上限截断');
  assert.equal(result.manifestTruncated, true);
  assert.equal(result.manifest[0].path, 'data/file-0.txt');
  assert.equal(result.manifest[0].objectRef, undefined);
  assert.equal(result.manifest[0].ciphertextDigest, undefined);
  const smallEntries = Array.from({ length: 10001 }, () => ({ type: 'file', path: 'x', size: 1, plaintextDigest: `sha256:${'a'.repeat(64)}` }));
  const countCapped = publicVersion({
    versionId: 'run-count-cap', runId: 'run-count-cap', nodeId: 'node', taskId: 'task', createdAt: new Date().toISOString(),
    sizeBytes: 1, fileCount: smallEntries.length, manifestDigest: `sha256:${'c'.repeat(64)}`,
    manifestCiphertextDigest: `sha256:${'d'.repeat(64)}`, manifest: { entries: smallEntries }, summary: {},
  }, '/repository');
  assert.equal(countCapped.manifest.length, 10000);
  assert.equal(countCapped.manifestTruncated, true);
});
