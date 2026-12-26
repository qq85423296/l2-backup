import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { LocalFsProvider } from '../src/local-fs.js';
import { directBackup, directRestore } from '../src/backup.js';

function objectRef(character) {
  const digest = character.repeat(64);
  return `objects/${digest.slice(0, 2)}/${digest.slice(2, 4)}/${digest}.bin`;
}

async function fixture(t) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-local-delete-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const provider = await LocalFsProvider.open(path.join(base, 'repository'));
  return { base, provider };
}

async function seedVersion(provider, versionId, refs) {
  const directory = path.join(provider.versionsRoot, versionId);
  await mkdir(directory, { recursive: true });
  const descriptor = {
    format: 'backup-descriptor/1', runId: versionId, versionId,
    encrypted: false, encryption: 'none',
    manifest: { objectRef: refs[0] },
    entries: refs.slice(1).map((ref) => ({ objectRef: ref })),
  };
  await writeFile(path.join(directory, 'descriptor.json'), JSON.stringify(descriptor));
  for (const ref of refs) {
    const file = provider.objectPath(ref);
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, `sealed:${ref}`);
  }
}

test('local delete removes only unreferenced objects; shared and remaining-version objects survive', async (t) => {
  const { provider } = await fixture(t);
  const shared = objectRef('a');
  const deletedOnly = objectRef('b');
  const retainedOnly = objectRef('c');
  const unreferenced = objectRef('d');
  await seedVersion(provider, 'run-delete', [deletedOnly, shared]);
  await seedVersion(provider, 'run-retained', [retainedOnly, shared]);
  const orphan = provider.objectPath(unreferenced);
  await mkdir(path.dirname(orphan), { recursive: true });
  await writeFile(orphan, 'orphan ciphertext');

  assert.deepEqual(await provider.deleteVersion({ versionId: 'run-delete' }), { remoteDeleted: true, removed: 1 });
  await assert.rejects(readFile(path.join(provider.versionsRoot, 'run-delete', 'descriptor.json')), { code: 'ENOENT' });
  await assert.rejects(readFile(provider.objectPath(deletedOnly)), { code: 'ENOENT' });
  await assert.rejects(readFile(orphan), { code: 'ENOENT' });
  assert.match(await readFile(provider.objectPath(shared), 'utf8'), /^sealed:/);
  assert.match(await readFile(provider.objectPath(retainedOnly), 'utf8'), /^sealed:/);

  assert.deepEqual(await provider.deleteVersion({ versionId: 'run-delete' }), { remoteDeleted: true, removed: 0 });
  assert.match(await readFile(provider.objectPath(shared), 'utf8'), /^sealed:/);
  assert.match(await readFile(provider.objectPath(retainedOnly), 'utf8'), /^sealed:/);
  await assert.rejects(provider.deleteVersion({ versionId: '../escape' }), { code: 'INVALID_VERSION_ID' });
});

test('local deletion honors task subdirectory and scopes object GC to that repository', async (t) => {
  const { provider } = await fixture(t);
  const nested = await LocalFsProvider.open(path.join(provider.root, 'nested', 'task-root'));
  const nestedDeleted = objectRef('1');
  const nestedRetained = objectRef('2');
  const rootOnly = objectRef('3');
  await seedVersion(nested, 'nested-delete', [nestedDeleted]);
  await seedVersion(nested, 'nested-retained', [nestedRetained]);
  await seedVersion(provider, 'root-retained', [rootOnly]);

  assert.deepEqual(await provider.deleteVersion({ versionId: 'nested-delete', subdirectory: 'nested/task-root' }),
    { remoteDeleted: true, removed: 1 });
  await assert.rejects(readFile(nested.objectPath(nestedDeleted)), { code: 'ENOENT' });
  assert.match(await readFile(nested.objectPath(nestedRetained), 'utf8'), /^sealed:/);
  assert.match(await readFile(provider.objectPath(rootOnly), 'utf8'), /^sealed:/);
  await assert.rejects(provider.deleteVersion({ versionId: 'root-retained', subdirectory: '../escape' }), { code: 'UNSAFE_PATH' });
  assert.match(await readFile(provider.objectPath(rootOnly), 'utf8'), /^sealed:/);
});

async function createEncryptedBackups(t) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-local-encrypted-gc-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const sourceRoot = path.join(base, 'source');
  await mkdir(sourceRoot, { recursive: true });
  await writeFile(path.join(sourceRoot, 'a.txt'), '加密备份文件 A');
  await writeFile(path.join(sourceRoot, 'b.txt'), '加密备份文件 B，内容更长一些。');
  const repositoryRoot = path.join(base, 'repository');
  const masterKey = Buffer.alloc(32, 7);
  const excludedRoots = [path.join(base, 'state'), path.join(base, 'restore'), path.join(base, 'downloads')];
  await directBackup({
    runId: 'run-enc-delete', taskId: 'task-enc', nodeId: 'node-enc',
    sourcePaths: [path.join(sourceRoot, 'a.txt'), path.join(sourceRoot, 'b.txt')],
    sourceRoots: [sourceRoot], repositoryRoot, encrypted: true, masterKey, excludedRoots,
  });
  await writeFile(path.join(sourceRoot, 'c.txt'), '只在保留批次中的文件 C');
  await directBackup({
    runId: 'run-enc-retain', taskId: 'task-enc', nodeId: 'node-enc',
    sourcePaths: [
      path.join(sourceRoot, 'a.txt'),
      path.join(sourceRoot, 'b.txt'),
      path.join(sourceRoot, 'c.txt'),
    ],
    sourceRoots: [sourceRoot], repositoryRoot, encrypted: true, masterKey, excludedRoots,
  });
  const provider = await LocalFsProvider.open(repositoryRoot);
  return { base, sourceRoot, repositoryRoot, masterKey, provider };
}

test('真实加密批次删除后，剩余加密批次的清单和文件对象不被回收且可恢复', async (t) => {
  const { base, repositoryRoot, masterKey, provider } = await createEncryptedBackups(t);
  const deletedDescriptor = JSON.parse(
    await readFile(path.join(provider.versionsRoot, 'run-enc-delete', 'descriptor.json'), 'utf8'),
  );
  const retainedDescriptor = JSON.parse(
    await readFile(path.join(provider.versionsRoot, 'run-enc-retain', 'descriptor.json'), 'utf8'),
  );
  assert.equal(deletedDescriptor.encryption, 'AES-256-GCM');
  assert.equal(retainedDescriptor.encryption, 'AES-256-GCM');
  assert.notEqual(deletedDescriptor.manifest.objectRef, retainedDescriptor.manifest.objectRef);

  assert.deepEqual(
    await provider.deleteVersion({ versionId: 'run-enc-delete', masterKey }),
    { remoteDeleted: true, removed: 1 },
  );
  await assert.rejects(readFile(provider.objectPath(deletedDescriptor.manifest.objectRef)), { code: 'ENOENT' });
  assert.ok(await readFile(provider.objectPath(retainedDescriptor.manifest.objectRef)));

  const restoreRoot = path.join(base, 'restore');
  const restored = await directRestore({
    repositoryRoot, masterKey, versionId: 'run-enc-retain', restoreRoot,
    targetPath: 'retained', commandId: 'cmd-retain-encrypted',
  });
  assert.ok(restored);
  assert.equal(await readFile(path.join(restoreRoot, 'retained', 'a.txt'), 'utf8'), '加密备份文件 A');
  assert.equal(await readFile(path.join(restoreRoot, 'retained', 'b.txt'), 'utf8'), '加密备份文件 B，内容更长一些。');
  assert.equal(await readFile(path.join(restoreRoot, 'retained', 'c.txt'), 'utf8'), '只在保留批次中的文件 C');
});

test('删除加密批次缺少主密钥时停止对象回收，保留批次仍可恢复', async (t) => {
  const { base, repositoryRoot, masterKey, provider } = await createEncryptedBackups(t);
  await assert.rejects(
    provider.deleteVersion({ versionId: 'run-enc-delete' }),
    { code: 'INVALID_CONFIG' },
  );
  const restoreRoot = path.join(base, 'restore');
  const restored = await directRestore({
    repositoryRoot, masterKey, versionId: 'run-enc-retain', restoreRoot,
    targetPath: 'retained-no-key', commandId: 'cmd-retain-no-key',
  });
  assert.ok(restored);
  assert.equal(await readFile(path.join(restoreRoot, 'retained-no-key', 'c.txt'), 'utf8'), '只在保留批次中的文件 C');
});

test('local deletion never follows object symlinks or deletes their targets', async (t) => {
  const { base, provider } = await fixture(t);
  const retained = objectRef('e');
  await seedVersion(provider, 'run-retained', [retained]);
  const linkRef = objectRef('f');
  const link = provider.objectPath(linkRef);
  await mkdir(path.dirname(link), { recursive: true });
  const outside = path.join(base, 'outside-ciphertext');
  await writeFile(outside, 'must survive');
  await symlink(outside, link);
  await assert.rejects(provider.deleteVersion({ versionId: 'run-retained' }), { code: 'UNSAFE_PATH' });
  assert.equal(await readFile(outside, 'utf8'), 'must survive');
});
