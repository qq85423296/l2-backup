import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { Readable } from 'node:stream';
import { createHash, randomBytes } from 'node:crypto';
import { inspect } from 'node:util';
import { lstat, mkdir, mkdtemp, readFile, readdir, rename, rm, symlink, writeFile } from 'node:fs/promises';
import { LocalFsProvider } from '../src/local-fs.js';
import { directBackup, directRestore } from '../src/backup.js';
import { encryptionContext, wrapDataKey } from '../src/crypto.js';
import { sealObject } from '../src/object-codec.js';

function objectRef(character) {
  const digest = character.repeat(64);
  return `objects/${digest.slice(0, 2)}/${digest.slice(2, 4)}/${digest}.bin`;
}

async function fixture(t) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-local-delete-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const repositoryRoot = path.join(base, 'repository');
  const provider = await LocalFsProvider.open(repositoryRoot);
  return { base, provider, repositoryRoot };
}

async function publishTestObject(provider, bytes) {
  const temporary = path.join(provider.temporaryRoot, `test-object-${randomBytes(6).toString('hex')}.partial`);
  await writeFile(temporary, bytes);
  return provider.publishObject(temporary);
}

async function writeSyntheticEncryptedVersion(provider, masterKey, {
  versionId,
  fileObjects = [],
  directories = [],
  legacy = false,
  nodeId = 'node-gc',
  taskId = 'task-gc',
}) {
  const createdAt = '2026-12-26T00:00:00.000Z';
  const entries = [];
  for (const directory of directories) {
    entries.push({ type: 'directory', path: directory, mode: 0o700, mtimeMs: 1700000000000 });
  }
  for (const file of fileObjects) {
    const placeholder = file.plaintext ?? file.path;
    const object = file.object ?? await publishTestObject(provider, Buffer.from(placeholder));
    entries.push({
      type: 'file',
      path: file.path,
      size: Buffer.byteLength(placeholder),
      mode: 0o600,
      mtimeMs: 1700000000000,
      plaintextDigest: `sha256:${createHash('sha256').update(placeholder).digest('hex')}`,
      ciphertextDigest: object.ciphertextDigest,
      ciphertextSize: object.ciphertextSize,
      objectRef: object.objectRef,
    });
  }
  const manifest = {
    format: 'backup-format/1',
    ...(legacy ? {} : { encrypted: true, encryption: 'AES-256-GCM' }),
    versionId,
    runId: versionId,
    nodeId,
    taskId,
    createdAt,
    entries,
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest), 'utf8');
  const manifestDigest = `sha256:${createHash('sha256').update(manifestBytes).digest('hex')}`;
  const dek = randomBytes(32);
  const context = encryptionContext({ nodeId, taskId, runId: versionId, versionId, role: 'manifest', relativePath: '' });
  const temporary = path.join(provider.temporaryRoot, `synthetic-manifest-${versionId}-${randomBytes(4).toString('hex')}.partial`);
  let sealed;
  try {
    sealed = await sealObject({ input: Readable.from([manifestBytes]), dek, context, temporaryFile: temporary });
  } catch (error) {
    await rm(temporary, { force: true }).catch(() => {});
    dek.fill(0);
    throw error;
  }
  const manifestObject = await provider.publishObject(temporary);
  assert.equal(manifestObject.ciphertextDigest, sealed.ciphertextDigest);
  const wrappedKey = wrapDataKey(masterKey, dek, context, manifestDigest);
  dek.fill(0);
  const descriptor = {
    format: 'backup-descriptor/1',
    ...(legacy ? {} : { encrypted: true, encryption: 'AES-256-GCM' }),
    versionId,
    runId: versionId,
    nodeId,
    taskId,
    createdAt,
    manifestDigest,
    manifest: {
      objectRef: manifestObject.objectRef,
      ciphertextDigest: manifestObject.ciphertextDigest,
      ciphertextSize: manifestObject.ciphertextSize,
      manifestDigest,
    },
    wrappedKey,
    fileCount: entries.filter((entry) => entry.type === 'file').length,
    sizeBytes: entries.filter((entry) => entry.type === 'file').reduce((total, entry) => total + entry.size, 0),
  };
  const directory = path.join(provider.versionsRoot, versionId);
  await mkdir(directory, { recursive: true });
  await writeFile(path.join(directory, 'descriptor.json'), JSON.stringify(descriptor));
  return { descriptor, manifest, manifestObject };
}

async function writePlaintextVersion(provider, versionId) {
  const createdAt = '2026-12-26T00:00:00.000Z';
  const nodeId = 'node-gc';
  const taskId = 'task-gc';
  const content = Buffer.from('明文保留批次内容\n');
  const relative = '明文/文件.txt';
  const digest = `sha256:${createHash('sha256').update(content).digest('hex')}`;
  const manifest = {
    format: 'backup-format/1',
    encrypted: false,
    encryption: 'none',
    versionId,
    runId: versionId,
    nodeId,
    taskId,
    createdAt,
    entries: [{
      type: 'file',
      path: relative,
      size: content.length,
      mode: 0o600,
      mtimeMs: 1700000000000,
      plaintextDigest: digest,
      archivePath: `files/${relative}`,
    }],
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest), 'utf8');
  const manifestDigest = `sha256:${createHash('sha256').update(manifestBytes).digest('hex')}`;
  const descriptor = {
    format: 'backup-descriptor/1',
    encrypted: false,
    encryption: 'none',
    versionId,
    runId: versionId,
    nodeId,
    taskId,
    createdAt,
    manifestDigest,
    manifest: {
      archivePath: 'manifest.json',
      plaintextDigest: manifestDigest,
      plaintextSize: manifestBytes.length,
      manifestDigest,
    },
    fileCount: 1,
    sizeBytes: content.length,
  };
  const directory = path.join(provider.versionsRoot, versionId);
  await mkdir(path.join(directory, 'files', path.posix.dirname(relative)), { recursive: true });
  await writeFile(path.join(directory, 'descriptor.json'), JSON.stringify(descriptor));
  await writeFile(path.join(directory, 'manifest.json'), manifestBytes);
  await writeFile(path.join(directory, 'files', ...relative.split('/')), content);
  return { descriptor, manifest, descriptorPath: path.join(directory, 'descriptor.json'), manifestPath: path.join(directory, 'manifest.json') };
}

async function snapshotTree(root) {
  const snapshot = {};
  async function walk(directory, relative = '') {
    const entries = await readdir(directory, { withFileTypes: true });
    entries.sort((left, right) => left.name.localeCompare(right.name));
    for (const entry of entries) {
      const absolute = path.join(directory, entry.name);
      const childRelative = relative ? `${relative}/${entry.name}` : entry.name;
      const stat = await lstat(absolute);
      if (stat.isSymbolicLink()) {
        snapshot[childRelative] = 'symlink';
      } else if (stat.isDirectory()) {
        snapshot[childRelative] = 'directory';
        await walk(absolute, childRelative);
      } else {
        snapshot[childRelative] = (await readFile(absolute)).toString('base64');
      }
    }
  }
  await walk(root);
  return snapshot;
}

function assertNoKeyLeak(value, keys) {
  const text = inspect(value, { depth: 10, maxStringLength: 100000 });
  for (const key of keys) {
    assert.equal(text.includes(key.toString('hex')), false, '错误或结果不得包含主密钥 hex 编码');
    assert.equal(text.includes(key.toString('base64')), false, '错误或结果不得包含主密钥 base64 编码');
    assert.equal(text.includes(key.toString('base64url')), false, '错误或结果不得包含主密钥 base64url 编码');
  }
}

test('local delete reclaims only target-owned unreferenced objects and preserves unknown/in-flight objects', async (t) => {
  const { provider } = await fixture(t);
  const masterKey = Buffer.alloc(32, 7);
  const targetOnly = await publishTestObject(provider, Buffer.from('target only ciphertext'));
  const retainedOnly = await publishTestObject(provider, Buffer.from('retained only ciphertext'));
  const shared = await publishTestObject(provider, Buffer.from('shared ciphertext'));
  const inFlight = await publishTestObject(provider, Buffer.from('unpublished in-flight backup object'));

  await writeSyntheticEncryptedVersion(provider, masterKey, {
    versionId: 'run-delete',
    directories: ['dir'],
    fileObjects: [
      { path: 'target.txt', plaintext: 'target', object: targetOnly },
      { path: 'shared.txt', plaintext: 'shared', object: shared },
    ],
  });
  await writeSyntheticEncryptedVersion(provider, masterKey, {
    versionId: 'run-retained',
    fileObjects: [
      { path: 'retained.txt', plaintext: 'retained', object: retainedOnly },
      { path: 'shared.txt', plaintext: 'shared', object: shared },
    ],
  });

  assert.deepEqual(
    await provider.deleteVersion({ versionId: 'run-delete', masterKey }),
    { remoteDeleted: true, removed: 1 },
  );
  await assert.rejects(readFile(path.join(provider.versionsRoot, 'run-delete', 'descriptor.json')), { code: 'ENOENT' });
  await assert.rejects(readFile(provider.objectPath(targetOnly.objectRef)), { code: 'ENOENT' });
  assert.ok(await readFile(provider.objectPath(shared.objectRef)));
  assert.ok(await readFile(provider.objectPath(retainedOnly.objectRef)));
  assert.equal(await readFile(provider.objectPath(inFlight.objectRef), 'utf8'), 'unpublished in-flight backup object');

  assert.deepEqual(await provider.deleteVersion({ versionId: 'run-delete', masterKey }), { remoteDeleted: true, removed: 0 });
  assert.ok(await readFile(provider.objectPath(shared.objectRef)));
  assert.ok(await readFile(provider.objectPath(retainedOnly.objectRef)));
  await assert.rejects(provider.deleteVersion({ versionId: '../escape', masterKey }), { code: 'INVALID_VERSION_ID' });
});

test('local deletion honors task subdirectory and scopes object GC to that repository', async (t) => {
  const { provider } = await fixture(t);
  const masterKey = Buffer.alloc(32, 8);
  const nested = await LocalFsProvider.open(path.join(provider.root, 'nested', 'task-root'));
  const nestedDeleted = await publishTestObject(nested, Buffer.from('nested deleted'));
  const nestedRetained = await publishTestObject(nested, Buffer.from('nested retained'));
  const rootRetained = await publishTestObject(provider, Buffer.from('root retained'));
  await writeSyntheticEncryptedVersion(nested, masterKey, {
    versionId: 'nested-delete', fileObjects: [{ path: 'a.txt', object: nestedDeleted }],
  });
  await writeSyntheticEncryptedVersion(nested, masterKey, {
    versionId: 'nested-retained', fileObjects: [{ path: 'b.txt', object: nestedRetained }],
  });
  await writeSyntheticEncryptedVersion(provider, masterKey, {
    versionId: 'root-retained', fileObjects: [{ path: 'c.txt', object: rootRetained }],
  });

  assert.deepEqual(
    await provider.deleteVersion({ versionId: 'nested-delete', subdirectory: 'nested/task-root', masterKey }),
    { remoteDeleted: true, removed: 1 },
  );
  await assert.rejects(readFile(nested.objectPath(nestedDeleted.objectRef)), { code: 'ENOENT' });
  assert.ok(await readFile(nested.objectPath(nestedRetained.objectRef)));
  assert.ok(await readFile(provider.objectPath(rootRetained.objectRef)));
  await assert.rejects(
    provider.deleteVersion({ versionId: 'root-retained', subdirectory: '../escape', masterKey }),
    { code: 'UNSAFE_PATH' },
  );
  assert.ok(await readFile(provider.objectPath(rootRetained.objectRef)));
});

test('连续 30 个真实加密批次删除后仅保留批次逐一恢复字节一致', async (t) => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-local-many-gc-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const sourceRoot = path.join(base, 'source');
  await mkdir(path.join(sourceRoot, '嵌套'), { recursive: true });
  const repositoryRoot = path.join(base, 'repository');
  const restoreRoot = path.join(base, 'restore');
  const masterKey = Buffer.alloc(32, 11);
  const excludedRoots = [path.join(base, 'state'), restoreRoot, path.join(base, 'downloads')];
  const batchCount = 30;
  const keep = new Set([0, 4, 11, 19, 29]);
  const contents = new Map();
  for (let index = 0; index < batchCount; index += 1) {
    const rootBytes = Buffer.concat([Buffer.from(`批次-${index}-根文件\n`), Buffer.from([index, index ^ 0x5a])]);
    const nestedBytes = Buffer.concat([Buffer.from(`批次-${index}-嵌套二进制\0`), randomBytes(12)]);
    await writeFile(path.join(sourceRoot, 'root.txt'), rootBytes);
    await writeFile(path.join(sourceRoot, '嵌套', '数据.bin'), nestedBytes);
    await writeFile(path.join(sourceRoot, '嵌套', '空.bin'), Buffer.alloc(0));
    const runId = `run-many-${String(index).padStart(2, '0')}`;
    await directBackup({
      runId,
      taskId: 'task-many',
      nodeId: 'node-many',
      sourcePaths: [path.join(sourceRoot, 'root.txt'), path.join(sourceRoot, '嵌套')],
      sourceRoots: [sourceRoot],
      repositoryRoot,
      encrypted: true,
      masterKey,
      excludedRoots,
    });
    contents.set(runId, { rootBytes, nestedBytes, index });
  }

  const provider = await LocalFsProvider.open(repositoryRoot);
  const inFlight = await publishTestObject(provider, Buffer.from('并发备份尚未发布的对象'));
  const keptVersions = [...keep].map((index) => `run-many-${String(index).padStart(2, '0')}`);
  for (let index = 0; index < batchCount; index += 1) {
    if (keep.has(index)) continue;
    const runId = `run-many-${String(index).padStart(2, '0')}`;
    assert.deepEqual(await provider.deleteVersion({ versionId: runId, masterKey }), { remoteDeleted: true, removed: 1 });
  }
  assert.ok(await readFile(provider.objectPath(inFlight.objectRef)));
  const versions = (await readdir(provider.versionsRoot)).sort();
  assert.deepEqual(versions, [...keptVersions].sort());
  assert.deepEqual(await provider.deleteVersion({ versionId: 'run-many-01', masterKey }), { remoteDeleted: true, removed: 0 });

  for (const runId of keptVersions) {
    const expected = contents.get(runId);
    const restored = await directRestore({
      repositoryRoot,
      masterKey,
      versionId: runId,
      restoreRoot,
      targetPath: `kept-${expected.index}`,
      commandId: `cmd-kept-${expected.index}`,
    });
    assert.equal(restored.versionId, runId);
    assert.deepEqual(await readFile(path.join(restored.restoredPath, 'root.txt')), expected.rootBytes);
    assert.deepEqual(await readFile(path.join(restored.restoredPath, '嵌套', '数据.bin')), expected.nestedBytes);
    assert.deepEqual(await readFile(path.join(restored.restoredPath, '嵌套', '空.bin')), Buffer.alloc(0));
  }
});

test('错误密钥或缺少主密钥时目标与保留批次全部保全，修正后可重试', async (t) => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-local-keyfail-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const sourceRoot = path.join(base, 'source');
  await mkdir(sourceRoot, { recursive: true });
  const repositoryRoot = path.join(base, 'repository');
  const restoreRoot = path.join(base, 'restore');
  const masterKey = Buffer.alloc(32, 21);
  const wrongKey = Buffer.alloc(32, 22);
  const excludedRoots = [restoreRoot, path.join(base, 'downloads')];
  const sourceFile = path.join(sourceRoot, 'data.txt');
  await writeFile(sourceFile, Buffer.from('目标批次原始字节'));
  await directBackup({
    runId: 'run-key-target', taskId: 'task-key', nodeId: 'node-key',
    sourcePaths: [sourceFile], sourceRoots: [sourceRoot], repositoryRoot,
    encrypted: true, masterKey, excludedRoots,
  });
  await writeFile(sourceFile, Buffer.from('保留批次原始字节'));
  await directBackup({
    runId: 'run-key-retained', taskId: 'task-key', nodeId: 'node-key',
    sourcePaths: [sourceFile], sourceRoots: [sourceRoot], repositoryRoot,
    encrypted: true, masterKey, excludedRoots,
  });
  const provider = await LocalFsProvider.open(repositoryRoot);
  const before = await snapshotTree(repositoryRoot);

  const errors = [];
  await assert.rejects(provider.deleteVersion({ versionId: 'run-key-target' }), (error) => {
    errors.push(error);
    return error.code === 'INVALID_CONFIG';
  });
  assert.deepEqual(await snapshotTree(repositoryRoot), before);
  await assert.rejects(provider.deleteVersion({ versionId: 'run-key-target', masterKey: wrongKey }), (error) => {
    errors.push(error);
    return error instanceof Error;
  });
  assert.deepEqual(await snapshotTree(repositoryRoot), before);
  assertNoKeyLeak(errors, [masterKey, wrongKey]);

  const restoreTarget = await directRestore({
    repositoryRoot, masterKey, versionId: 'run-key-target', restoreRoot,
    targetPath: 'target-still-intact', commandId: 'cmd-target-intact',
  });
  assert.equal(await readFile(path.join(restoreTarget.restoredPath, 'data.txt'), 'utf8'), '目标批次原始字节');
  const restoreRetained = await directRestore({
    repositoryRoot, masterKey, versionId: 'run-key-retained', restoreRoot,
    targetPath: 'retained-still-intact', commandId: 'cmd-retained-intact',
  });
  assert.equal(await readFile(path.join(restoreRetained.restoredPath, 'data.txt'), 'utf8'), '保留批次原始字节');

  const deleted = await provider.deleteVersion({ versionId: 'run-key-target', masterKey });
  assert.deepEqual(deleted, { remoteDeleted: true, removed: 1 });
  assertNoKeyLeak(deleted, [masterKey]);
  assert.deepEqual(await provider.deleteVersion({ versionId: 'run-key-target', masterKey }), { remoteDeleted: true, removed: 0 });
  const restoreAfter = await directRestore({
    repositoryRoot, masterKey, versionId: 'run-key-retained', restoreRoot,
    targetPath: 'retained-after-delete', commandId: 'cmd-retained-after',
  });
  assert.equal(await readFile(path.join(restoreAfter.restoredPath, 'data.txt'), 'utf8'), '保留批次原始字节');
});

async function twoRealBatches(t) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-local-badmanifest-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const sourceRoot = path.join(base, 'source');
  await mkdir(sourceRoot, { recursive: true });
  const sourceFile = path.join(sourceRoot, 'data.txt');
  const repositoryRoot = path.join(base, 'repository');
  const restoreRoot = path.join(base, 'restore');
  const masterKey = Buffer.alloc(32, 31);
  const excludedRoots = [restoreRoot, path.join(base, 'downloads')];
  await writeFile(sourceFile, Buffer.from('目标真实加密批次'));
  await directBackup({
    runId: 'run-bad-target', taskId: 'task-bad', nodeId: 'node-bad',
    sourcePaths: [sourceFile], sourceRoots: [sourceRoot], repositoryRoot,
    encrypted: true, masterKey, excludedRoots,
  });
  await writeFile(sourceFile, Buffer.from('保留真实加密批次'));
  await directBackup({
    runId: 'run-bad-retained', taskId: 'task-bad', nodeId: 'node-bad',
    sourcePaths: [sourceFile], sourceRoots: [sourceRoot], repositoryRoot,
    encrypted: true, masterKey, excludedRoots,
  });
  const provider = await LocalFsProvider.open(repositoryRoot);
  const targetDescriptor = JSON.parse(await readFile(path.join(provider.versionsRoot, 'run-bad-target', 'descriptor.json'), 'utf8'));
  const retainedDescriptor = JSON.parse(await readFile(path.join(provider.versionsRoot, 'run-bad-retained', 'descriptor.json'), 'utf8'));
  return {
    base, repositoryRoot, restoreRoot, masterKey, provider,
    targetDescriptor, retainedDescriptor,
    targetDescriptorPath: path.join(provider.versionsRoot, 'run-bad-target', 'descriptor.json'),
    retainedDescriptorPath: path.join(provider.versionsRoot, 'run-bad-retained', 'descriptor.json'),
  };
}

async function restoreExpect(t, fixture, versionId, targetPath, expected) {
  const restored = await directRestore({
    repositoryRoot: fixture.repositoryRoot,
    masterKey: fixture.masterKey,
    versionId,
    restoreRoot: fixture.restoreRoot,
    targetPath,
    commandId: `cmd-${targetPath}`,
  });
  assert.equal(await readFile(path.join(restored.restoredPath, 'data.txt'), 'utf8'), expected);
  return restored;
}

test('保留批次清单损坏时停止删除并保全目标与全部文件，修复清单后可恢复重试', async (t) => {
  const f = await twoRealBatches(t);
  const manifestPath = f.provider.objectPath(f.retainedDescriptor.manifest.objectRef);
  const original = await readFile(manifestPath);
  const corrupted = Buffer.from(original);
  corrupted[Math.floor(corrupted.length / 2)] ^= 0x55;
  await writeFile(manifestPath, corrupted);
  const before = await snapshotTree(f.repositoryRoot);
  await assert.rejects(f.provider.deleteVersion({ versionId: 'run-bad-target', masterKey: f.masterKey }), (error) => error instanceof Error);
  assert.deepEqual(await snapshotTree(f.repositoryRoot), before);
  await restoreExpect(t, f, 'run-bad-target', 'target-intact', '目标真实加密批次');

  await writeFile(manifestPath, original);
  assert.deepEqual(await f.provider.deleteVersion({ versionId: 'run-bad-target', masterKey: f.masterKey }), { remoteDeleted: true, removed: 1 });
  await restoreExpect(t, f, 'run-bad-retained', 'retained-after-repair', '保留真实加密批次');
});

test('目标批次清单损坏时目标描述符与对象全部保全，修复后可删除', async (t) => {
  const f = await twoRealBatches(t);
  const manifestPath = f.provider.objectPath(f.targetDescriptor.manifest.objectRef);
  const original = await readFile(manifestPath);
  const corrupted = Buffer.from(original);
  corrupted[Math.floor(corrupted.length / 2)] ^= 0x7f;
  await writeFile(manifestPath, corrupted);
  const before = await snapshotTree(f.repositoryRoot);
  await assert.rejects(f.provider.deleteVersion({ versionId: 'run-bad-target', masterKey: f.masterKey }), (error) => error instanceof Error);
  assert.deepEqual(await snapshotTree(f.repositoryRoot), before);

  await writeFile(manifestPath, original);
  assert.deepEqual(await f.provider.deleteVersion({ versionId: 'run-bad-target', masterKey: f.masterKey }), { remoteDeleted: true, removed: 1 });
  await restoreExpect(t, f, 'run-bad-retained', 'retained-after-target-repair', '保留真实加密批次');
});

test('加密保留批次被改成明文标志、缺失标志或缺少描述符时均拒绝并保全目标', async (t) => {
  const f = await twoRealBatches(t);
  const originalText = await readFile(f.retainedDescriptorPath, 'utf8');
  const originalDescriptor = JSON.parse(originalText);

  const mutations = [
    { ...originalDescriptor, encrypted: false, encryption: 'none' },
    (() => {
      const copy = { ...originalDescriptor };
      delete copy.encryption;
      return copy;
    })(),
    { ...originalDescriptor, encryption: 'none', encrypted: true },
  ];
  for (const [index, descriptor] of mutations.entries()) {
    await writeFile(f.retainedDescriptorPath, JSON.stringify(descriptor));
    const before = await snapshotTree(f.repositoryRoot);
    await assert.rejects(
      f.provider.deleteVersion({ versionId: 'run-bad-target', masterKey: f.masterKey }),
      { code: 'INVALID_FORMAT' },
    );
    assert.deepEqual(await snapshotTree(f.repositoryRoot), before, `变体 ${index} 失败时不得改动任何文件`);
    await restoreExpect(t, f, 'run-bad-target', `target-intact-${index}`, '目标真实加密批次');
  }

  await rm(f.retainedDescriptorPath);
  const beforeMissing = await snapshotTree(f.repositoryRoot);
  await assert.rejects(
    f.provider.deleteVersion({ versionId: 'run-bad-target', masterKey: f.masterKey }),
    { code: 'INVALID_STATE' },
  );
  assert.deepEqual(await snapshotTree(f.repositoryRoot), beforeMissing);
  await restoreExpect(t, f, 'run-bad-target', 'target-intact-missing', '目标真实加密批次');

  await writeFile(f.retainedDescriptorPath, originalText);
  assert.deepEqual(await f.provider.deleteVersion({ versionId: 'run-bad-target', masterKey: f.masterKey }), { remoteDeleted: true, removed: 1 });
  await restoreExpect(t, f, 'run-bad-retained', 'retained-after-validation', '保留真实加密批次');
});

test('明文保留批次严格校验通过，含加密字段的伪明文被拒绝', async (t) => {
  const { provider } = await fixture(t);
  const masterKey = Buffer.alloc(32, 41);
  const targetObject = await publishTestObject(provider, Buffer.from('明文字段测试目标对象'));
  await writeSyntheticEncryptedVersion(provider, masterKey, {
    versionId: 'run-plain-target', fileObjects: [{ path: 'target.txt', object: targetObject }],
  });
  const plaintext = await writePlaintextVersion(provider, 'run-plain-retained');
  assert.deepEqual(await provider.deleteVersion({ versionId: 'run-plain-target', masterKey }), { remoteDeleted: true, removed: 1 });
  await assert.rejects(readFile(provider.objectPath(targetObject.objectRef)), { code: 'ENOENT' });
  assert.ok(await readFile(plaintext.descriptorPath));
  assert.ok(await readFile(plaintext.manifestPath));

  const disguisedTarget = await publishTestObject(provider, Buffer.from('伪装明文测试目标对象'));
  await writeSyntheticEncryptedVersion(provider, masterKey, {
    versionId: 'run-disguise-target', fileObjects: [{ path: 'target.txt', object: disguisedTarget }],
  });
  const retained = await writeSyntheticEncryptedVersion(provider, masterKey, {
    versionId: 'run-disguise-retained', fileObjects: [{ path: 'retained.txt', plaintext: 'retained' }],
  });
  const retainedDescriptorPath = path.join(provider.versionsRoot, 'run-disguise-retained', 'descriptor.json');
  const retainedOriginal = await readFile(retainedDescriptorPath, 'utf8');
  await writeFile(retainedDescriptorPath, JSON.stringify({ ...retained.descriptor, encrypted: false, encryption: 'none' }));
  const before = await snapshotTree(provider.root);
  await assert.rejects(
    provider.deleteVersion({ versionId: 'run-disguise-target', masterKey }),
    { code: 'INVALID_FORMAT' },
  );
  assert.deepEqual(await snapshotTree(provider.root), before);
  await writeFile(retainedDescriptorPath, retainedOriginal);
  assert.deepEqual(await provider.deleteVersion({ versionId: 'run-disguise-target', masterKey }), { remoteDeleted: true, removed: 1 });
  assert.ok(await readFile(provider.objectPath(retained.manifestObject.objectRef)));
});

test('无 encryption/encrypted 标志的旧 AES 描述符仍按加密校验并保护保留对象', async (t) => {
  const { provider } = await fixture(t);
  const masterKey = Buffer.alloc(32, 51);
  const wrongKey = Buffer.alloc(32, 52);
  const shared = await publishTestObject(provider, Buffer.from('旧格式保留对象'));
  await writeSyntheticEncryptedVersion(provider, masterKey, {
    versionId: 'run-legacy-target',
    fileObjects: [{ path: 'shared.txt', plaintext: 'shared', object: shared }],
  });
  await writeSyntheticEncryptedVersion(provider, masterKey, {
    versionId: 'run-legacy-retained',
    legacy: true,
    fileObjects: [{ path: 'shared.txt', plaintext: 'shared', object: shared }],
  });
  const before = await snapshotTree(provider.root);
  await assert.rejects(
    provider.deleteVersion({ versionId: 'run-legacy-target' }),
    { code: 'INVALID_CONFIG' },
  );
  assert.deepEqual(await snapshotTree(provider.root), before);
  await assert.rejects(
    provider.deleteVersion({ versionId: 'run-legacy-target', masterKey: wrongKey }),
    { code: 'KEY_UNWRAP_FAILED' },
  );
  assert.deepEqual(await snapshotTree(provider.root), before);
  assert.deepEqual(await provider.deleteVersion({ versionId: 'run-legacy-target', masterKey }), { remoteDeleted: true, removed: 1 });
  assert.ok(await readFile(provider.objectPath(shared.objectRef)));
});

test('删除不跟随对象符号链接，相关异常在改动目标前中止', async (t) => {
  const { base, provider } = await fixture(t);
  const masterKey = Buffer.alloc(32, 61);
  const owned = await publishTestObject(provider, Buffer.from('owned object bytes'));
  const retained = await publishTestObject(provider, Buffer.from('retained object bytes'));
  await writeSyntheticEncryptedVersion(provider, masterKey, {
    versionId: 'run-link-target', fileObjects: [{ path: 'owned.txt', object: owned }],
  });
  await writeSyntheticEncryptedVersion(provider, masterKey, {
    versionId: 'run-link-retained', fileObjects: [{ path: 'retained.txt', object: retained }],
  });
  const outside = path.join(base, 'outside-owned-target');
  await writeFile(outside, 'must survive owned link');
  await rm(provider.objectPath(owned.objectRef));
  await symlink(outside, provider.objectPath(owned.objectRef));
  const unrelated = objectRef('f');
  const unrelatedPath = provider.objectPath(unrelated);
  await mkdir(path.dirname(unrelatedPath), { recursive: true });
  const outsideUnrelated = path.join(base, 'outside-unrelated-target');
  await writeFile(outsideUnrelated, 'must survive unrelated link');
  await symlink(outsideUnrelated, unrelatedPath);

  const before = await snapshotTree(provider.root);
  await assert.rejects(
    provider.deleteVersion({ versionId: 'run-link-target', masterKey }),
    { code: 'UNSAFE_PATH' },
  );
  assert.deepEqual(await snapshotTree(provider.root), before);
  assert.equal(await readFile(outside, 'utf8'), 'must survive owned link');
  assert.equal(await readFile(outsideUnrelated, 'utf8'), 'must survive unrelated link');
  assert.ok(await readFile(provider.objectPath(retained.objectRef)));

  await rm(provider.objectPath(owned.objectRef));
  await writeFile(provider.objectPath(owned.objectRef), 'restored owned object bytes');
  assert.deepEqual(await provider.deleteVersion({ versionId: 'run-link-target', masterKey }), { remoteDeleted: true, removed: 1 });
  assert.equal(await readFile(outsideUnrelated, 'utf8'), 'must survive unrelated link');
});

test('并发 directBackup 尚未发布的对象在删除其他批次时保持完整并成功恢复', async (t) => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-local-inflight-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const sourceRoot = path.join(base, 'source');
  await mkdir(sourceRoot, { recursive: true });
  const sourceFile = path.join(sourceRoot, 'data.txt');
  const repositoryRoot = path.join(base, 'repository');
  const restoreRoot = path.join(base, 'restore');
  const masterKey = Buffer.alloc(32, 71);
  const excludedRoots = [restoreRoot, path.join(base, 'downloads')];
  const backup = (runId, extra = {}) => directBackup({
    runId, taskId: 'task-inflight', nodeId: 'node-inflight',
    sourcePaths: [sourceFile], sourceRoots: [sourceRoot], repositoryRoot,
    encrypted: true, masterKey, excludedRoots, ...extra,
  });
  await writeFile(sourceFile, Buffer.from('待删除目标批次'));
  await backup('run-inflight-target');
  await writeFile(sourceFile, Buffer.from('保留批次字节'));
  await backup('run-inflight-retained');
  await writeFile(sourceFile, Buffer.from('并发尚未发布批次字节'));

  const provider = await LocalFsProvider.open(repositoryRoot);
  let markPublishReady;
  const publishReady = new Promise((resolve) => { markPublishReady = resolve; });
  let releasePublish;
  const publishGate = new Promise((resolve) => { releasePublish = resolve; });
  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    releasePublish();
  };
  t.after(release);
  let intercepted = false;
  const delayedProvider = Object.create(provider);
  delayedProvider.publishDescriptor = async (...args) => {
    if (!intercepted) {
      intercepted = true;
      markPublishReady();
      await publishGate;
    }
    return LocalFsProvider.prototype.publishDescriptor.apply(provider, args);
  };
  const inFlightBackup = backup('run-inflight-new', { provider: delayedProvider });
  await Promise.race([
    publishReady.then(() => 'ready'),
    inFlightBackup.then(() => {
      throw new Error('并发备份在描述符发布前意外完成');
    }),
  ]);
  assert.deepEqual(
    await provider.deleteVersion({ versionId: 'run-inflight-target', masterKey }),
    { remoteDeleted: true, removed: 1 },
  );
  release();
  const inFlightResult = await inFlightBackup;
  assert.equal(inFlightResult.versionId, 'run-inflight-new');
  const restoredNew = await directRestore({
    repositoryRoot, masterKey, versionId: 'run-inflight-new', restoreRoot,
    targetPath: 'inflight-restored', commandId: 'cmd-inflight-new',
  });
  assert.equal(await readFile(path.join(restoredNew.restoredPath, 'data.txt'), 'utf8'), '并发尚未发布批次字节');
  const restoredRetained = await directRestore({
    repositoryRoot, masterKey, versionId: 'run-inflight-retained', restoreRoot,
    targetPath: 'retained-restored', commandId: 'cmd-inflight-retained',
  });
  assert.equal(await readFile(path.join(restoredRetained.restoredPath, 'data.txt'), 'utf8'), '保留批次字节');
});

test('校验期间保留描述符变化时中止并保全目标，稳定后可重试', async (t) => {
  const { provider } = await fixture(t);
  const masterKey = Buffer.alloc(32, 81);
  const targetObject = await publishTestObject(provider, Buffer.from('保留描述符变化测试目标'));
  const retainedObject = await publishTestObject(provider, Buffer.from('保留描述符变化测试保留'));
  await writeSyntheticEncryptedVersion(provider, masterKey, {
    versionId: 'run-mutate-target', fileObjects: [{ path: 'target.txt', object: targetObject }],
  });
  await writeSyntheticEncryptedVersion(provider, masterKey, {
    versionId: 'run-mutate-retained', fileObjects: [{ path: 'retained.txt', object: retainedObject }],
  });
  const retainedDescriptorPath = path.join(provider.versionsRoot, 'run-mutate-retained', 'descriptor.json');
  const originalText = await readFile(retainedDescriptorPath, 'utf8');
  const mutatedText = `${JSON.stringify({ ...JSON.parse(originalText), nodeName: 'changed-during-validation' })}\n`;
  assert.notEqual(mutatedText, originalText);
  const targetDescriptorPath = path.join(provider.versionsRoot, 'run-mutate-target', 'descriptor.json');
  const targetDescriptorBefore = await readFile(targetDescriptorPath, 'utf8');

  const originalDecrypt = provider.decryptObjectToBuffer.bind(provider);
  let mutated = false;
  provider.decryptObjectToBuffer = async (options) => {
    const result = await originalDecrypt(options);
    if (!mutated && options.context?.role === 'manifest' && options.context?.versionId === 'run-mutate-retained') {
      mutated = true;
      await writeFile(retainedDescriptorPath, mutatedText);
    }
    return result;
  };
  try {
    await assert.rejects(provider.deleteVersion({ versionId: 'run-mutate-target', masterKey }), (error) => {
      assert.equal(error.code, 'INVALID_STATE');
      assert.equal(error.retryable, true);
      return true;
    });
  } finally {
    provider.decryptObjectToBuffer = originalDecrypt;
  }
  assert.equal(mutated, true);
  assert.equal(await readFile(targetDescriptorPath, 'utf8'), targetDescriptorBefore);
  assert.ok(await readFile(provider.objectPath(targetObject.objectRef)));
  assert.ok(await readFile(provider.objectPath(retainedObject.objectRef)));
  assert.equal(await readFile(retainedDescriptorPath, 'utf8'), mutatedText);

  assert.deepEqual(
    await provider.deleteVersion({ versionId: 'run-mutate-target', masterKey }),
    { remoteDeleted: true, removed: 1 },
  );
  await assert.rejects(readFile(provider.objectPath(targetObject.objectRef)), { code: 'ENOENT' });
  assert.ok(await readFile(provider.objectPath(retainedObject.objectRef)));
});

test('校验期间已发布版本集合变化时中止并保全目标，稳定后可重试', async (t) => {
  const { provider } = await fixture(t);
  const masterKey = Buffer.alloc(32, 82);
  const targetObject = await publishTestObject(provider, Buffer.from('版本集合变化测试目标'));
  const retainedObject = await publishTestObject(provider, Buffer.from('版本集合变化测试保留'));
  const addedObject = await publishTestObject(provider, Buffer.from('校验期间新增版本对象'));
  await writeSyntheticEncryptedVersion(provider, masterKey, {
    versionId: 'run-order-target', fileObjects: [{ path: 'target.txt', object: targetObject }],
  });
  await writeSyntheticEncryptedVersion(provider, masterKey, {
    versionId: 'run-order-retained', fileObjects: [{ path: 'retained.txt', object: retainedObject }],
  });
  const targetDescriptorPath = path.join(provider.versionsRoot, 'run-order-target', 'descriptor.json');
  const targetDescriptorBefore = await readFile(targetDescriptorPath, 'utf8');

  const originalDecrypt = provider.decryptObjectToBuffer.bind(provider);
  let added = false;
  provider.decryptObjectToBuffer = async (options) => {
    const result = await originalDecrypt(options);
    if (!added && options.context?.role === 'manifest' && options.context?.versionId === 'run-order-target') {
      added = true;
      await writeSyntheticEncryptedVersion(provider, masterKey, {
        versionId: 'run-order-new',
        fileObjects: [{ path: 'new.txt', object: addedObject }],
      });
    }
    return result;
  };
  try {
    await assert.rejects(provider.deleteVersion({ versionId: 'run-order-target', masterKey }), (error) => {
      assert.equal(error.code, 'INVALID_STATE');
      assert.equal(error.retryable, true);
      return true;
    });
  } finally {
    provider.decryptObjectToBuffer = originalDecrypt;
  }
  assert.equal(added, true);
  assert.equal(await readFile(targetDescriptorPath, 'utf8'), targetDescriptorBefore);
  assert.ok(await readFile(provider.objectPath(targetObject.objectRef)));
  assert.ok(await readFile(path.join(provider.versionsRoot, 'run-order-new', 'descriptor.json')));
  assert.ok(await readFile(provider.objectPath(addedObject.objectRef)));

  assert.deepEqual(
    await provider.deleteVersion({ versionId: 'run-order-target', masterKey }),
    { remoteDeleted: true, removed: 1 },
  );
  await assert.rejects(readFile(provider.objectPath(targetObject.objectRef)), { code: 'ENOENT' });
  assert.ok(await readFile(provider.objectPath(retainedObject.objectRef)));
  assert.ok(await readFile(provider.objectPath(addedObject.objectRef)));
});

test('缺失目标目录保持幂等，存在目录但无描述符的在途目录不删除', async (t) => {
  const { provider } = await fixture(t);
  const masterKey = Buffer.alloc(32, 83);
  const missing = path.join(provider.versionsRoot, 'run-missing-target');
  assert.deepEqual(
    await provider.deleteVersion({ versionId: 'run-missing-target', masterKey }),
    { remoteDeleted: true, removed: 0 },
  );
  await assert.rejects(lstat(missing), { code: 'ENOENT' });

  const inflightDirectory = path.join(provider.versionsRoot, 'run-inflight-empty');
  await mkdir(inflightDirectory);
  await assert.rejects(provider.deleteVersion({ versionId: 'run-inflight-empty', masterKey }), (error) => {
    assert.equal(error.code, 'INVALID_STATE');
    assert.equal(error.retryable, true);
    return true;
  });
  assert.ok((await lstat(inflightDirectory)).isDirectory());
  assert.deepEqual(await readdir(inflightDirectory), []);

  const tempDirectory = path.join(provider.versionsRoot, 'run-inflight-temp');
  await mkdir(tempDirectory);
  const tempFile = path.join(tempDirectory, '.descriptor.1.inflight.tmp');
  await writeFile(tempFile, 'in-flight descriptor bytes');
  const before = await snapshotTree(tempDirectory);
  await assert.rejects(provider.deleteVersion({ versionId: 'run-inflight-temp', masterKey }), { code: 'INVALID_STATE' });
  assert.deepEqual(await snapshotTree(tempDirectory), before);
  assert.equal(await readFile(tempFile, 'utf8'), 'in-flight descriptor bytes');
});

test('任务子目录为符号链接、非目录或缺失时遵循物理仓库边界与幂等', async (t) => {
  const { base, provider } = await fixture(t);
  const masterKey = Buffer.alloc(32, 84);
  const outside = path.join(base, 'outside-task-subdirectory');
  await mkdir(outside);
  const marker = path.join(outside, 'marker.txt');
  await writeFile(marker, 'outside task marker');
  await symlink(outside, path.join(provider.root, 'nested'));
  await assert.rejects(
    provider.deleteVersion({ versionId: 'run-sub', subdirectory: 'nested/task', masterKey }),
    { code: 'UNSAFE_PATH' },
  );
  assert.equal(await readFile(marker, 'utf8'), 'outside task marker');
  await assert.rejects(lstat(path.join(outside, 'task')), { code: 'ENOENT' });

  const plainFile = path.join(provider.root, 'plain');
  await writeFile(plainFile, 'not a directory');
  await assert.rejects(
    provider.deleteVersion({ versionId: 'run-sub', subdirectory: 'plain', masterKey }),
    { code: 'UNSAFE_PATH' },
  );
  assert.equal(await readFile(plainFile, 'utf8'), 'not a directory');

  assert.deepEqual(
    await provider.deleteVersion({ versionId: 'run-sub', subdirectory: 'missing/task', masterKey }),
    { remoteDeleted: true, removed: 0 },
  );
  await assert.rejects(lstat(path.join(provider.root, 'missing')), { code: 'ENOENT' });
});

test('versions、objects 和对象父目录为符号链接或非目录时停止且无误删', async (t) => {
  {
    const { base, provider } = await fixture(t);
    const masterKey = Buffer.alloc(32, 85);
    const targetObject = await publishTestObject(provider, Buffer.from('versions 链接目标对象'));
    const retainedObject = await publishTestObject(provider, Buffer.from('versions 链接保留对象'));
    await writeSyntheticEncryptedVersion(provider, masterKey, {
      versionId: 'run-vlink-target', fileObjects: [{ path: 'target.txt', object: targetObject }],
    });
    await writeSyntheticEncryptedVersion(provider, masterKey, {
      versionId: 'run-vlink-retained', fileObjects: [{ path: 'retained.txt', object: retainedObject }],
    });
    const movedVersions = path.join(base, 'moved-versions');
    await rename(provider.versionsRoot, movedVersions);
    await symlink(movedVersions, provider.versionsRoot);
    await assert.rejects(
      provider.deleteVersion({ versionId: 'run-vlink-target', masterKey }),
      { code: 'UNSAFE_PATH' },
    );
    assert.ok(await readFile(path.join(movedVersions, 'run-vlink-target', 'descriptor.json')));
    assert.ok(await readFile(provider.objectPath(targetObject.objectRef)));
    assert.ok(await readFile(provider.objectPath(retainedObject.objectRef)));
  }
  {
    const { base, provider } = await fixture(t);
    const masterKey = Buffer.alloc(32, 86);
    const targetObject = await publishTestObject(provider, Buffer.from('objects 链接目标对象'));
    const retainedObject = await publishTestObject(provider, Buffer.from('objects 链接保留对象'));
    await writeSyntheticEncryptedVersion(provider, masterKey, {
      versionId: 'run-olog-target', fileObjects: [{ path: 'target.txt', object: targetObject }],
    });
    await writeSyntheticEncryptedVersion(provider, masterKey, {
      versionId: 'run-olog-retained', fileObjects: [{ path: 'retained.txt', object: retainedObject }],
    });
    const movedObjects = path.join(base, 'moved-objects');
    const targetObjectPath = provider.objectPath(targetObject.objectRef);
    const retainedObjectPath = provider.objectPath(retainedObject.objectRef);
    await rename(provider.objectsRoot, movedObjects);
    await symlink(movedObjects, provider.objectsRoot);
    await assert.rejects(
      provider.deleteVersion({ versionId: 'run-olog-target', masterKey }),
      { code: 'UNSAFE_PATH' },
    );
    assert.ok(await readFile(path.join(provider.versionsRoot, 'run-olog-target', 'descriptor.json')));
    assert.ok(await readFile(path.join(movedObjects, ...targetObjectPath.split(path.sep).slice(-3))));
    assert.ok(await readFile(path.join(movedObjects, ...retainedObjectPath.split(path.sep).slice(-3))));
  }
  {
    const { base, provider } = await fixture(t);
    const masterKey = Buffer.alloc(32, 87);
    const targetInfo = await writeSyntheticEncryptedVersion(provider, masterKey, {
      versionId: 'run-parent-target',
      fileObjects: [
        { path: 'a.txt', plaintext: 'object a' },
        { path: 'b.txt', plaintext: 'object b' },
      ],
    });
    const retainedObject = await publishTestObject(provider, Buffer.from('对象父路径保留对象'));
    await writeSyntheticEncryptedVersion(provider, masterKey, {
      versionId: 'run-parent-retained', fileObjects: [{ path: 'retained.txt', object: retainedObject }],
    });
    const manifestRef = targetInfo.manifestObject.objectRef;
    const manifestShard = manifestRef.split('/').slice(1, 3).join('/');
    const targetFiles = targetInfo.manifest.entries.filter((entry) => entry.type === 'file');
    const chosen = targetFiles.find((entry) => entry.objectRef.split('/').slice(1, 3).join('/') !== manifestShard) ?? targetFiles[0];
    const [, first, second, filename] = chosen.objectRef.split('/');
    const firstDirectory = path.join(provider.objectsRoot, first);
    const secondDirectory = path.join(firstDirectory, second);
    const outsideDirectory = path.join(base, 'outside-object-parent');
    await mkdir(outsideDirectory, { recursive: true });
    const outsideFile = path.join(outsideDirectory, filename);
    await writeFile(outsideFile, 'outside object parent marker');
    const movedShard = path.join(base, 'moved-object-shard');
    await rename(secondDirectory, movedShard);
    await symlink(outsideDirectory, secondDirectory);

    const targetDescriptorPath = path.join(provider.versionsRoot, 'run-parent-target', 'descriptor.json');
    const targetDescriptorBefore = await readFile(targetDescriptorPath, 'utf8');
    await assert.rejects(
      provider.deleteVersion({ versionId: 'run-parent-target', masterKey }),
      { code: 'UNSAFE_PATH' },
    );
    assert.equal(await readFile(targetDescriptorPath, 'utf8'), targetDescriptorBefore);
    assert.equal(await readFile(outsideFile, 'utf8'), 'outside object parent marker');
    assert.ok(await readFile(path.join(movedShard, filename)));
    assert.ok(await readFile(provider.objectPath(retainedObject.objectRef)));

    await rm(secondDirectory);
    await writeFile(secondDirectory, 'not a directory object parent');
    await assert.rejects(
      provider.deleteVersion({ versionId: 'run-parent-target', masterKey }),
      { code: 'UNSAFE_PATH' },
    );
    assert.equal(await readFile(targetDescriptorPath, 'utf8'), targetDescriptorBefore);
    assert.equal(await readFile(secondDirectory, 'utf8'), 'not a directory object parent');
    assert.equal(await readFile(outsideFile, 'utf8'), 'outside object parent marker');
  }
});

test('含未知文件的明文目标版本只保全现场，不递归删除', async (t) => {
  const { provider } = await fixture(t);
  const masterKey = Buffer.alloc(32, 88);
  await writePlaintextVersion(provider, 'run-plain-target');
  const targetDirectory = path.join(provider.versionsRoot, 'run-plain-target');
  const before = await snapshotTree(targetDirectory);
  await assert.rejects(
    provider.deleteVersion({ versionId: 'run-plain-target', masterKey }),
    { code: 'INVALID_STATE' },
  );
  assert.deepEqual(await snapshotTree(targetDirectory), before);
});

test('提交点后残留的 .tmp 隔离目录与旧临时残留不阻塞后续删除且保留批次可恢复', async (t) => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-local-residual-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const sourceRoot = path.join(base, 'source');
  await mkdir(sourceRoot, { recursive: true });
  const sourceFile = path.join(sourceRoot, 'data.txt');
  const repositoryRoot = path.join(base, 'repository');
  const restoreRoot = path.join(base, 'restore');
  const masterKey = Buffer.alloc(32, 89);
  const excludedRoots = [restoreRoot, path.join(base, 'downloads')];
  const backup = async (runId, content) => {
    await writeFile(sourceFile, Buffer.from(content));
    await directBackup({
      runId, taskId: 'task-residual', nodeId: 'node-residual',
      sourcePaths: [sourceFile], sourceRoots: [sourceRoot], repositoryRoot,
      encrypted: true, masterKey, excludedRoots,
    });
  };
  await backup('run-residual-gone', '提交移出后中断的批次');
  await backup('run-residual-keep', '保留批次内容');
  await backup('run-residual-other', '后续独立删除批次');
  const provider = await LocalFsProvider.open(repositoryRoot);

  const oldResidual = path.join(provider.temporaryRoot, 'old-gc-residual');
  await mkdir(path.join(oldResidual, 'version'), { recursive: true });
  const oldDescriptor = path.join(oldResidual, 'version', 'descriptor.json');
  const oldUnknown = path.join(oldResidual, 'unknown.txt');
  await writeFile(oldDescriptor, 'old residual descriptor sentinel');
  await writeFile(oldUnknown, 'unknown old temp file');
  const oldEmpty = path.join(provider.temporaryRoot, 'old-gc-empty');
  await mkdir(oldEmpty);

  const goneDirectory = path.join(provider.versionsRoot, 'run-residual-gone');
  const simulatedContainer = path.join(provider.temporaryRoot, 'gc-run-residual-gone-interrupted');
  await mkdir(simulatedContainer);
  const simulatedMoved = path.join(simulatedContainer, 'version');
  await rename(goneDirectory, simulatedMoved);
  await assert.rejects(lstat(goneDirectory), { code: 'ENOENT' });
  const tempBefore = await snapshotTree(provider.temporaryRoot);

  assert.deepEqual(
    await provider.deleteVersion({ versionId: 'run-residual-gone', masterKey }),
    { remoteDeleted: true, removed: 0 },
  );
  assert.deepEqual(await snapshotTree(provider.temporaryRoot), tempBefore);

  assert.deepEqual(
    await provider.deleteVersion({ versionId: 'run-residual-other', masterKey }),
    { remoteDeleted: true, removed: 1 },
  );
  assert.deepEqual(await readdir(provider.versionsRoot), ['run-residual-keep']);
  assert.deepEqual(await snapshotTree(provider.temporaryRoot), tempBefore);
  assert.equal(await readFile(oldDescriptor, 'utf8'), 'old residual descriptor sentinel');
  assert.equal(await readFile(oldUnknown, 'utf8'), 'unknown old temp file');
  assert.ok(await readFile(path.join(simulatedMoved, 'descriptor.json')));

  const restored = await directRestore({
    repositoryRoot, masterKey, versionId: 'run-residual-keep', restoreRoot,
    targetPath: 'keep-after-residual', commandId: 'cmd-keep-after-residual',
  });
  assert.equal(await readFile(path.join(restored.restoredPath, 'data.txt'), 'utf8'), '保留批次内容');
});

test('临时目录为符号链接时不使用未校验 .tmp 且保全目标', async (t) => {
  const { base, provider } = await fixture(t);
  const masterKey = Buffer.alloc(32, 90);
  const targetObject = await publishTestObject(provider, Buffer.from('.tmp 链接测试目标对象'));
  const retainedObject = await publishTestObject(provider, Buffer.from('.tmp 链接测试保留对象'));
  await writeSyntheticEncryptedVersion(provider, masterKey, {
    versionId: 'run-tmplink-target', fileObjects: [{ path: 'target.txt', object: targetObject }],
  });
  await writeSyntheticEncryptedVersion(provider, masterKey, {
    versionId: 'run-tmplink-retained', fileObjects: [{ path: 'retained.txt', object: retainedObject }],
  });
  const movedTmp = path.join(base, 'moved-tmp');
  await rename(provider.temporaryRoot, movedTmp);
  await symlink(movedTmp, provider.temporaryRoot);
  await assert.rejects(
    provider.deleteVersion({ versionId: 'run-tmplink-target', masterKey }),
    { code: 'UNSAFE_PATH' },
  );
  assert.ok(await readFile(path.join(provider.versionsRoot, 'run-tmplink-target', 'descriptor.json')));
  assert.ok(await readFile(provider.objectPath(targetObject.objectRef)));
  assert.ok(await readFile(provider.objectPath(retainedObject.objectRef)));
});
