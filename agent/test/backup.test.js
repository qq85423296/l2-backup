import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, stat, symlink, utimes, writeFile } from 'node:fs/promises';
import {
  PUBLIC_VERSION_LIMITS,
  RESTORE_RECEIPT_FILE,
  backupObjectsEvidence,
  backupObjectsManifest,
  directBackup,
  directRestore,
  objectsEvidenceDigest,
  publicVersion,
  verifyVersion,
} from '../src/backup.js';
import { assertRelativePath } from '../src/paths.js';

async function fixture(t) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-backup-test-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const sourceRoot = path.join(base, 'sources');
  const source = path.join(sourceRoot, 'projects', '站点');
  const repositoryRoot = path.join(base, 'repository');
  const restoreRoot = path.join(base, 'recovery');
  await mkdir(source, { recursive: true });
  const masterKey = `base64:${Buffer.alloc(32, 7).toString('base64')}`;
  return {
    base, sourceRoot, source, repositoryRoot, restoreRoot, masterKey,
    backup(runId, extra = {}) {
      return directBackup({
        runId,
        nodeId: 'node-test',
        taskId: 'task-test',
        sourcePaths: [source],
        sourceRoots: [sourceRoot],
        repositoryRoot,
        masterKey,
        ...extra,
      });
    },
  };
}

test('小文件/多级目录/空文件/中文名：加密对象、强核验和独立恢复', async (t) => {
  const f = await fixture(t);
  const contents = new Map([
    ['small.txt', Buffer.from('a very distinct plaintext secret\n')],
    ['一级/二级/空文件.bin', Buffer.alloc(0)],
    ['一级/二级/中文数据.txt', Buffer.from('加密备份：真实读取、解密、gunzip、hash。\n'.repeat(4))],
  ]);
  for (const [name, value] of contents) {
    await mkdir(path.dirname(path.join(f.source, name)), { recursive: true });
    await writeFile(path.join(f.source, name), value);
  }
  await mkdir(path.join(f.source, '空目录'));

  const result = await f.backup('run-basic');
  assert.equal(result.versionId, 'run-basic');
  assert.equal(result.runId, 'run-basic');
  assert.equal(result.fileCount, 3);
  assert.equal(result.verification, '强核验');
  assert.equal(result.verificationLevel, 'FULL_READBACK_SHA256');
  // 真实 directBackup 的公开摘要必须携带完整对象证据：条目、总数与摘要；
  // 字节合计在取得核验结果后独立求和断言。
  assert.equal(result.objects.length, 5, 'descriptor + 清单 + 3 个文件对象');
  assert.equal(result.objectsTotal, 5);
  assert.equal(result.objectsTruncated, false);
  assert.match(result.objectsDigest, /^sha256:[a-f0-9]{64}$/);

  const verified = await verifyVersion({ repositoryRoot: f.repositoryRoot, masterKey: f.masterKey, versionId: 'run-basic' });
  assert.equal(verified.fileCount, 3);
  assert.equal(verified.summary.directoryCount, 4);
  assert.ok(verified.manifest.entries.some((entry) => entry.path.endsWith('空目录')));
  // objectsBytes 独立求和：加密清单密文字节 + 全部文件对象密文字节。
  const independentBytes = verified.descriptor.manifest.ciphertextSize
    + verified.manifest.entries.filter((entry) => entry.type === 'file')
      .reduce((total, entry) => total + entry.ciphertextSize, 0);
  assert.ok(Number.isSafeInteger(result.objectsBytes) && result.objectsBytes > 0,
    '真实备份的 objectsBytes 必须是非空正整数，禁止 undefined 相等式通过');
  assert.equal(result.objectsBytes, independentBytes, 'objectsBytes 必须等于非 descriptor 对象字节合计');
  assert.equal(result.objectsDigest, backupObjectsEvidence(result.objects).digest,
    '完整对象的证据摘要必须与全量对象集合一致');

  const manifestCiphertext = await readFile(path.join(f.repositoryRoot, ...verified.descriptor.manifest.objectRef.split('/')));
  assert.equal(manifestCiphertext.includes(Buffer.from('中文数据.txt')), false, '加密清单不得泄露文件名');
  for (const entry of verified.manifest.entries.filter((item) => item.type === 'file')) {
    const ciphertext = await readFile(path.join(f.repositoryRoot, ...entry.objectRef.split('/')));
    const sourceName = entry.path.slice('projects/站点/'.length);
    const plaintext = contents.get(sourceName);
    assert.notDeepEqual(ciphertext, plaintext);
    if (plaintext.length > 0) assert.equal(ciphertext.includes(plaintext), false, '密文对象不得包含完整明文');
    assert.match(entry.ciphertextDigest, /^sha256:[0-9a-f]{64}$/);
    assert.ok(entry.objectRef.includes(entry.ciphertextDigest.slice(7)), '对象以密文 SHA-256 命名');
  }

  await writeFile(path.join(f.source, 'small.txt'), 'source changed after backup');
  const restored = await directRestore({
    repositoryRoot: f.repositoryRoot,
    masterKey: f.masterKey,
    versionId: 'run-basic',
    restoreRoot: f.restoreRoot,
    targetPath: 'staging/independent',
  });
  assert.equal(restored.status, 'PENDING_REVIEW');
  assert.equal(restored.reviewStatus, '待人工复核');
  for (const [name, value] of contents) {
    assert.deepEqual(await readFile(path.join(restored.restoredPath, 'projects', '站点', name)), value);
  }
  const versions = await readdir(path.join(f.repositoryRoot, 'versions'));
  assert.deepEqual(versions, ['run-basic']);
});

test('强核验检测密文篡改，恢复认证失败前不写最终目标', async (t) => {
  const f = await fixture(t);
  await writeFile(path.join(f.source, 'evidence.txt'), 'tamper-evident payload'.repeat(20));
  await f.backup('run-tamper');
  const verified = await verifyVersion({ repositoryRoot: f.repositoryRoot, masterKey: f.masterKey, versionId: 'run-tamper' });
  const entry = verified.manifest.entries.find((item) => item.type === 'file');
  const objectPath = path.join(f.repositoryRoot, ...entry.objectRef.split('/'));
  const bytes = await readFile(objectPath);
  bytes[45] ^= 0x80;
  await writeFile(objectPath, bytes);

  await assert.rejects(
    verifyVersion({ repositoryRoot: f.repositoryRoot, masterKey: f.masterKey, versionId: 'run-tamper' }),
    (error) => error.code === 'CHECKSUM_MISMATCH' || error.code === 'OBJECT_DECODE_FAILED',
  );
  await assert.rejects(directRestore({
    repositoryRoot: f.repositoryRoot,
    masterKey: f.masterKey,
    versionId: 'run-tamper',
    restoreRoot: f.restoreRoot,
    targetPath: 'must-not-exist',
  }));
  await assert.rejects(readFile(path.join(f.restoreRoot, 'must-not-exist', 'projects', '站点', 'evidence.txt')), { code: 'ENOENT' });
});

test('源 symlink 逃逸和恢复绝对路径/.. 均被拒绝，已有目标不可覆盖', async (t) => {
  const f = await fixture(t);
  const outside = path.join(f.base, 'outside.txt');
  await writeFile(outside, 'outside secret');
  await symlink(outside, path.join(f.source, 'escape-link'));
  await assert.rejects(f.backup('run-symlink'), { code: 'SYMLINK_NOT_ALLOWED' });
  await rm(path.join(f.source, 'escape-link'));
  await writeFile(path.join(f.source, 'safe.txt'), 'safe');
  await f.backup('run-paths');

  for (const targetPath of ['../escape', '/absolute/escape', 'a/../../escape', 'C:\\escape', 'bad\0path']) {
    await assert.rejects(directRestore({
      repositoryRoot: f.repositoryRoot,
      masterKey: f.masterKey,
      versionId: 'run-paths',
      restoreRoot: f.restoreRoot,
      targetPath,
    }), { code: 'UNSAFE_PATH' });
  }
  for (const unsafe of ['../x', '/x', 'a//b', './x', 'a/../b']) {
    assert.throws(() => assertRelativePath(unsafe), { code: 'UNSAFE_PATH' });
  }

  const options = {
    repositoryRoot: f.repositoryRoot,
    masterKey: f.masterKey,
    versionId: 'run-paths',
    restoreRoot: f.restoreRoot,
    targetPath: 'same-target',
  };
  const first = await directRestore(options);
  const restoredFile = path.join(first.restoredPath, 'projects', '站点', 'safe.txt');
  await writeFile(restoredFile, 'manual review changes must survive');
  await assert.rejects(directRestore(options), { code: 'TARGET_EXISTS' });
  assert.equal(await readFile(restoredFile, 'utf8'), 'manual review changes must survive');
});

test('仅认证同命令且内容/权限/mtime 未变才可补验，人工改动或陌生所有权仍拒绝', async (t) => {
  const f = await fixture(t);
  await writeFile(path.join(f.source, 'owned.txt'), 'published restore payload');
  await f.backup('run-owned-restore');
  const options = {
    repositoryRoot: f.repositoryRoot,
    masterKey: f.masterKey,
    versionId: 'run-owned-restore',
    restoreRoot: f.restoreRoot,
    targetPath: 'owned-target',
    commandId: 'restore-command-owner',
  };
  const first = await directRestore(options);
  const restoredFile = path.join(first.restoredPath, 'projects', '站点', 'owned.txt');
  const restoredDirectory = path.dirname(restoredFile);
  const before = await readFile(restoredFile);
  const receipt = JSON.parse(await readFile(path.join(first.restoredPath, RESTORE_RECEIPT_FILE), 'utf8'));
  assert.equal(receipt.format, 'restore-receipt/2');
  assert.match(receipt.mac, /^[0-9a-f]{64}$/);
  const resumed = await directRestore(options);
  assert.equal(resumed.resumed, true);
  assert.equal(resumed.status, 'PENDING_REVIEW');
  assert.deepEqual(await readFile(restoredFile), before);
  await assert.rejects(directRestore({ ...options, commandId: 'different-command' }), { code: 'TARGET_EXISTS' });

  const originalFile = await stat(restoredFile);
  const originalFileMode = originalFile.mode & 0o777;
  await chmod(restoredFile, originalFileMode === 0o600 ? 0o640 : 0o600);
  await assert.rejects(directRestore(options), { code: 'RESTORE_CONTENT_MISMATCH' });
  await chmod(restoredFile, originalFileMode);
  assert.equal((await directRestore(options)).resumed, true);
  const changedTime = new Date('2001-01-01T00:00:00.000Z');
  await utimes(restoredFile, changedTime, changedTime);
  await assert.rejects(directRestore(options), { code: 'RESTORE_CONTENT_MISMATCH' });
  await utimes(restoredFile, originalFile.atime, new Date(originalFile.mtimeMs));
  assert.equal((await directRestore(options)).resumed, true);

  const originalDirectory = await stat(restoredDirectory);
  const originalDirectoryMode = originalDirectory.mode & 0o777;
  await chmod(restoredDirectory, originalDirectoryMode === 0o700 ? 0o750 : 0o700);
  await assert.rejects(directRestore(options), { code: 'RESTORE_CONTENT_MISMATCH' });
  await chmod(restoredDirectory, originalDirectoryMode);
  assert.equal((await directRestore(options)).resumed, true);
  await utimes(restoredDirectory, changedTime, changedTime);
  await assert.rejects(directRestore(options), { code: 'RESTORE_CONTENT_MISMATCH' });
  await utimes(restoredDirectory, originalDirectory.atime, new Date(originalDirectory.mtimeMs));
  assert.equal((await directRestore(options)).resumed, true);

  await writeFile(restoredFile, 'human changed staging before retry');
  await assert.rejects(directRestore(options), { code: 'RESTORE_CONTENT_MISMATCH' });
  assert.equal(await readFile(restoredFile, 'utf8'), 'human changed staging before retry');
});

test('离线 receipt 改 commandId 或破坏 MAC 不得伪造在线恢复所有权', async (t) => {
  const f = await fixture(t);
  await writeFile(path.join(f.source, 'receipt.txt'), 'receipt authentication payload');
  await f.backup('run-receipt-authentication');
  const base = {
    repositoryRoot: f.repositoryRoot,
    masterKey: f.masterKey,
    versionId: 'run-receipt-authentication',
    restoreRoot: f.restoreRoot,
  };
  const offline = await directRestore({ ...base, targetPath: 'offline-receipt' });
  const offlineReceiptPath = path.join(offline.restoredPath, RESTORE_RECEIPT_FILE);
  const offlineReceipt = JSON.parse(await readFile(offlineReceiptPath, 'utf8'));
  assert.equal(offlineReceipt.commandId, null);
  await writeFile(offlineReceiptPath, JSON.stringify({ ...offlineReceipt, commandId: 'forged-online-command' }));
  await assert.rejects(directRestore({
    ...base, targetPath: 'offline-receipt', commandId: 'forged-online-command',
  }), { code: 'TARGET_EXISTS' });

  const online = await directRestore({ ...base, targetPath: 'online-receipt', commandId: 'real-online-command' });
  const onlineReceiptPath = path.join(online.restoredPath, RESTORE_RECEIPT_FILE);
  const onlineReceipt = JSON.parse(await readFile(onlineReceiptPath, 'utf8'));
  await writeFile(onlineReceiptPath, JSON.stringify({ ...onlineReceipt, mac: '0'.repeat(64) }));
  await assert.rejects(directRestore({
    ...base, targetPath: 'online-receipt', commandId: 'real-online-command',
  }), { code: 'TARGET_EXISTS' });
});

test('源文件稳定窗口内变化会失败且不提交 descriptor', async (t) => {
  const f = await fixture(t);
  const sourceFile = path.join(f.source, 'changing.txt');
  await writeFile(sourceFile, 'first stable observation');
  let revision = 0;
  // Keep changing throughout the scan/stability/read window. A single 25ms
  // timer could fire before the backup even scanned the file under load,
  // turning this into an occasional false success rather than a real assertion.
  const timer = setInterval(() => {
    revision += 1;
    writeFile(sourceFile, `changed during stability window ${revision}`).catch(() => {});
  }, 10);
  t.after(() => clearInterval(timer));
  await assert.rejects(f.backup('run-stability', { stabilityMs: 120 }), { code: 'SOURCE_CHANGED' });
  clearInterval(timer);
  await assert.rejects(readFile(path.join(f.repositoryRoot, 'versions', 'run-stability', 'descriptor.json')), { code: 'ENOENT' });
});

test('相同 runId 幂等重跑及并发执行只提交一个版本，旧内容不被源变化改写', async (t) => {
  const f = await fixture(t);
  const file = path.join(f.source, 'versioned.txt');
  await writeFile(file, 'original version');
  const options = { runId: 'run-idempotent' };
  const [first, concurrent] = await Promise.all([f.backup('run-idempotent'), f.backup('run-idempotent')]);
  assert.equal(first.manifestDigest, concurrent.manifestDigest);
  await writeFile(file, 'new source must not mutate old version');
  const rerun = await f.backup('run-idempotent', options);
  assert.equal(rerun.manifestDigest, first.manifestDigest);
  assert.equal(rerun.createdAt, first.createdAt);
  assert.deepEqual(await readdir(path.join(f.repositoryRoot, 'versions')), ['run-idempotent']);

  const restored = await directRestore({
    repositoryRoot: f.repositoryRoot,
    masterKey: f.masterKey,
    versionId: 'run-idempotent',
    restoreRoot: f.restoreRoot,
    targetPath: 'old-version',
  });
  assert.equal(await readFile(path.join(restored.restoredPath, 'projects', '站点', 'versioned.txt'), 'utf8'), 'original version');
});

test('offline-restore CLI 不依赖控制面且可脱离源目录恢复', async (t) => {
  const f = await fixture(t);
  await mkdir(path.join(f.source, 'nested'));
  await writeFile(path.join(f.source, 'nested', '离线.txt'), 'offline restore payload');
  await f.backup('run-offline');
  await rm(f.sourceRoot, { recursive: true, force: true });
  const cli = fileURLToPath(new URL('../src/offline-restore.js', import.meta.url));
  const output = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [
      cli,
      '--repository-root', f.repositoryRoot,
      '--version-id', 'run-offline',
      '--restore-root', f.restoreRoot,
      '--target', 'offline/result',
    ], {
      env: {
        PATH: process.env.PATH,
        BACKUP_MASTER_KEY: f.masterKey,
        CONTROL_URL: 'http://127.0.0.1:1/unreachable',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('error', reject);
    child.on('exit', (code) => code === 0 ? resolve(stdout) : reject(new Error(`CLI ${code}: ${stderr}`)));
  });
  const result = JSON.parse(output);
  assert.equal(result.status, 'PENDING_REVIEW');
  assert.equal(await readFile(path.join(result.restoredPath, 'projects', '站点', 'nested', '离线.txt'), 'utf8'), 'offline restore payload');
});

// ---------------------------------------------------------------------------
// P0-2 大目录超限：公开摘要预算、全量对象证据与线性构造（全部合成元数据，
// 不落真实源文件；覆盖 10000+、10 万、长路径与 UTF-8 字节上限）。

function syntheticEntry(index, { longPath = false } = {}) {
  const hex = createHash('sha256').update(`synthetic-${index}`).digest('hex');
  const filePath = longPath
    ? `数据目录/层级-${index % 97}/${'长路径段'.repeat(24)}-${index}/文件-${index}.txt`
    : `data/file-${index}.txt`;
  return {
    type: 'file',
    path: filePath,
    size: 24,
    plaintextDigest: `sha256:${hex}`,
    objectRef: `objects/${hex.slice(0, 2)}/${hex.slice(2, 4)}/${hex}.bin`,
    ciphertextDigest: `sha256:${createHash('sha256').update(`cipher-${index}`).digest('hex')}`,
    ciphertextSize: 40,
    mode: 0o644,
    mtimeMs: 1000,
  };
}

function syntheticResult(count, { longPath = false } = {}) {
  const entries = Array.from({ length: count }, (_, index) => syntheticEntry(index, { longPath }));
  return {
    versionId: 'run-synthetic',
    runId: 'run-synthetic',
    nodeId: 'node-synthetic',
    taskId: 'task-synthetic',
    createdAt: '2026-12-26T00:00:00.000Z',
    sizeBytes: 24 * count,
    fileCount: count,
    manifestDigest: `sha256:${'a'.repeat(64)}`,
    manifestCiphertextDigest: `sha256:${'b'.repeat(64)}`,
    manifest: { entries },
    summary: { fileCount: count, sizeBytes: 24 * count, objectCount: count + 1 },
    descriptor: {
      encryption: 'AES-256-GCM',
      encrypted: true,
      manifest: {
        objectRef: 'objects/ab/cd/ef0123456789012345678901234567890123456789012345678901234567890.bin',
        ciphertextDigest: `sha256:${'b'.repeat(64)}`,
        ciphertextSize: 4096,
      },
    },
  };
}

test('公开摘要按条数与字节预算截断并如实标记，字节含数组括号与逗号', () => {
  const result = publicVersion(syntheticResult(10_001), '/repository');
  assert.ok(result.manifest.length <= PUBLIC_VERSION_LIMITS.manifestMaxEntries);
  assert.equal(result.manifestTruncated, true);
  assert.ok(Buffer.byteLength(JSON.stringify(result.manifest)) <= PUBLIC_VERSION_LIMITS.manifestMaxBytes, 'manifest 序列化字节必须计入括号与逗号');
  assert.ok(result.objects.length <= PUBLIC_VERSION_LIMITS.objectsMaxEntries);
  assert.equal(result.objectsTruncated, true);
  assert.ok(Buffer.byteLength(JSON.stringify(result.objects)) <= PUBLIC_VERSION_LIMITS.objectsMaxBytes, 'objects 序列化字节必须计入括号与逗号');
  // 截断的对象仍是稳定前缀：descriptor 与 manifest 入口必须保留。
  assert.equal(result.objects[0].kind, 'descriptor');
  assert.equal(result.objects[1].kind, 'manifest');
  // 全量证据不因前缀截断而失真；字节合计用独立求和断言为正数，
  // 不得退化为两个 undefined 相等。
  assert.equal(result.objectsTotal, 10_001 + 2);
  const full = backupObjectsManifest(syntheticResult(10_001), { maxEntries: 1e9, maxBytes: 1e9 });
  assert.equal(full.objects.length, 10_001 + 2);
  assert.equal(result.objectsDigest, full.digest);
  assert.equal(result.objectsTotal, full.total);
  const independentBytes = 4096 + 10_001 * 40;
  assert.equal(result.objectsBytes, independentBytes, 'objectsBytes 必须等于 manifest 与全部文件对象字节合计');
  assert.equal(full.bytes, independentBytes);
  assert.ok(Number.isSafeInteger(result.objectsBytes) && result.objectsBytes > 0,
    'objectsBytes 必须是非空正整数，禁止 undefined 相等式通过');
});

test('10 万合成条目线性构造，长路径与 UTF-8 不突破字节预算', () => {
  const started = Date.now();
  const count = 100_000;
  const result = publicVersion(syntheticResult(count, { longPath: true }), '/repository');
  const elapsed = Date.now() - started;
  assert.ok(elapsed < 30_000, `100k 合成条目的摘要构造必须保持线性（实际 ${elapsed}ms）`);
  assert.equal(result.fileCount, count);
  // 长路径条目字节更大，先触及字节预算也必须如实截断并保留全量证据。
  assert.ok(result.objects.length <= PUBLIC_VERSION_LIMITS.objectsMaxEntries);
  assert.equal(result.objectsTruncated, true);
  assert.equal(result.objectsTotal, count + 2);
  assert.ok(Buffer.byteLength(JSON.stringify(result.objects)) <= PUBLIC_VERSION_LIMITS.objectsMaxBytes);
  assert.ok(Buffer.byteLength(JSON.stringify(result.manifest)) <= PUBLIC_VERSION_LIMITS.manifestMaxBytes);
  const manifestBytes = Buffer.byteLength(JSON.stringify(result.manifest));
  assert.ok(manifestBytes > 1024 * 1024, '长路径条目应实际触及字节预算而非只靠条数截断');
  // 逐条字节数直接来自 Buffer（UTF-8），不是 JS 字符串长度。
  const firstPath = result.manifest[0].path;
  assert.ok(firstPath.includes('长路径段'));
  assert.ok(Buffer.byteLength(firstPath) > firstPath.length, 'UTF-8 路径字节数必须大于字符数，预算按字节计');
});

test('全量对象证据：确定性摘要、顺序敏感且 bytes 不含 descriptor', () => {
  const objects = [
    { id: 'd', name: 'descriptor.json', path: 'versions/run/descriptor.json', kind: 'descriptor' },
    { id: 'm', name: 'manifest.json', path: 'objects/aa/bb/c0ffee.bin', kind: 'manifest', sha256: `sha256:${'1'.repeat(64)}`, sizeBytes: 111 },
    { id: 'f1', name: 'c0ffee1.bin', path: 'objects/cc/dd/c0ffee1.bin', kind: 'object', sha256: `sha256:${'2'.repeat(64)}`, sizeBytes: 222 },
  ];
  const evidence = backupObjectsEvidence(objects);
  assert.equal(evidence.total, 3);
  assert.equal(evidence.bytes, 333, 'descriptor 不计入字节合计');
  const records = [
    ['objects/aa/bb/c0ffee.bin', 111, `sha256:${'1'.repeat(64)}`],
    ['objects/cc/dd/c0ffee1.bin', 222, `sha256:${'2'.repeat(64)}`],
  ];
  assert.equal(evidence.digest, objectsEvidenceDigest(records));
  // 固定向量锁定投影方案：与控制面实现（control.js canonicalObjectsDigest）
  // 使用同一已知摘要，两侧不得单独演化。
  assert.equal(evidence.digest, 'sha256:b005142573fca3f8f2881e82e9e8ff2cdc61ef77a26db60f9907d32eb3c53361');
  const reordered = backupObjectsEvidence([...objects].toReversed());
  assert.notEqual(reordered.digest, evidence.digest, '证据摘要必须顺序敏感');
  // 两个清单条目引用同一 objectRef：对象集合按去重计算，证据不受影响。
  const duplicated = backupObjectsManifest({
    descriptor: {
      versionId: 'run-dup',
      manifest: {
        objectRef: 'objects/aa/bb/c0ffee.bin',
        ciphertextDigest: `sha256:${'1'.repeat(64)}`,
        ciphertextSize: 111,
      },
    },
    manifest: {
      entries: [
        { type: 'file', path: 'a.txt', objectRef: 'objects/cc/dd/c0ffee1.bin', ciphertextDigest: `sha256:${'2'.repeat(64)}`, ciphertextSize: 222 },
        { type: 'file', path: 'b.txt', objectRef: 'objects/cc/dd/c0ffee1.bin', ciphertextDigest: `sha256:${'2'.repeat(64)}`, ciphertextSize: 222 },
      ],
    },
  }, { maxEntries: 1e9, maxBytes: 1e9 });
  assert.equal(duplicated.total, 3, '重复 objectRef 只计一次');
  assert.equal(duplicated.digest, backupObjectsEvidence([
    { path: 'versions/run-dup/descriptor.json', kind: 'descriptor' },
    { path: 'objects/aa/bb/c0ffee.bin', kind: 'manifest', sha256: `sha256:${'1'.repeat(64)}`, sizeBytes: 111 },
    { path: 'objects/cc/dd/c0ffee1.bin', kind: 'object', sha256: `sha256:${'2'.repeat(64)}`, sizeBytes: 222 },
  ]).digest);
  const missingSize = backupObjectsEvidence([
    ...objects,
    { id: 'f2', name: 'x.bin', path: 'objects/ff/ff/x.bin', kind: 'object', sha256: `sha256:${'3'.repeat(64)}` },
  ]);
  assert.equal(missingSize.bytes, null, '任一对象缺 sizeBytes 时字节合计记 null');
  assert.equal(missingSize.total, 4);
});
