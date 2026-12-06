import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, stat, symlink, utimes, writeFile } from 'node:fs/promises';
import { RESTORE_RECEIPT_FILE, directBackup, directRestore, verifyVersion } from '../src/backup.js';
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

  const verified = await verifyVersion({ repositoryRoot: f.repositoryRoot, masterKey: f.masterKey, versionId: 'run-basic' });
  assert.equal(verified.fileCount, 3);
  assert.equal(verified.summary.directoryCount, 4);
  assert.ok(verified.manifest.entries.some((entry) => entry.path.endsWith('空目录')));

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
