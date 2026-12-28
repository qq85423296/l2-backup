import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, readdir, rm, stat, utimes, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { BackupAgent } from '../src/agent.js';
import { directBackup, verifyVersion, restoreOriginals } from '../src/backup.js';
import { readPlaintextObject, readPlaintextObjectToBuffer, verifyPlaintextObject } from '../src/object-codec.js';

// ---------------------------------------------------------------------------
// §11.7 Agent 原文件恢复（RESTORE_DOWNLOAD mode:"original"）隔离测试。
// 全部使用合成材料：真实 directBackup 产生的加密 local-fs 批次 + 手工
// 构造的明文 ZIP 批次替身。selectionDigest 由本文件按冻结公式独立计算
// （与控制面实现同式但不复用 Agent 代码），用于验证契约一致性。

function controlStub(acks) {
  return {
    async heartbeat() { return {}; },
    async pullConfig() { return { configVersion: 1, tasks: [] }; },
    async ackConfig() { return {}; },
    async pullCommands() { return { commands: [] }; },
    async ackCommand(id, payload) {
      acks.push({ id, status: payload.status, message: payload.message, payload: payload.payload || {} });
      return {};
    },
    async sendEvents() { return { results: [] }; },
  };
}

/** 规范展开（§11.7.3 冻结公式，独立于被测实现）。 */
function specExpand(entries, requestedPaths) {
  const byPath = new Map(entries.map((entry) => [entry.path, entry]));
  const requested = new Set();
  for (const value of requestedPaths) {
    assert.ok(byPath.has(value), `测试选择必须在清单内: ${value}`);
    requested.add(value);
  }
  const selected = [];
  for (const [entryPath, entry] of byPath) {
    let chosen = requested.has(entryPath);
    if (!chosen) {
      const segments = entryPath.split('/');
      for (let index = 1; index < segments.length && !chosen; index += 1) {
        chosen = requested.has(segments.slice(0, index).join('/'));
      }
    }
    if (chosen) selected.push(entry);
  }
  selected.sort((left, right) => (left.path < right.path ? -1 : left.path > right.path ? 1 : 0));
  let fileCount = 0;
  let directoryCount = 0;
  let sizeBytes = 0;
  const tuples = selected.map((entry) => {
    if (entry.type === 'file') {
      fileCount += 1;
      sizeBytes += entry.size;
      return [entry.path, 'file', entry.size, entry.plaintextDigest];
    }
    directoryCount += 1;
    return [entry.path, 'directory', null, null];
  });
  return {
    selected,
    tuples,
    fileCount,
    directoryCount,
    sizeBytes,
    selectionDigest: `sha256:${createHash('sha256').update(JSON.stringify(tuples), 'utf8').digest('hex')}`,
  };
}

const SOURCE_FILES = new Map([
  ['a.txt', '第一个原文件内容，用于端到端恢复比对。'],
  ['zero.bin', ''],
  ['sub/other.txt', '子目录里的另一个文件。'],
  ['sub/nested/deep.txt', '更深层级的原文件内容。'],
]);

async function buildEncryptedBatch(t, { subdirectory = '' } = {}) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-orig-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const sourceRoot = path.join(base, 'source');
  await mkdir(sourceRoot, { recursive: true });
  for (const [name, value] of SOURCE_FILES) {
    await mkdir(path.dirname(path.join(sourceRoot, name)), { recursive: true });
    await writeFile(path.join(sourceRoot, name), value);
  }
  await mkdir(path.join(sourceRoot, 'sub', 'empty-dir'));
  await utimes(path.join(sourceRoot, 'a.txt'), new Date('2026-12-01T08:00:00.000Z'), new Date('2026-12-01T08:00:00.000Z'));
  const repositoryRoot = path.join(base, 'repository');
  const downloadRoot = path.join(base, 'downloads');
  const restoreRoot = path.join(base, 'restore');
  const masterKey = Buffer.alloc(32, 9);
  const version = await directBackup({
    runId: 'run-orig-1',
    taskId: 'task-orig',
    nodeId: 'node-source-1',
    // 以目录为源让清单包含显式目录条目（含空目录与隐式父目录）。
    sourcePaths: [path.join(sourceRoot, 'a.txt'), path.join(sourceRoot, 'zero.bin'), path.join(sourceRoot, 'sub')],
    sourceRoots: [sourceRoot],
    repositoryRoot,
    subdirectory,
    encrypted: true,
    masterKey,
    excludedRoots: [path.join(base, 'state'), restoreRoot, downloadRoot],
  });
  assert.equal(version.versionId, 'run-orig-1');
  const verified = subdirectory
    ? await verifyVersion({
      repositoryRoot: path.join(repositoryRoot, subdirectory), masterKey, versionId: 'run-orig-1',
    })
    : await verifyVersion({ repositoryRoot, masterKey, versionId: 'run-orig-1' });
  return {
    base, sourceRoot, repositoryRoot, downloadRoot, restoreRoot, masterKey, version, verified,
    versionId: 'run-orig-1', taskId: 'task-orig', sourceNodeId: 'node-source-1',
  };
}

function agentFor(t, batch, { stateDir = null, extra = {} } = {}) {
  const state = stateDir || path.join(batch.base, 'state');
  const config = {
    controlUrl: 'http://control.invalid', nodeId: 'node-target-9',
    stateDir: state, dataDir: path.join(batch.base, 'data'),
    installDir: path.join(batch.base, 'opt-agent'), serviceName: 'l2-cloud-backup-agent.service',
    sourceRoots: [batch.sourceRoot], repositoryRoot: batch.repositoryRoot,
    restoreRoot: batch.restoreRoot, downloadRoot: batch.downloadRoot,
    masterKey: batch.masterKey, agentVersion: '0.2.5',
    requestTimeoutMs: 1000, pollIntervalMs: 100, metricsIntervalMs: 1000,
    spoolReservedBytes: 1024 * 1024,
    ...extra,
  };
  const acks = [];
  const agent = new BackupAgent({ config, controlClient: controlStub(acks) });
  return { agent, acks, config };
}

async function startAgent(t, batch, options = {}) {
  const handle = agentFor(t, batch, options);
  await handle.agent.state.init();
  await handle.agent.state.saveIdentity({ nodeId: 'node-target-9', agentToken: 't', protocolVersion: '1.0' });
  return handle;
}

/** 按控制面 createOriginalRestore 的冻结字段构造命令 payload。 */
function originalPayload(batch, paths, {
  restoreJobId = 'job-orig-1', commandId = 'cmd-orig-1', targetPath = null, expansionOf = null, rootRef = null,
  subdirectory = '', extra = {},
} = {}) {
  const expansion = specExpand((expansionOf ?? batch.verified).manifest.entries, paths);
  const finalTargetPath = targetPath ?? `original-${restoreJobId}`;
  return {
    payload: {
      restoreJobId,
      versionId: batch.versionId,
      runId: batch.versionId,
      taskId: batch.taskId,
      targetPath: finalTargetPath,
      targetRoot: batch.downloadRoot,
      downloadOnly: false,
      mode: 'original',
      paths,
      manifestDigest: batch.verified.manifestDigest,
      selectionDigest: expansion.selectionDigest,
      fileCount: expansion.fileCount,
      directoryCount: expansion.directoryCount,
      sizeBytes: expansion.sizeBytes,
      subdirectory,
      provider: 'local-fs',
      accountId: 'account-orig',
      targetAccountId: 'account-orig',
      rootRef: rootRef ?? batch.repositoryRoot,
      repositoryRoot: rootRef ?? batch.repositoryRoot,
      config: { authGeneration: 0 },
      versionSnapshot: {
        versionId: batch.versionId,
        runId: batch.versionId,
        taskId: batch.taskId,
        nodeId: batch.sourceNodeId,
        targetAccountId: 'account-orig',
        provider: 'local-fs',
        createdAt: '2026-12-28T00:00:00.000Z',
        manifestDigest: batch.verified.manifestDigest,
      },
      ...extra,
    },
    expansion,
    commandId,
  };
}

async function runOriginalCommand(agent, { payload, commandId }) {
  await agent.processCommand({ id: commandId, type: 'RESTORE_DOWNLOAD', payload });
}

function findAck(acks, commandId) {
  return acks.find((item) => item.id === commandId && ['COMPLETED', 'FAILED'].includes(item.status));
}

// ---------------------------------------------------------------------------
// 端到端：真实加密批次 → mode:original 恢复。

test('真实加密批次按清单选择恢复原文件：回执逐字段、内容、空目录与相对路径', async (t) => {
  const batch = await buildEncryptedBatch(t);
  const paths = ['sub', 'a.txt', 'zero.bin', 'sub/empty-dir'];
  const { payload, expansion, commandId } = originalPayload(batch, paths);
  const { agent, acks } = await startAgent(t, batch);
  await runOriginalCommand(agent, { payload, commandId });

  const ack = findAck(acks, commandId);
  assert.ok(ack, `恢复应完成，实际 ACK: ${JSON.stringify(acks.map((a) => [a.status, a.message]))}`);
  const targetDir = path.join(batch.downloadRoot, `original-job-orig-1`);
  assert.deepEqual(Object.keys(ack.payload).sort(), ['commandId', 'directoryCount', 'fileCount', 'manifestDigest',
    'mode', 'restoreJobId', 'selectionDigest', 'sizeBytes', 'targetDir', 'verified', 'versionId'].sort());
  assert.equal(ack.payload.mode, 'original');
  assert.equal(ack.payload.commandId, commandId);
  assert.equal(ack.payload.restoreJobId, 'job-orig-1');
  assert.equal(ack.payload.versionId, batch.versionId);
  assert.equal(ack.payload.targetDir, targetDir, 'targetDir 必须与上报下载根及目标路径精确一致');
  assert.equal(ack.payload.manifestDigest, batch.verified.manifestDigest);
  assert.equal(ack.payload.selectionDigest, expansion.selectionDigest, 'selectionDigest 必须符合冻结公式');
  assert.equal(ack.payload.fileCount, expansion.fileCount);
  assert.equal(ack.payload.directoryCount, expansion.directoryCount);
  assert.equal(ack.payload.sizeBytes, expansion.sizeBytes);
  assert.equal(ack.payload.verified, true);
  assert.ok(ack.payload.fileCount >= 3 && ack.payload.directoryCount >= 2);

  // 逐项比对内容、相对路径与空目录。
  for (const [name, value] of SOURCE_FILES) {
    if (name === 'a.txt' || name === 'zero.bin' || name.startsWith('sub/')) {
      assert.deepEqual(await readFile(path.join(targetDir, name)), Buffer.from(value), `内容必须一致: ${name}`);
    }
  }
  assert.ok((await stat(path.join(targetDir, 'sub', 'empty-dir'))).isDirectory(), '空目录必须保留');
  // 未选择批次外路径：不存在额外顶层条目（除恢复所有权凭据）。
  const topLevel = new Set((await readdir(targetDir)).filter((name) => !name.startsWith('.')));
  assert.deepEqual([...topLevel].sort(), ['a.txt', 'sub', 'zero.bin']);
  // 权限与修改时间按清单恢复（a.txt 固定 mtime）。
  const restoredStat = await stat(path.join(targetDir, 'a.txt'));
  const manifestEntry = batch.verified.manifest.entries.find((entry) => entry.path === 'a.txt');
  assert.equal(restoredStat.mode & 0o777, manifestEntry.mode & 0o777);
  assert.ok(Math.abs(restoredStat.mtimeMs - new Date(manifestEntry.mtimeMs).getTime()) <= 2, 'mtime 应按清单恢复');
  // 恢复所有权凭据存在于发布目录（不计入数量），下载根无暂存残留。
  assert.ok(existsSync(path.join(targetDir, '.yidongyunpan-original-restore-receipt.json')));
  assert.deepEqual((await readdir(batch.downloadRoot)).filter((name) => !name.startsWith('.')).sort(),
    ['original-job-orig-1']);
});

test('仅选择单个深层文件：不引入未选择文件，隐式父目录不计入数量', async (t) => {
  const batch = await buildEncryptedBatch(t);
  const paths = ['sub/nested/deep.txt'];
  const { payload, expansion, commandId } = originalPayload(batch, paths, { restoreJobId: 'job-one-file' });
  const { agent, acks } = await startAgent(t, batch);
  await runOriginalCommand(agent, { payload, commandId });
  const ack = findAck(acks, commandId);
  assert.ok(ack, `恢复应完成，实际: ${JSON.stringify(acks.map((a) => [a.status, a.message]))}`);
  assert.equal(ack.payload.fileCount, 1);
  assert.equal(ack.payload.directoryCount, 0, '隐式父目录不得计入 directoryCount');
  const targetDir = path.join(batch.downloadRoot, 'original-job-one-file');
  assert.deepEqual(await readFile(path.join(targetDir, 'sub', 'nested', 'deep.txt')), Buffer.from(SOURCE_FILES.get('sub/nested/deep.txt')));
  assert.equal(existsSync(path.join(targetDir, 'sub', 'other.txt')), false, '未选择文件不得出现');
  assert.equal(existsSync(path.join(targetDir, 'sub', 'empty-dir')), false, '未选择空目录不得出现');
});

test('交叠选择只计一次且摘要与单独选择一致', async (t) => {
  const batch = await buildEncryptedBatch(t);
  const overlap = originalPayload(batch, ['sub', 'sub/other.txt', 'a.txt'], { restoreJobId: 'job-overlap' });
  const plain = originalPayload(batch, ['sub', 'a.txt'], { restoreJobId: 'job-plain' });
  assert.equal(overlap.expansion.selectionDigest, plain.expansion.selectionDigest, '交叠选择展开后必须等价');
  assert.equal(overlap.expansion.fileCount, plain.expansion.fileCount);
  assert.equal(overlap.expansion.sizeBytes, plain.expansion.sizeBytes);
  const { agent, acks } = await startAgent(t, batch);
  await runOriginalCommand(agent, { payload: overlap.payload, commandId: overlap.commandId });
  const ack = findAck(acks, overlap.commandId);
  assert.ok(ack, `交叠选择应完成，实际: ${JSON.stringify(acks.map((a) => [a.status, a.message]))}`);
  assert.equal(ack.payload.selectionDigest, plain.expansion.selectionDigest);
});

test('重复执行复验：重启后同命令复读已发布内容并返回一致回执', async (t) => {
  const batch = await buildEncryptedBatch(t);
  const paths = ['sub', 'a.txt'];
  const { payload, commandId } = originalPayload(batch, paths, { restoreJobId: 'job-retry' });
  const first = await startAgent(t, batch, { stateDir: path.join(batch.base, 'state-a') });
  await runOriginalCommand(first.agent, { payload, commandId });
  const firstAck = findAck(first.acks, commandId);
  assert.ok(firstAck && firstAck.status === 'COMPLETED', '首次恢复应完成');
  const before = await readFile(path.join(firstAck.payload.targetDir, 'a.txt'));

  // 模拟节点重启丢失本地命令状态：同一命令重新送达 → 走复验路径。
  const second = await startAgent(t, batch, { stateDir: path.join(batch.base, 'state-b') });
  await runOriginalCommand(second.agent, { payload, commandId });
  const secondAck = findAck(second.acks, commandId);
  assert.ok(secondAck && secondAck.status === 'COMPLETED', `重试复验应完成，实际: ${JSON.stringify(second.acks.map((a) => [a.status, a.message]))}`);
  assert.equal(secondAck.payload.targetDir, firstAck.payload.targetDir);
  assert.equal(secondAck.payload.selectionDigest, firstAck.payload.selectionDigest);
  assert.equal(secondAck.payload.verified, true);
  assert.equal(secondAck.payload.resumed, true, '重试复验应标记 resumed');
  assert.deepEqual(await readFile(path.join(secondAck.payload.targetDir, 'a.txt')), before, '已发布内容不得被改写');
});

test('不同命令命中同一目标目录按覆盖拒绝，内容不被改写', async (t) => {
  const batch = await buildEncryptedBatch(t);
  const first = originalPayload(batch, ['a.txt'], {
    restoreJobId: 'job-first', targetPath: 'shared-target',
  });
  const second = originalPayload(batch, ['a.txt'], {
    restoreJobId: 'job-second', commandId: 'cmd-second', targetPath: 'shared-target',
  });
  const { agent, acks } = await startAgent(t, batch);
  await runOriginalCommand(agent, { payload: first.payload, commandId: first.commandId });
  assert.ok(findAck(acks, first.commandId)?.status === 'COMPLETED');
  await runOriginalCommand(agent, { payload: second.payload, commandId: second.commandId });
  const ack = findAck(acks, second.commandId);
  assert.ok(ack && ack.status === 'FAILED', '不同命令必须按覆盖拒绝');
  assert.equal(ack.payload.error.code, 'TARGET_EXISTS');
  assert.deepEqual(await readFile(path.join(batch.downloadRoot, 'shared-target', 'a.txt')),
    Buffer.from(SOURCE_FILES.get('a.txt')), '既有内容不得被改写');
});

test('外来既有目录没有所有权凭据时拒绝覆盖且不改名顺延', async (t) => {
  const batch = await buildEncryptedBatch(t);
  const { payload, commandId } = originalPayload(batch, ['a.txt'], { restoreJobId: 'job-foreign' });
  await mkdir(path.join(batch.downloadRoot, 'original-job-foreign'), { recursive: true, mode: 0o700 });
  await writeFile(path.join(batch.downloadRoot, 'original-job-foreign', 'stray.txt'), '外来文件');
  const { agent, acks } = await startAgent(t, batch);
  await runOriginalCommand(agent, { payload, commandId });
  const ack = findAck(acks, commandId);
  assert.ok(ack && ack.status === 'FAILED', '外来目录必须拒绝');
  assert.equal(ack.payload.error.code, 'TARGET_EXISTS');
  // 禁止自动改名顺延：不出现 -2 目录。
  assert.deepEqual((await readdir(batch.downloadRoot)).sort(),
    ['original-job-foreign'], '不得生成顺延目录');
  assert.deepEqual(await readFile(path.join(batch.downloadRoot, 'original-job-foreign', 'stray.txt')),
    Buffer.from('外来文件'), '外来目录内容不得被改动');
});

// ---------------------------------------------------------------------------
// 校验次序与失败回执：所有拒绝都发生在创建下载目录之前，或给出清单内
// 具体相对路径。

test('选择展开摘要不一致在创建下载目录之前拒绝', async (t) => {
  const batch = await buildEncryptedBatch(t);
  const { payload, commandId } = originalPayload(batch, ['a.txt'], {
    restoreJobId: 'job-bad-digest',
    extra: { selectionDigest: 'sha256:' + '0'.repeat(64) },
  });
  const { agent, acks } = await startAgent(t, batch);
  await runOriginalCommand(agent, { payload, commandId });
  const ack = findAck(acks, commandId);
  assert.ok(ack && ack.status === 'FAILED');
  assert.equal(ack.payload.error.code, 'RESTORE_SELECTION_MISMATCH');
  assert.equal(existsSync(path.join(batch.downloadRoot, 'original-job-bad-digest')), false, '不得创建下载目录');
  assert.equal(existsSync(path.join(batch.downloadRoot, 'original-job-bad-digest-2')), false);
});

test('数量或字节声明不一致拒绝且不创建下载目录', async (t) => {
  const batch = await buildEncryptedBatch(t);
  const { payload, commandId } = originalPayload(batch, ['a.txt', 'zero.bin'], {
    restoreJobId: 'job-bad-count',
    extra: { fileCount: 5 },
  });
  const { agent, acks } = await startAgent(t, batch);
  await runOriginalCommand(agent, { payload, commandId });
  const ack = findAck(acks, commandId);
  assert.ok(ack && ack.status === 'FAILED');
  assert.equal(ack.payload.error.code, 'RESTORE_SELECTION_MISMATCH');
  assert.equal(existsSync(path.join(batch.downloadRoot, 'original-job-bad-count')), false);
});

test('未知选择路径、重复选择与超上限路径均拒绝', async (t) => {
  const batch = await buildEncryptedBatch(t);
  const { agent, acks } = await startAgent(t, batch);
  const cases = [
    ['未知路径', ['missing.txt'], 'SELECTION_PATH_UNKNOWN'],
    ['重复路径', ['a.txt', 'a.txt'], 'SELECTION_PATH_DUPLICATE'],
    ['非法路径', ['../escape'], 'INVALID_COMMAND'],
    ['超上限', Array.from({ length: 1001 }, () => 'a.txt'), 'INVALID_COMMAND'],
    ['空选择', [], 'INVALID_COMMAND'],
  ];
  for (const [index, [label, paths, code]] of cases.entries()) {
    const { payload, commandId } = originalPayload(batch, ['a.txt'], {
      restoreJobId: `job-bad-path-${index}`, commandId: `cmd-bad-path-${index}`,
    });
    payload.paths = paths;
    await runOriginalCommand(agent, { payload, commandId });
    const ack = findAck(acks, commandId);
    assert.ok(ack && ack.status === 'FAILED', `${label}必须拒绝`);
    assert.equal(ack.payload.error.code, code, `${label}错误码`);
    assert.equal(existsSync(path.join(batch.downloadRoot, `original-job-bad-path-${index}`)), false, `${label}不得创建下载目录`);
  }
});

test('错密钥在创建下载目录之前失败', async (t) => {
  const batch = await buildEncryptedBatch(t);
  const { payload, commandId } = originalPayload(batch, ['a.txt'], { restoreJobId: 'job-bad-key' });
  const { agent, acks } = await startAgent(t, batch, { extra: { masterKey: Buffer.alloc(32, 33) } });
  await runOriginalCommand(agent, { payload, commandId });
  const ack = findAck(acks, commandId);
  assert.ok(ack && ack.status === 'FAILED');
  assert.equal(ack.payload.error.code, 'KEY_UNWRAP_FAILED');
  assert.equal(existsSync(path.join(batch.downloadRoot, 'original-job-bad-key')), false, '错密钥不得创建下载目录');
});

test('批次对象损坏：整批强核验失败并给出清单内具体相对路径 failedPaths', async (t) => {
  const batch = await buildEncryptedBatch(t);
  const entry = batch.verified.manifest.entries.find((item) => item.path === 'sub/other.txt');
  const objectFile = path.join(batch.repositoryRoot, ...entry.objectRef.split('/'));
  const bytes = await readFile(objectFile);
  bytes[Math.floor(bytes.length / 2)] ^= 0xff;
  await writeFile(objectFile, bytes);
  const { payload, commandId } = originalPayload(batch, ['sub'], { restoreJobId: 'job-corrupt' });
  const { agent, acks } = await startAgent(t, batch);
  await runOriginalCommand(agent, { payload, commandId });
  const ack = findAck(acks, commandId);
  assert.ok(ack && ack.status === 'FAILED', '损坏对象必须失败');
  assert.ok(['CHECKSUM_MISMATCH', 'OBJECT_DECODE_FAILED'].includes(ack.payload.error.code),
    `错误码应为核验失败类: ${ack.payload.error.code}`);
  assert.ok(Array.isArray(ack.payload.failedPaths) && ack.payload.failedPaths.includes('sub/other.txt'),
    `failedPaths 必须点名具体相对路径: ${JSON.stringify(ack.payload.failedPaths)}`);
  assert.equal(existsSync(path.join(batch.downloadRoot, 'original-job-corrupt')), false, '不得创建下载目录');
});

// ---------------------------------------------------------------------------
// 命令契约：字段混入、身份复核、targetRoot、rootRef 与子目录。

test('mode:original 命令的字段混入与 downloadOnly 缺省一律拒绝', async (t) => {
  const batch = await buildEncryptedBatch(t);
  const { agent, acks } = await startAgent(t, batch);
  const cases = [
    ['downloadOnly 为 true', { downloadOnly: true }],
    ['downloadOnly 缺省', { downloadOnly: undefined }],
    ['携带 files', { files: [{ name: 'descriptor.json', path: 'versions/run-orig-1/descriptor.json' }] }],
    ['携带 includeObjects', { includeObjects: true }],
    ['携带 expectedFiles', { expectedFiles: [] }],
  ];
  for (const [index, [label, extra]] of cases.entries()) {
    const { payload, commandId } = originalPayload(batch, ['a.txt'], {
      restoreJobId: `job-mix-${index}`, commandId: `cmd-mix-${index}`,
    });
    const prepared = { ...payload, ...extra };
    if (extra.downloadOnly === undefined) delete prepared.downloadOnly;
    await runOriginalCommand(agent, { payload: prepared, commandId });
    const ack = findAck(acks, commandId);
    assert.ok(ack && ack.status === 'FAILED', `${label}必须拒绝`);
    assert.equal(ack.payload.error.code, 'INVALID_COMMAND', `${label}错误码`);
    assert.equal(existsSync(path.join(batch.downloadRoot, `original-job-mix-${index}`)), false);
  }
});

test('仅下载分支拒绝 mode 混入，原包仅下载行为保持不变', async (t) => {
  const batch = await buildEncryptedBatch(t);
  const { agent, acks } = await startAgent(t, batch);
  // 1) 旧命令带未知 mode：在仅下载分支入口拒绝。
  await agent.processCommand({
    id: 'cmd-legacy-mode',
    type: 'RESTORE_DOWNLOAD',
    payload: {
      restoreJobId: 'job-legacy-mode', versionId: batch.versionId, runId: batch.versionId,
      taskId: batch.taskId, downloadOnly: true, provider: 'local-fs', mode: 'package',
      targetPath: 'batch-legacy-mode', targetRoot: batch.downloadRoot,
      files: [{ name: 'descriptor.json', path: 'versions/run-orig-1/descriptor.json' }],
    },
  });
  const rejected = findAck(acks, 'cmd-legacy-mode');
  assert.ok(rejected && rejected.status === 'FAILED', '未知 mode 必须拒绝');
  assert.equal(rejected.payload.error.code, 'INVALID_COMMAND');
  // 2) 无 mode 的原包仅下载（includeObjects 展开）行为不变。
  await agent.processCommand({
    id: 'cmd-legacy-dl',
    type: 'RESTORE_DOWNLOAD',
    payload: {
      restoreJobId: 'job-legacy-dl', versionId: batch.versionId, runId: batch.versionId,
      taskId: batch.taskId, downloadOnly: true, provider: 'local-fs', includeObjects: true,
      targetPath: 'batch-legacy-dl', targetRoot: batch.downloadRoot,
      files: [{ name: 'descriptor.json', path: 'versions/run-orig-1/descriptor.json' }],
    },
  });
  const downloaded = findAck(acks, 'cmd-legacy-dl');
  assert.ok(downloaded && downloaded.status === 'COMPLETED',
    `原包仅下载应保持完成，实际: ${JSON.stringify(acks.map((a) => [a.status, a.message]))}`);
  assert.ok(downloaded.payload.files.some((file) => file.name === 'descriptor.json'));
  assert.ok(existsSync(path.join(batch.downloadRoot, 'batch-legacy-dl', 'descriptor.json')));
});

test('targetRoot 与本节点上报下载根不一致时拒绝且不落盘', async (t) => {
  const batch = await buildEncryptedBatch(t);
  const { payload, commandId } = originalPayload(batch, ['a.txt'], {
    restoreJobId: 'job-bad-root',
    extra: { targetRoot: '/definitely/not/the/download/root' },
  });
  const { agent, acks } = await startAgent(t, batch);
  await runOriginalCommand(agent, { payload, commandId });
  const ack = findAck(acks, commandId);
  assert.ok(ack && ack.status === 'FAILED');
  assert.equal(ack.payload.error.code, 'INVALID_COMMAND');
  assert.match(ack.payload.error.message, /targetRoot/);
  assert.equal(existsSync(path.join(batch.downloadRoot, 'original-job-bad-root')), false);
});

test('任务或源节点坐标不一致拒绝；缺少源节点坐标 fail closed', async (t) => {
  const batch = await buildEncryptedBatch(t);
  const { agent, acks } = await startAgent(t, batch);
  const cases = [
    // 命令与快照保持一致地篡改，才能到达描述符身份复核这一层。
    ['任务不一致', (payload) => ({
      ...payload,
      taskId: 'task-other',
      versionSnapshot: { ...payload.versionSnapshot, taskId: 'task-other' },
    }), 'RESTORE_IDENTITY_MISMATCH'],
    ['源节点不一致', (payload) => ({
      ...payload,
      versionSnapshot: { ...payload.versionSnapshot, nodeId: 'node-other-77' },
    }), 'RESTORE_IDENTITY_MISMATCH'],
    ['快照与命令矛盾', (payload) => ({
      ...payload,
      versionSnapshot: { versionId: 'run-other', runId: 'run-other', taskId: batch.taskId, nodeId: batch.sourceNodeId },
    }), 'INVALID_COMMAND'],
  ];
  for (const [index, [label, prepare, code]] of cases.entries()) {
    const { payload, commandId } = originalPayload(batch, ['a.txt'], {
      restoreJobId: `job-id-${index}`, commandId: `cmd-id-${index}`,
    });
    const prepared = prepare(payload);
    await runOriginalCommand(agent, { payload: prepared, commandId });
    const ack = findAck(acks, commandId);
    assert.ok(ack && ack.status === 'FAILED', `${label}必须拒绝`);
    assert.equal(ack.payload.error.code, code, `${label}错误码`);
  }
  // 缺少任何源节点坐标（快照与任务都没有 nodeId）时 fail closed。
  const bare = originalPayload(batch, ['a.txt'], { restoreJobId: 'job-no-node', commandId: 'cmd-no-node' });
  const prepared = { ...bare.payload };
  delete prepared.versionSnapshot;
  await runOriginalCommand(agent, { payload: prepared, commandId: 'cmd-no-node' });
  const ack = findAck(acks, 'cmd-no-node');
  assert.ok(ack && ack.status === 'FAILED', '缺少源节点坐标必须拒绝');
  assert.equal(ack.payload.error.code, 'INVALID_COMMAND');
});

test('rootRef 已含任务子目录只拼接一次，未包含时拒绝二次拼接', async (t) => {
  const batch = await buildEncryptedBatch(t, { subdirectory: 'team-a' });
  const paths = ['a.txt'];
  // 1) 正确：rootRef = 仓库根 + team-a，subdirectory 一致 → 成功。
  const correct = originalPayload(batch, paths, {
    restoreJobId: 'job-subdir-ok',
    rootRef: path.join(batch.repositoryRoot, 'team-a'),
    subdirectory: 'team-a',
    expansionOf: batch.verified,
  });
  const first = await startAgent(t, batch, { stateDir: path.join(batch.base, 'state-ok') });
  await runOriginalCommand(first.agent, { payload: correct.payload, commandId: correct.commandId });
  const okAck = findAck(first.acks, correct.commandId);
  assert.ok(okAck && okAck.status === 'COMPLETED',
    `rootRef 已含子目录应成功，实际: ${JSON.stringify(first.acks.map((a) => [a.status, a.message]))}`);
  assert.deepEqual(await readFile(path.join(batch.downloadRoot, 'original-job-subdir-ok', 'a.txt')),
    Buffer.from(SOURCE_FILES.get('a.txt')));
  // 2) 错误：rootRef 未包含 team-a 却声明 subdirectory → 二次拼接拒绝。
  const wrong = originalPayload(batch, paths, {
    restoreJobId: 'job-subdir-bad',
    commandId: 'cmd-subdir-bad',
    rootRef: batch.repositoryRoot,
    subdirectory: 'team-a',
    expansionOf: batch.verified,
  });
  await runOriginalCommand(first.agent, { payload: wrong.payload, commandId: wrong.commandId });
  const badAck = findAck(first.acks, wrong.commandId);
  assert.ok(badAck && badAck.status === 'FAILED', '未包含子目录的 rootRef 必须拒绝');
  assert.equal(badAck.payload.error.code, 'INVALID_COMMAND');
  assert.match(badAck.payload.error.message, /rootRef/);
  assert.equal(existsSync(path.join(batch.downloadRoot, 'original-job-subdir-bad')), false);
});

test('指定 targetPath 必须是全新的安全相对目录', async (t) => {
  const batch = await buildEncryptedBatch(t);
  const { agent, acks } = await startAgent(t, batch);
  const badTargets = ['../escape', '/abs', 'a/../../b', Array.from({ length: 9 }, () => 'd').join('/')];
  for (const [index, target] of badTargets.entries()) {
    const { payload, commandId } = originalPayload(batch, ['a.txt'], {
      restoreJobId: `job-bad-target-${index}`, commandId: `cmd-bad-target-${index}`,
      targetPath: target,
    });
    await runOriginalCommand(agent, { payload, commandId });
    const ack = findAck(acks, commandId);
    assert.ok(ack && ack.status === 'FAILED', `非法 targetPath 必须拒绝: ${target}`);
    assert.ok(['UNSAFE_PATH', 'INVALID_COMMAND'].includes(ack.payload.error.code));
  }
  // 嵌套的合法相对目录成功，且父目录按需创建。
  const nested = originalPayload(batch, ['a.txt'], { restoreJobId: 'job-nested', targetPath: 'restores/2026/job-nested' });
  await runOriginalCommand(agent, { payload: nested.payload, commandId: nested.commandId });
  const nestedAck = findAck(acks, nested.commandId);
  assert.ok(nestedAck && nestedAck.status === 'COMPLETED',
    `嵌套目标应成功，实际: ${JSON.stringify(acks.map((a) => [a.status, a.message]))}`);
  assert.equal(nestedAck.payload.targetDir, path.join(batch.downloadRoot, 'restores/2026/job-nested'));
  assert.ok(existsSync(path.join(batch.downloadRoot, 'restores', '2026', 'job-nested', 'a.txt')));
});

test('下载目录不可写时明确失败且不落盘', async (t) => {
  const batch = await buildEncryptedBatch(t);
  // 实验室以特权用户运行，chmod 无法制造只读目录；改用被普通文件阻断的
  // 路径让下载根探测（mkdir 递归创建）真实失败。
  await writeFile(path.join(batch.base, 'blocked'), 'not-a-directory');
  const { payload, commandId } = originalPayload(batch, ['a.txt'], { restoreJobId: 'job-readonly' });
  const { agent, acks } = await startAgent(t, batch, {
    stateDir: path.join(batch.base, 'state-ro'),
    extra: { downloadRoot: path.join(batch.base, 'blocked', 'downloads') },
  });
  await runOriginalCommand(agent, { payload, commandId });
  const ack = findAck(acks, commandId);
  assert.ok(ack && ack.status === 'FAILED');
  assert.equal(ack.payload.error.code, 'INVALID_COMMAND');
  assert.match(ack.payload.error.message, /备份下载目录/);
  assert.equal(existsSync(path.join(batch.base, 'blocked', 'downloads')), false, '不得创建下载目录');
});

// ---------------------------------------------------------------------------
// 明文 ZIP 批次（encryption:"none"）替身：验证 restoreOriginals 的明文
// 对象读取分支（云盘明文批次同路径）。

function plaintextBatchProvider(root) {
  return {
    type: 'local-fs',
    root,
    async readDescriptor(versionId) {
      return JSON.parse(await readFile(path.join(root, 'versions', versionId, 'descriptor.json'), 'utf8'));
    },
    async readPlaintextObject(options) {
      return readPlaintextObject({ ...options, file: path.join(root, 'versions', options.runId, options.archivePath) });
    },
    async readPlaintextObjectToBuffer(options) {
      return readPlaintextObjectToBuffer({ ...options, file: path.join(root, 'versions', options.runId, options.archivePath) });
    },
    async verifyPlaintextObject(options) {
      return verifyPlaintextObject({ ...options, file: path.join(root, 'versions', options.runId, options.archivePath) });
    },
  };
}

test('明文 ZIP 批次替身同样完成原文件恢复并复读核验', async (t) => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-orig-zip-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const versionRoot = path.join(base, 'zip-repo', 'versions', 'run-plain-1');
  await mkdir(path.join(versionRoot, 'files', 'docs'), { recursive: true });
  const contents = new Map([
    ['docs/readme.txt', '明文批次的说明文件。'],
    ['top.bin', Buffer.from([1, 2, 3, 4, 5]).toString('utf8')],
  ]);
  const entries = [];
  for (const [name, value] of contents) {
    await writeFile(path.join(versionRoot, 'files', name), value);
    entries.push({
      type: 'file', path: name, size: Buffer.byteLength(value), mode: 0o644,
      mtimeMs: 1765000000000.5, plaintextDigest: `sha256:${createHash('sha256').update(value).digest('hex')}`,
      archivePath: `files/${name}`,
    });
  }
  entries.push({ type: 'directory', path: 'docs', mode: 0o755, mtimeMs: 1765000000000.25 });
  const manifest = {
    format: 'backup-format/1', versionId: 'run-plain-1', runId: 'run-plain-1',
    nodeId: 'node-plain-1', taskId: 'task-plain', createdAt: '2026-12-28T00:00:00.000Z',
    encryption: 'none', encrypted: false, entries,
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest), 'utf8');
  const manifestDigest = `sha256:${createHash('sha256').update(manifestBytes).digest('hex')}`;
  await writeFile(path.join(versionRoot, 'manifest.json'), manifestBytes);
  const descriptor = {
    format: 'backup-descriptor/1', encrypted: false, encryption: 'none',
    versionId: 'run-plain-1', runId: 'run-plain-1', nodeId: 'node-plain-1', taskId: 'task-plain',
    createdAt: '2026-12-28T00:00:00.000Z', manifestDigest,
    manifest: { archivePath: 'manifest.json', plaintextDigest: manifestDigest, plaintextSize: manifestBytes.length, manifestDigest },
    fileCount: 2, sizeBytes: [...contents.values()].reduce((total, value) => total + Buffer.byteLength(value), 0),
    verification: '强核验', verificationLevel: 'FULL_READBACK_SHA256',
  };
  await writeFile(path.join(versionRoot, 'descriptor.json'), JSON.stringify(descriptor));
  const provider = plaintextBatchProvider(path.join(base, 'zip-repo'));
  const downloadRoot = path.join(base, 'downloads');
  const masterKey = Buffer.alloc(32, 5);
  const verified = await verifyVersion({ provider, masterKey, versionId: 'run-plain-1' });
  assert.equal(verified.fileCount, 2);
  const expansion = specExpand(verified.manifest.entries, ['docs', 'top.bin']);
  const result = await restoreOriginals({
    provider,
    masterKey,
    versionId: 'run-plain-1',
    subdirectory: '',
    paths: ['docs', 'top.bin'],
    manifestDigest,
    selectionDigest: expansion.selectionDigest,
    fileCount: expansion.fileCount,
    directoryCount: expansion.directoryCount,
    sizeBytes: expansion.sizeBytes,
    downloadRoot,
    targetPath: null,
    commandId: 'cmd-plain-1',
    restoreJobId: 'job-plain-1',
    taskId: 'task-plain',
    sourceNodeId: 'node-plain-1',
  });
  assert.equal(result.mode, 'original');
  assert.equal(result.verified, true);
  assert.equal(result.fileCount, 2);
  assert.equal(result.directoryCount, 1);
  assert.equal(result.targetDir, path.join(downloadRoot, 'original-job-plain-1'));
  assert.deepEqual(await readFile(path.join(downloadRoot, 'original-job-plain-1', 'docs', 'readme.txt')),
    Buffer.from(contents.get('docs/readme.txt')));
  // 身份不一致时拒绝。
  await assert.rejects(
    restoreOriginals({
      provider, masterKey, versionId: 'run-plain-1', subdirectory: '',
      paths: ['docs'], manifestDigest,
      selectionDigest: specExpand(verified.manifest.entries, ['docs']).selectionDigest,
      fileCount: 1, directoryCount: 1,
      sizeBytes: specExpand(verified.manifest.entries, ['docs']).sizeBytes,
      downloadRoot, targetPath: 'plain-second', commandId: 'cmd-plain-2', restoreJobId: 'job-plain-2',
      taskId: 'task-plain', sourceNodeId: 'node-other-1',
    }),
    (error) => error.code === 'RESTORE_IDENTITY_MISMATCH',
  );
});
