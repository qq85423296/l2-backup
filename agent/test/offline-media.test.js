import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { copyFile, lstat, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { RESTORE_RECEIPT_FILE, directBackup, verifyVersion } from '../src/backup.js';

// 开发方案 §11.2/§11.7 离线取回独立回归：中心数据库缺失场景下，仅凭备份介质
// 与受控恢复材料（主密钥）在全新目录、独立进程、最小环境中取回原文件。
// 全部使用合成数据；不依赖控制面、节点进程、真实配置或任何真实仓库。

async function fixture(t) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-offline-media-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const sourceRoot = path.join(base, 'sources');
  const source = path.join(sourceRoot, 'projects', '站点');
  const repositoryRoot = path.join(base, 'repository');
  const restoreRoot = path.join(base, 'recovery');
  const cliWorkingDirectory = path.join(base, 'independent-cli-cwd');
  await mkdir(source, { recursive: true });
  await mkdir(cliWorkingDirectory, { recursive: true, mode: 0o700 });
  const masterKey = `base64:${Buffer.alloc(32, 7).toString('base64')}`;
  const wrongMasterKey = `base64:${Buffer.alloc(32, 21).toString('base64')}`;
  return {
    base, sourceRoot, source, repositoryRoot, restoreRoot, cliWorkingDirectory,
    masterKey, wrongMasterKey,
    backup(runId, extra = {}) {
      return directBackup({
        runId,
        nodeId: 'node-offline-media',
        taskId: 'task-offline-media',
        sourcePaths: [source],
        sourceRoots: [sourceRoot],
        repositoryRoot,
        masterKey,
        ...extra,
      });
    },
  };
}

// 合成源树：中文名、多级目录、空文件、空目录（含嵌套空目录）。
async function writeSyntheticSource(source) {
  const contents = new Map([
    ['说明.txt', Buffer.from('离线介质取回：仅凭仓库介质与主密钥恢复原文件。\n'.repeat(6))],
    ['一级/二级/中文数据.txt', Buffer.from('独立进程逐项比对明文与目录结构。\n'.repeat(8))],
    ['一级/二级/空文件.bin', Buffer.alloc(0)],
  ]);
  for (const [name, value] of contents) {
    await mkdir(path.dirname(path.join(source, name)), { recursive: true });
    await writeFile(path.join(source, name), value);
  }
  await mkdir(path.join(source, '一级', '空目录'), { recursive: true });
  await mkdir(path.join(source, '空目录', '嵌套空'), { recursive: true });
  return contents;
}

async function walkTree(root) {
  const entries = new Map();
  const stack = [{ directory: root, relative: '' }];
  while (stack.length > 0) {
    const current = stack.pop();
    const children = await readdir(current.directory, { withFileTypes: true });
    for (const child of children) {
      const relative = current.relative ? `${current.relative}/${child.name}` : child.name;
      const absolute = path.join(current.directory, child.name);
      const stat = await lstat(absolute);
      if (child.isDirectory()) {
        entries.set(relative, { type: 'directory', mode: stat.mode & 0o777 });
        stack.push({ directory: absolute, relative });
      } else if (child.isFile()) {
        const bytes = await readFile(absolute);
        entries.set(relative, {
          type: 'file',
          size: bytes.length,
          digest: createHash('sha256').update(bytes).digest('hex'),
          mode: stat.mode & 0o777,
        });
      } else {
        entries.set(relative, { type: 'other', mode: stat.mode & 0o777 });
      }
    }
  }
  return entries;
}

async function treeDigest(root) {
  const entries = await walkTree(root);
  const records = [...entries.entries()]
    .sort(([a], [b]) => Buffer.from(a).compare(Buffer.from(b)))
    .map(([relative, info]) => `${info.type}:${relative}:${info.type === 'file' ? `${info.size}:${info.digest}` : info.mode}`);
  return createHash('sha256').update(records.join('\n'), 'utf8').digest('hex');
}

// 介质保全摘要只覆盖文件介质（路径+大小+内容摘要）。恢复进程打开仓库时会按
// Provider 引导规则创建空的 .tmp 工作目录，目录骨架不属于仓库介质内容。
async function mediaFileDigest(root) {
  const entries = await walkTree(root);
  const records = [...entries.entries()]
    .filter(([, info]) => info.type === 'file')
    .sort(([a], [b]) => Buffer.from(a).compare(Buffer.from(b)))
    .map(([relative, info]) => `${relative}:${info.size}:${info.digest}`);
  return createHash('sha256').update(records.join('\n'), 'utf8').digest('hex');
}

async function mediaFileSet(root) {
  const entries = await walkTree(root);
  return [...entries.entries()].filter(([, info]) => info.type === 'file').map(([relative]) => relative).sort();
}

// 清单内路径逐项保留源权限；源树的隐式父目录（如清单外的 projects）按安全
// 默认 0700 创建，不能与源父目录权限混为一谈。
function implicitParentDirectories(manifestEntries) {
  const manifestPaths = new Set(manifestEntries.map((entry) => entry.path));
  const implicit = new Set();
  for (const relative of manifestPaths) {
    const segments = relative.split('/');
    for (let index = 1; index < segments.length; index += 1) {
      const parent = segments.slice(0, index).join('/');
      if (!manifestPaths.has(parent)) implicit.add(parent);
    }
  }
  return implicit;
}

function assertTreesMatch(expected, actual, { allowedExtras = [], implicitDirectories = new Set() } = {}) {
  assert.equal(actual.size - expected.size, allowedExtras.length, '恢复树条目数量与源树不一致');
  for (const [relative, info] of expected) {
    const restored = actual.get(relative);
    assert.ok(restored, `恢复缺失路径: ${relative}`);
    assert.equal(restored.type, info.type, `恢复类型不一致: ${relative}`);
    if (implicitDirectories.has(relative)) {
      assert.equal(info.type, 'directory', `未入清单的隐式父路径必须是源树目录: ${relative}`);
      assert.equal(restored.mode ?? 0, 0o700, `未入清单的隐式父目录必须使用安全默认 0700: ${relative}`);
    } else {
      assert.equal((restored.mode ?? 0) & 0o777, info.mode & 0o777, `清单内路径必须保留源权限: ${relative}`);
    }
    if (info.type === 'file') {
      assert.equal(restored.size, info.size, `恢复大小不一致: ${relative}`);
      assert.equal(restored.digest, info.digest, `恢复内容摘要不一致: ${relative}`);
    }
  }
  for (const relative of implicitDirectories) {
    assert.ok(expected.has(relative), `隐式父目录必须来自源树核验集合: ${relative}`);
  }
  const extras = [...actual.keys()].filter((relative) => !expected.has(relative));
  assert.deepEqual([...extras].sort(), [...allowedExtras].sort(), '恢复树出现源树之外的内容');
}

// 仓库恢复所需的最小封闭介质集合：描述符 + 加密清单对象 + 全部文件对象。
async function necessaryMedia(repositoryRoot, masterKey, versionId) {
  const verified = await verifyVersion({ repositoryRoot, masterKey, versionId });
  const media = [`versions/${versionId}/descriptor.json`, verified.descriptor.manifest.objectRef];
  for (const entry of verified.manifest.entries) {
    if (entry.type === 'file') media.push(entry.objectRef);
  }
  return { verified, media };
}

async function copyNecessaryMedia(repositoryRoot, media, destination) {
  for (const relative of media) {
    const target = path.join(destination, ...relative.split('/'));
    await mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
    await copyFile(path.join(repositoryRoot, ...relative.split('/')), target);
  }
}

function runOfflineRestoreCli({ repositoryRoot, versionId, restoreRoot, targetPath, masterKey, cwd }) {
  const cli = fileURLToPath(new URL('../src/offline-restore.js', import.meta.url));
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [
      cli,
      '--repository-root', repositoryRoot,
      '--version-id', versionId,
      '--restore-root', restoreRoot,
      '--target', targetPath,
    ], {
      cwd,
      // 最小环境：只保留可执行路径与恢复密钥；CONTROL_URL 指向不可达地址以证明
      // 离线取回不读取、不依赖控制面配置。不继承 HOME 等任何真实运行配置。
      env: {
        PATH: process.env.PATH,
        BACKUP_MASTER_KEY: masterKey,
        CONTROL_URL: 'http://127.0.0.1:1/unreachable',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const stdoutChunks = [];
    const stderrChunks = [];
    child.stdout.on('data', (chunk) => { stdoutChunks.push(chunk); });
    child.stderr.on('data', (chunk) => { stderrChunks.push(chunk); });
    child.on('error', reject);
    // close 在进程退出且输出流全部结束后触发，避免截断 JSON 回执。
    child.on('close', (code) => resolve({
      code,
      stdout: Buffer.concat(stdoutChunks).toString('utf8'),
      stderr: Buffer.concat(stderrChunks).toString('utf8'),
    }));
  });
}

function parseFailure(stderr) {
  const firstLine = stderr.split('\n', 1)[0];
  const parsed = JSON.parse(firstLine);
  assert.equal(parsed.status, 'ERROR', '失败输出必须是明确的 ERROR 回执');
  assert.ok(parsed.error?.code, '失败回执必须携带错误码');
  return parsed.error;
}

test('离线取回：仅复制必要介质到全新路径后独立进程逐项比对恢复', async (t) => {
  const f = await fixture(t);
  const contents = await writeSyntheticSource(f.source);
  const originalTree = await walkTree(f.sourceRoot);
  const result = await f.backup('run-offline-media');
  assert.equal(result.fileCount, 3);
  assert.equal(result.verificationLevel, 'FULL_READBACK_SHA256');

  const { verified, media } = await necessaryMedia(f.repositoryRoot, f.masterKey, 'run-offline-media');
  // 旧格式（backup-descriptor/1 + backup-format/1）且 AES-256-GCM 加密。
  assert.equal(verified.descriptor.format, 'backup-descriptor/1');
  assert.equal(verified.manifest.format, 'backup-format/1');
  assert.equal(verified.descriptor.encryption, 'AES-256-GCM');
  assert.equal(verified.fileCount, 3);
  assert.equal(verified.summary.directoryCount, 6, '顶层、多级、空目录与嵌套空目录都应入清单');
  const manifestPaths = new Set(verified.manifest.entries.map((entry) => entry.path));
  const implicitDirectories = implicitParentDirectories(verified.manifest.entries);
  assert.equal(manifestPaths.has('projects'), false, 'projects 不属于批次清单');
  assert.deepEqual([...implicitDirectories].sort(), ['projects'], '唯一隐式父目录应为清单外的 projects');
  // 必要介质 = 描述符 + 清单对象 + 文件对象，且与 directBackup 公开对象证据一致。
  assert.equal(media.length, 3 + 2);
  assert.equal(result.objectsTotal, media.length);
  assert.equal(result.objects.length, media.length);
  const mediaSet = new Set(media);
  assert.equal(mediaSet.size, media.length, '介质对象引用不得重复');
  for (const object of result.objects) {
    assert.ok(mediaSet.has(object.path), `公开对象证据必须全部属于必要介质: ${object.path}`);
  }
  const manifestCiphertext = await readFile(path.join(f.repositoryRoot, ...verified.descriptor.manifest.objectRef.split('/')));
  assert.equal(manifestCiphertext.includes(Buffer.from('中文数据.txt')), false, '加密清单不得泄露文件名');

  const originalRepositoryTree = await walkTree(f.repositoryRoot);
  assert.ok(originalRepositoryTree.has('.tmp'), '直接备份的仓库包含非介质工作目录');
  const repositoryBefore = await treeDigest(f.repositoryRoot);

  // 仅复制必要的仓库介质到全新路径，不携带 .tmp 等其余仓库内容。
  const mediaOnlyRepository = path.join(f.base, 'fresh-media-only-repository');
  await mkdir(mediaOnlyRepository, { recursive: true, mode: 0o700 });
  await copyNecessaryMedia(f.repositoryRoot, media, mediaOnlyRepository);
  const copiedTree = await walkTree(mediaOnlyRepository);
  assert.deepEqual(await mediaFileSet(mediaOnlyRepository), [...mediaSet].sort(), '全新路径只包含必要介质文件');
  assert.equal(copiedTree.has('.tmp'), false, '未复制仓库工作目录');
  const mediaCopyBefore = await mediaFileDigest(mediaOnlyRepository);

  // 源目录删除：离线取回不得依赖源文件仍在线。
  await rm(f.sourceRoot, { recursive: true, force: true });

  const targetPath = '离线恢复/独立暂存';
  const completed = await runOfflineRestoreCli({
    repositoryRoot: mediaOnlyRepository,
    versionId: 'run-offline-media',
    restoreRoot: f.restoreRoot,
    targetPath,
    masterKey: f.masterKey,
    cwd: f.cliWorkingDirectory,
  });
  assert.equal(completed.code, 0, `CLI 必须成功退出: ${completed.stderr}`);
  assert.equal(completed.stderr, '');
  const restored = JSON.parse(completed.stdout);
  assert.equal(restored.status, 'PENDING_REVIEW');
  assert.equal(restored.reviewStatus, '待人工复核');
  assert.equal(restored.resumed, false);
  assert.equal(restored.targetPath, targetPath);
  assert.equal(restored.fileCount, 3);
  assert.equal(path.resolve(restored.restoredPath), path.resolve(f.restoreRoot, targetPath));

  // 逐个比对原文件与目录：内容、大小、类型、权限一一对应，空目录与空文件均在。
  const restoredTree = await walkTree(restored.restoredPath);
  assertTreesMatch(originalTree, restoredTree, {
    allowedExtras: [RESTORE_RECEIPT_FILE],
    implicitDirectories,
  });
  const receiptStat = await lstat(path.join(restored.restoredPath, RESTORE_RECEIPT_FILE));
  assert.ok(receiptStat.isFile(), '恢复回执必须是普通文件');
  for (const [name, value] of contents) {
    assert.deepEqual(await readFile(path.join(restored.restoredPath, 'projects', '站点', name)), value);
  }

  // 原介质保持不变：离线取回只读仓库介质。
  assert.equal(await treeDigest(f.repositoryRoot), repositoryBefore, '原仓库介质不得被离线取回改动');
  assert.equal(await mediaFileDigest(mediaOnlyRepository), mediaCopyBefore, '实际交给 CLI 的介质副本文件不得被改动');
  assert.equal((await readdir(path.join(f.repositoryRoot, 'versions'))).length, 1);
});

test('重复目标不覆盖：再次恢复同一目标失败且既有内容保持', async (t) => {
  const f = await fixture(t);
  await writeSyntheticSource(f.source);
  await f.backup('run-offline-duplicate');
  const { media } = await necessaryMedia(f.repositoryRoot, f.masterKey, 'run-offline-duplicate');
  const mediaOnlyRepository = path.join(f.base, 'fresh-media-only-repository');
  await mkdir(mediaOnlyRepository, { recursive: true, mode: 0o700 });
  await copyNecessaryMedia(f.repositoryRoot, media, mediaOnlyRepository);

  const options = {
    repositoryRoot: mediaOnlyRepository,
    versionId: 'run-offline-duplicate',
    restoreRoot: f.restoreRoot,
    targetPath: '离线恢复/独立暂存',
    masterKey: f.masterKey,
    cwd: f.cliWorkingDirectory,
  };
  const first = await runOfflineRestoreCli(options);
  assert.equal(first.code, 0);
  const restoredPath = JSON.parse(first.stdout).restoredPath;
  const reviewedFile = path.join(restoredPath, 'projects', '站点', '说明.txt');
  await writeFile(reviewedFile, '人工复核改动必须保留，不得被重复恢复覆盖。');

  const second = await runOfflineRestoreCli(options);
  assert.notEqual(second.code, 0, '重复目标必须失败，不得出现成功结果');
  assert.equal(second.stdout, '', '失败时不得输出成功回执');
  const error = parseFailure(second.stderr);
  assert.equal(error.code, 'TARGET_EXISTS');
  assert.equal(await readFile(reviewedFile, 'utf8'), '人工复核改动必须保留，不得被重复恢复覆盖。');
  const stagingParent = path.dirname(restoredPath);
  assert.deepEqual((await readdir(stagingParent)).sort(), [path.basename(restoredPath)],
    '失败后不得残留任何暂存目录');
});

test('错误主密钥：无成功结果、不创建恢复根，原介质逐字节保持', async (t) => {
  const f = await fixture(t);
  await writeSyntheticSource(f.source);
  await f.backup('run-offline-wrong-key');
  const repositoryBefore = await treeDigest(f.repositoryRoot);

  const failed = await runOfflineRestoreCli({
    repositoryRoot: f.repositoryRoot,
    versionId: 'run-offline-wrong-key',
    restoreRoot: f.restoreRoot,
    targetPath: '离线恢复/错误密钥目标',
    masterKey: f.wrongMasterKey,
    cwd: f.cliWorkingDirectory,
  });
  assert.notEqual(failed.code, 0, '错误密钥必须失败，不得出现成功结果');
  assert.equal(failed.stdout, '');
  const error = parseFailure(failed.stderr);
  assert.equal(error.code, 'KEY_UNWRAP_FAILED', '错误主密钥应表现为密钥解包认证失败');
  await assert.rejects(readdir(f.restoreRoot), { code: 'ENOENT' }, '失败前不得创建任何恢复目录');
  assert.equal(await treeDigest(f.repositoryRoot), repositoryBefore, '错误密钥尝试不得改动原介质');
});

test('介质缺失：缺少任一文件对象时整批失败且无部分恢复', async (t) => {
  const f = await fixture(t);
  await writeSyntheticSource(f.source);
  await f.backup('run-offline-missing');
  const { verified, media } = await necessaryMedia(f.repositoryRoot, f.masterKey, 'run-offline-missing');
  const mediaOnlyRepository = path.join(f.base, 'fresh-media-only-repository');
  await mkdir(mediaOnlyRepository, { recursive: true, mode: 0o700 });
  await copyNecessaryMedia(f.repositoryRoot, media, mediaOnlyRepository);
  const emptyFileObject = verified.manifest.entries.find((entry) => entry.path.endsWith('空文件.bin')).objectRef;
  await rm(path.join(mediaOnlyRepository, ...emptyFileObject.split('/')));
  const mediaCopyBefore = await mediaFileDigest(mediaOnlyRepository);
  const repositoryBefore = await treeDigest(f.repositoryRoot);

  const failed = await runOfflineRestoreCli({
    repositoryRoot: mediaOnlyRepository,
    versionId: 'run-offline-missing',
    restoreRoot: f.restoreRoot,
    targetPath: '离线恢复/缺失介质目标',
    masterKey: f.masterKey,
    cwd: f.cliWorkingDirectory,
  });
  assert.notEqual(failed.code, 0, '介质缺失必须失败，不得出现成功结果');
  assert.equal(failed.stdout, '');
  const error = parseFailure(failed.stderr);
  assert.equal(error.code, 'OBJECT_DECODE_FAILED', '缺失对象应报告对象读取失败');
  await assert.rejects(readdir(f.restoreRoot), { code: 'ENOENT' }, '失败前不得创建任何恢复目录');

  // 残缺副本除被移除的对象外保持原样，原仓库介质完全不变。
  const expectedMedia = media.filter((relative) => relative !== emptyFileObject);
  assert.deepEqual(await mediaFileSet(mediaOnlyRepository), [...expectedMedia].sort());
  assert.equal(await mediaFileDigest(mediaOnlyRepository), mediaCopyBefore, '失败尝试不得改动实际交给 CLI 的残缺介质副本文件');
  assert.equal(await treeDigest(f.repositoryRoot), repositoryBefore, '原仓库介质不得被失败尝试改动');
});

test('介质损坏：密文篡改导致强核验失败且不产生成功结果', async (t) => {
  const f = await fixture(t);
  await writeSyntheticSource(f.source);
  await f.backup('run-offline-corrupted');
  const { verified, media } = await necessaryMedia(f.repositoryRoot, f.masterKey, 'run-offline-corrupted');
  const mediaOnlyRepository = path.join(f.base, 'fresh-media-only-repository');
  await mkdir(mediaOnlyRepository, { recursive: true, mode: 0o700 });
  await copyNecessaryMedia(f.repositoryRoot, media, mediaOnlyRepository);
  const targetObject = verified.manifest.entries.find((entry) => entry.path.endsWith('中文数据.txt')).objectRef;
  const objectPath = path.join(mediaOnlyRepository, ...targetObject.split('/'));
  const bytes = await readFile(objectPath);
  bytes[45] ^= 0x80;
  await writeFile(objectPath, bytes);
  const corruptedDigest = await mediaFileDigest(mediaOnlyRepository);
  const repositoryBefore = await treeDigest(f.repositoryRoot);

  const failed = await runOfflineRestoreCli({
    repositoryRoot: mediaOnlyRepository,
    versionId: 'run-offline-corrupted',
    restoreRoot: f.restoreRoot,
    targetPath: '离线恢复/损坏介质目标',
    masterKey: f.masterKey,
    cwd: f.cliWorkingDirectory,
  });
  assert.notEqual(failed.code, 0, '介质损坏必须失败，不得出现成功结果');
  assert.equal(failed.stdout, '');
  const error = parseFailure(failed.stderr);
  assert.ok(['CHECKSUM_MISMATCH', 'OBJECT_DECODE_FAILED'].includes(error.code),
    `密文篡改应被强核验拒绝，实际: ${error.code}`);
  await assert.rejects(readdir(f.restoreRoot), { code: 'ENOENT' }, '失败前不得创建任何恢复目录');
  assert.equal(await mediaFileDigest(mediaOnlyRepository), corruptedDigest, '失败尝试不得进一步改动损坏副本的介质文件');
  assert.equal(await treeDigest(f.repositoryRoot), repositoryBefore, '原仓库介质保持不变');
});
