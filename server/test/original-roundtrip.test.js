// 1.1.0 原文件恢复（开发方案 §11.7）真实往返回归 —— 端口无关、无 TCP。
//
// 全链路只走生产入口，不模拟命令字段、选择摘要、文件内容或成功回执：
//   createRun 下发真实 BACKUP_RUN 命令 → BackupAgent 经 pullCommands 领取，
//   在内部调用 directBackup 真实发布（AES-256-GCM、任务子目录 daily）→
//   事件经 sendEvents 即 receiveEventBatch 录入强核验批次 →
//   getBackupSetManifest 读取原始条目 → createOriginalRestore 创建原文件
//   恢复（§11.7 冻结契约）→ BackupAgent 经 pullCommands 领取
//   RESTORE_DOWNLOAD(mode=original,downloadOnly=false) 真实执行 →
//   ackCommand 写回真实成功回执 → 中心核对全部字段后标记已完成 →
//   listRestoreJobs 取回作业结果 → 逐文件读盘与源明文逐字节比对。
//
// selectionDigest 等投影由本测试按 §11.7 独立重算，用于核对生产两侧的
// 计算结果，不代替任何一方的计算。生产入口尚缺时如实失败并指明缺口，
// 不跳过、不降级、不伪造通过；数据库为合成 SQLite(:memory:)，源、仓库、
// 下载根均为本批次合成目录，禁 TCP，不触碰真实业务数据。

import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import path from 'node:path'
import os from 'node:os'
import { mkdir, mkdtemp, readFile, readdir, realpath, rm, stat, writeFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { closeDatabase, openDatabase } from '../src/db.js'
import { ensureProviderRegistrySchema } from '../src/services/provider-registry.js'
import { ensureUserAlertsSchema } from '../src/services/user-alerts.js'
import { ackCommand, pullCommands, receiveEventBatch } from '../src/services/agent.js'
import * as control from '../src/services/control.js'
import * as originalRestore from '../src/services/original-restore.js'
import { getBackupSetManifest } from '../src/services/backup-content.js'
import { BackupAgent } from '../../agent/src/agent.js'

const TASK_SUBDIRECTORY = 'daily'

/**
 * §11.7 生产入口守卫：创建函数缺失时给出可定位的缺口说明，而不是让
 * 整个文件在 import 阶段以语法错误失败。后续联调时入口落地即可真实执行。
 */
function requireOriginalEntry() {
  if (typeof originalRestore.createOriginalRestore !== 'function') {
    throw new Error('生产入口缺失：server/src/services/original-restore.js 尚未导出 createOriginalRestore'
      + '（开发方案 §11.7：POST /api/v1/backup-sets/:id/restore-originals 的原文件恢复创建函数）。'
      + '本回归为真实往返测试，不模拟命令或回执；待生产入口落地后联调。')
  }
  return originalRestore.createOriginalRestore
}

/** 递归收集相对文件路径（含子目录），用于落盘清单与仓库快照。 */
async function walkRelative(root, prefix = '') {
  const files = []
  for (const entry of await readdir(prefix ? path.join(root, prefix) : root, { withFileTypes: true })) {
    const relative = prefix ? `${prefix}/${entry.name}` : entry.name
    if (entry.isDirectory()) files.push(...await walkRelative(root, relative))
    else if (entry.isFile()) files.push(relative)
  }
  return files
}

/** 整棵目录树的内容摘要快照：相对路径 → sha256（校验“旧原包保留”）。 */
async function treeDigest(root) {
  const snapshot = {}
  for (const relative of (await walkRelative(root)).sort()) {
    snapshot[relative] = `sha256:${createHash('sha256').update(await readFile(path.join(root, relative))).digest('hex')}`
  }
  return snapshot
}

/**
 * 按 §11.7 第 3 条独立展开与投影：目录包含全部后代，交叠只计一次，
 * 按路径 JavaScript 字符串升序，映射为 [path,"file",size,plaintextDigest]
 * 或 [path,"directory",null,null]，JSON.stringify 后取 sha256。
 * 该结果仅用于核对控制面命令与节点回执两侧的同一投影。
 */
function expectedSelection(entries, requestedPaths) {
  const byPath = new Map(entries.map(entry => [entry.path, entry]))
  const selected = new Map()
  for (const requested of requestedPaths) {
    const entry = byPath.get(requested)
    if (!entry) throw new Error(`测试选择包含未知清单路径：${requested}`)
    selected.set(requested, entry)
    if (entry.type === 'directory') {
      for (const candidate of entries) {
        if (candidate.path.startsWith(`${requested}/`)) selected.set(candidate.path, candidate)
      }
    }
  }
  const paths = [...selected.keys()].sort()
  const tuples = paths.map(entryPath => {
    const entry = byPath.get(entryPath)
    return entry.type === 'file'
      ? [entryPath, 'file', entry.sizeBytes, entry.sha256]
      : [entryPath, 'directory', null, null]
  })
  const files = paths.filter(entryPath => byPath.get(entryPath).type === 'file')
  const directories = paths.filter(entryPath => byPath.get(entryPath).type === 'directory')
  return {
    paths,
    files,
    directories,
    fileCount: files.length,
    directoryCount: directories.length,
    sizeBytes: files.reduce((total, entryPath) => total + byPath.get(entryPath).sizeBytes, 0),
    selectionDigest: `sha256:${createHash('sha256').update(JSON.stringify(tuples)).digest('hex')}`,
  }
}

/**
 * 进程内真实控制面传输：Agent 的 pullCommands/ackCommand/sendEvents
 * 直接调用生产函数，不做任何字节级模拟；拒绝回执原样抛给 Agent。
 */
function realControlTransport(db, nodeId) {
  const node = () => db.prepare('SELECT * FROM nodes WHERE id=?').get(nodeId)
  const acks = []
  const eventBatchCount = []
  return {
    acks,
    eventBatchCount,
    async pullCommands() { return pullCommands(db, node()) },
    async ackCommand(commandId, body) {
      const response = ackCommand(db, node(), commandId, body)
      acks.push({ commandId, status: body.status, message: body.message, payload: body.payload || {} })
      return response
    },
    async sendEvents(nodeId_, batchId, events) {
      const response = receiveEventBatch(db, node(), { nodeId: nodeId_, batchId, events })
      eventBatchCount.push({ batchId, events: events.length })
      return response
    },
  }
}

/**
 * 合成世界：中文与前缀相似目录、空目录、零字节与未选文件，任务子目录
 * daily，合成 SQLite 与 local-fs 真实仓库、下载根，真实 BackupAgent。
 */
async function buildWorld(t) {
  const runTag = randomUUID().replaceAll('-', '').slice(0, 8)
  const tmpRoot = await realpath(await mkdtemp(path.join(os.tmpdir(), `l2110-trip-${runTag}-`)))
  t.after(() => rm(tmpRoot, { recursive: true, force: true }))

  const sourceRoot = path.join(tmpRoot, '备份源')
  await mkdir(path.join(sourceRoot, '报表', '空目录'), { recursive: true })
  await mkdir(path.join(sourceRoot, '报表归档'), { recursive: true })
  const decemberReport = Buffer.from('十二月经营报表：原文件恢复真实往返校验数据。\n'.repeat(24))
  await writeFile(path.join(sourceRoot, '报表', '十二月.md'), decemberReport)
  await writeFile(path.join(sourceRoot, '报表归档', '旧报表.txt'), '历史归档报表，不在恢复选择内。')
  const standaloneData = Buffer.from('独立数据文件，用于默认目录恢复选择。')
  await writeFile(path.join(sourceRoot, '数据.txt'), standaloneData)
  await writeFile(path.join(sourceRoot, '未选文件.txt'), '本文件不在任何恢复选择范围内。')
  await writeFile(path.join(sourceRoot, '零字节.txt'), '')

  const repositoryRoot = path.join(tmpRoot, 'repository')
  await mkdir(repositoryRoot, { mode: 0o700 })
  await mkdir(path.join(tmpRoot, 'downloads'), { mode: 0o700 })
  const downloadRoot = await realpath(path.join(tmpRoot, 'downloads'))
  const masterKey = Buffer.alloc(32, 0x22)

  const db = openDatabase(':memory:')
  ensureProviderRegistrySchema(db)
  ensureUserAlertsSchema(db)
  const now = new Date().toISOString()
  const organizationId = `org-${runTag}`
  const nodeId = `node-${runTag}`
  const accountId = `account-${runTag}`
  const taskId = `task-${runTag}`
  const userId = `user-${runTag}`
  db.prepare('INSERT INTO organizations(id,name,created_at) VALUES(?,?,?)').run(organizationId, '往返测试组织', now)
  db.prepare(`INSERT INTO users(id,organization_id,email,name,role,status,password_hash,totp_secret,created_at,updated_at)
    VALUES(?,?,?,?,'admin','active','synthetic-hash','synthetic-totp',?,?)`)
    .run(userId, organizationId, `roundtrip-${runTag}@example.test`, '往返管理员', now, now)
  db.prepare(`INSERT INTO nodes(id,organization_id,name,source_roots,enabled,status,download_root,created_at,updated_at)
    VALUES(?,?,?,?,1,'在线',?,?,?)`)
    .run(nodeId, organizationId, '往返测试节点', JSON.stringify([tmpRoot]), downloadRoot, now, now)
  db.prepare(`INSERT INTO storage_accounts(id,organization_id,name,provider,status,root,config_json,created_at,updated_at)
    VALUES(?,?,?,?,?,?,?,?,?)`)
    .run(accountId, organizationId, '往返本地空间', 'local-fs', '可用', repositoryRoot, JSON.stringify({ authGeneration: 0 }), now, now)
  db.prepare(`INSERT INTO backup_tasks(id,organization_id,node_id,name,source_paths,target_account_id,schedule_json,
    verification,package,encrypted,retention_json,subdirectory,config_status,apply_requested,desired_version,
    applied_version,enabled,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,1,?,?,?,?,?,1,1,?,?)`)
    .run(taskId, organizationId, nodeId, '往返任务', JSON.stringify([sourceRoot]), accountId,
      JSON.stringify({ frequency: 'daily', time: '02:30' }), '强核验', '目录打包 · AES-256-GCM',
      JSON.stringify({ keepLast: 3, minDays: 7, protectLatest: true }), TASK_SUBDIRECTORY,
      '已应用', 1, 1, now, now)

  const controlClient = realControlTransport(db, nodeId)
  const agent = new BackupAgent({
    config: {
      controlUrl: 'http://control.invalid',
      nodeId,
      stateDir: path.join(tmpRoot, 'agent-state'),
      dataDir: path.join(tmpRoot, 'agent-data'),
      installDir: path.join(tmpRoot, 'agent-install'),
      serviceName: 'l2-roundtrip-agent.service',
      sourceRoots: [tmpRoot],
      repositoryRoot,
      restoreRoot: path.join(tmpRoot, 'restore'),
      downloadRoot,
      masterKey,
      agentVersion: '1.1.0-roundtrip',
      requestTimeoutMs: 1000,
      pollIntervalMs: 100,
      spoolReservedBytes: 1024 * 1024,
    },
    controlClient,
  })
  await agent.state.init()
  await agent.state.saveIdentity({ nodeId, agentToken: `roundtrip-token-${runTag}`, protocolVersion: '1.0' })

  return {
    db, agent, control: controlClient, tmpRoot, sourceRoot, repositoryRoot, downloadRoot,
    nodeId, accountId, taskId, organizationId, auth: { user: { id: userId, organizationId, role: 'admin' } },
    masterKey, decemberReport, standaloneData,
  }
}

/** 真实领取并执行命令，再冲刷事件 Outbox（生产同一路径）。 */
async function runAgentCycle(agent) {
  await agent.pullAndProcessCommands()
  await agent.flushOutbox()
}

/** 经正式 createRun 函数发起真实备份，并断言事件录入强核验批次。 */
async function runRealBackup(world) {
  const created = control.createRun(world.db, world.auth, world.taskId, `req-backup-${randomUUID()}`)
  const runId = created.run.id
  await runAgentCycle(world.agent)
  const run = world.db.prepare('SELECT * FROM backup_runs WHERE id=?').get(runId)
  assert.equal(run.status, 'SUCCEEDED', `真实备份链路应成功，实际：${run.status}/${run.stage}/${run.message}`)
  const version = world.db.prepare('SELECT * FROM backup_sets WHERE id=?').get(runId)
  assert.ok(version, 'RUN_SUCCEEDED 事件应经 receiveEventBatch 录入 backup_sets')
  assert.equal(version.manifest_truncated, 0, '小批次清单不得截断')
  assert.equal(version.objects_truncated, 0, '小批次对象快照不得截断')
  return { runId, version }
}

function assertRejected(fn, label) {
  let thrown = null
  try { fn() } catch (error) { thrown = error }
  assert.ok(thrown instanceof Error, `${label} 必须被拒绝`)
  assert.ok(Number.isInteger(thrown.status) && thrown.status >= 400 && thrown.status < 500,
    `${label} 应以 4xx 拒绝，实际：${thrown.status} ${thrown.code} ${thrown.message}`)
}

// ---------------------------------------------------------------------------
// 一、备份腿与原始清单（现有生产入口，应当真实通过）。

test('端口无关：真实命令链发布强核验批次并录入原始清单（任务子目录、中文、前缀相似、空目录与零字节）', async (t) => {
  const world = await buildWorld(t)
  try {
    const { runId, version } = await runRealBackup(world)

    // 任务子目录只拼接一次：真实对象全部位于仓库 daily/ 之下。
    assert.ok(existsSync(path.join(world.repositoryRoot, TASK_SUBDIRECTORY, 'versions', runId, 'descriptor.json')),
      '描述符必须位于任务子目录 daily/versions/<批次>/descriptor.json')
    assert.equal(existsSync(path.join(world.repositoryRoot, 'versions', runId, 'descriptor.json')), false,
      '不得在仓库根重复一份无子目录的批次')

    // 原始清单入口：空目录、零字节文件、中文与前缀相似目录均为可选条目。
    const manifest = getBackupSetManifest(world.db, world.auth, runId)
    assert.equal(manifest.versionId, runId)
    assert.equal(manifest.complete, true)
    assert.equal(manifest.truncated, false)
    assert.equal(manifest.manifestDigest, version.manifest_digest)
    const byPath = new Map(manifest.entries.map(entry => [entry.path, entry]))
    for (const [entryPath, type] of [
      ['备份源', 'directory'],
      ['备份源/报表', 'directory'],
      ['备份源/报表/十二月.md', 'file'],
      ['备份源/报表/空目录', 'directory'],
      ['备份源/报表归档', 'directory'],
      ['备份源/报表归档/旧报表.txt', 'file'],
      ['备份源/数据.txt', 'file'],
      ['备份源/未选文件.txt', 'file'],
      ['备份源/零字节.txt', 'file'],
    ]) {
      assert.equal(byPath.get(entryPath)?.type, type, `原始清单必须包含 ${entryPath}（${type}）`)
    }
    assert.equal(byPath.get('备份源/报表/十二月.md').sizeBytes, world.decemberReport.length)
    assert.equal(byPath.get('备份源/报表/十二月.md').sha256,
      `sha256:${createHash('sha256').update(world.decemberReport).digest('hex')}`)
    assert.equal(byPath.get('备份源/零字节.txt').sizeBytes, 0)
    assert.ok(/^sha256:[a-f0-9]{64}$/.test(byPath.get('备份源/零字节.txt').sha256))
  } finally {
    closeDatabase(world.db)
  }
})

// ---------------------------------------------------------------------------
// 二、旧恢复入口拒绝原文件参数混入（§11.7 第 2 条）。

test('端口无关：旧恢复入口拒绝原文件参数混入', async (t) => {
  const world = await buildWorld(t)
  try {
    const { runId } = await runRealBackup(world)
    // mode=original 属于新入口专用参数，旧入口必须明确失败而不是静默降级。
    assertRejected(
      () => control.createRestore(world.db, world.auth, runId, { mode: 'original', targetPath: '旧入口/原文件' }, `req-old-original-${randomUUID()}`),
      '旧恢复入口收到 mode=original',
    )
    // 原文件选择参数（paths/manifestDigest）混入只下载旧入口同样必须拒绝，
    // 不得被当作未知字段忽略后按整包下载执行。
    assertRejected(
      () => control.createRestore(world.db, world.auth, runId,
        { mode: 'download', paths: ['备份源/数据.txt'], manifestDigest: getBackupSetManifest(world.db, world.auth, runId).manifestDigest },
        `req-old-download-paths-${randomUUID()}`),
      '旧只下载入口收到 paths/manifestDigest 混入',
    )
    assert.equal(world.db.prepare('SELECT COUNT(*) AS count FROM commands WHERE type=?').get('RESTORE_DOWNLOAD').count, 0,
      '被拒绝的旧入口请求不得留下任何命令')
  } finally {
    closeDatabase(world.db)
  }
})

// ---------------------------------------------------------------------------
// 三、原文件恢复真实全链路往返（§11.7 第 2—5 条，需生产入口）。

test('端口无关：原文件恢复真实全链路往返并逐文件读盘比对明文', async (t) => {
  const createOriginalRestore = requireOriginalEntry()
  const world = await buildWorld(t)
  try {
    const { runId, version } = await runRealBackup(world)
    const manifest = getBackupSetManifest(world.db, world.auth, runId)
    const paths = ['备份源/报表', '备份源/报表/十二月.md', '备份源/零字节.txt']
    const expected = expectedSelection(manifest.entries, paths)
    assert.equal(expected.fileCount, 2)
    assert.equal(expected.directoryCount, 2, '目录选择应展开空目录后代')
    assert.ok(expected.paths.includes('备份源/报表/空目录'))
    assert.equal(expected.paths.filter(entryPath => entryPath === '备份源/报表/十二月.md').length, 1, '交叠选择只计一次')

    const repositoryBefore = await treeDigest(world.repositoryRoot)

    // 1) 正式创建函数：幂等键请求体按 §11.7 第 2 条。
    const created = createOriginalRestore(world.db, world.auth, runId, {
      mode: 'original',
      targetNodeId: world.nodeId,
      targetPath: '原文件恢复/批次-01',
      manifestDigest: manifest.manifestDigest,
      paths,
    }, `req-original-${randomUUID()}`)
    const job = created.restoreJob
    assert.ok(job.id)
    assert.ok(created.commandId)
    assert.equal(job.operation, 'original')
    assert.equal(job.status, '排队中')
    assert.equal(job.versionId, runId)
    assert.equal(job.targetNodeId, world.nodeId)
    assert.equal(job.targetPath, '原文件恢复/批次-01')
    assert.equal(job.targetRoot, world.downloadRoot)
    assert.deepEqual([...job.files].sort(), [...paths].sort(), 'files_json 必须存所选路径字符串数组')

    // 2) 命令契约：RESTORE_DOWNLOAD 携带 §11.7 第 4 条字段，不携带原包字段。
    const command = world.db.prepare('SELECT * FROM commands WHERE id=?').get(created.commandId)
    assert.equal(command.type, 'RESTORE_DOWNLOAD')
    assert.equal(command.node_id, world.nodeId)
    assert.equal(command.restore_job_id, job.id)
    const payload = JSON.parse(command.payload_json)
    assert.equal(payload.mode, 'original')
    assert.equal(payload.downloadOnly, false)
    assert.deepEqual([...payload.paths].sort(), [...paths].sort())
    assert.equal(payload.restoreJobId, job.id)
    assert.equal(payload.versionId, runId)
    assert.equal(payload.runId, version.run_id)
    assert.equal(payload.taskId, world.taskId)
    assert.equal(payload.provider, 'local-fs')
    assert.equal(payload.targetPath, '原文件恢复/批次-01')
    assert.equal(payload.targetRoot, world.downloadRoot)
    assert.equal(payload.rootRef, path.posix.join(world.repositoryRoot, TASK_SUBDIRECTORY), 'local-fs rootRef 已含任务子目录，只拼接一次')
    assert.equal(payload.manifestDigest, manifest.manifestDigest)
    assert.equal(payload.selectionDigest, expected.selectionDigest, '控制面 selectionDigest 必须与 §11.7 投影一致')
    assert.equal(payload.fileCount, expected.fileCount)
    assert.equal(payload.directoryCount, expected.directoryCount)
    assert.equal(payload.sizeBytes, expected.sizeBytes)
    assert.ok(payload.files === undefined, '原文件恢复命令不得携带原包 files')
    assert.ok(payload.includeObjects === undefined, '原文件恢复命令不得携带 includeObjects')
    assert.ok(payload.expectedFiles === undefined, '原文件恢复命令不得携带 expectedFiles')

    // 3) 真实 Agent：pullCommands 领取 → 执行 → ackCommand 写回真实回执。
    await runAgentCycle(world.agent)
    const restoreAck = world.control.acks.find(ack => ack.commandId === created.commandId && ack.status === 'COMPLETED')
    assert.ok(restoreAck, `原文件恢复命令必须真实完成，实际 ACK：${JSON.stringify(world.control.acks.map(ack => [ack.commandId, ack.status, ack.message]))}`)
    assert.equal(restoreAck.payload.mode, 'original')
    assert.equal(restoreAck.payload.restoreJobId, job.id)
    assert.equal(restoreAck.payload.versionId, runId)
    assert.equal(restoreAck.payload.manifestDigest, manifest.manifestDigest)
    assert.equal(restoreAck.payload.selectionDigest, expected.selectionDigest, '节点 selectionDigest 必须与 §11.7 投影一致')
    assert.equal(restoreAck.payload.fileCount, expected.fileCount)
    assert.equal(restoreAck.payload.directoryCount, expected.directoryCount)
    assert.equal(restoreAck.payload.sizeBytes, expected.sizeBytes)
    assert.equal(restoreAck.payload.verified, true)

    // 4) 中心核对后标记已完成，并向恢复中心投影相同结果。
    const finished = control.listRestoreJobs(world.db, world.auth, {}).items.find(item => item.id === job.id)
    assert.ok(finished, '恢复中心必须能取回作业结果')
    assert.equal(finished.status, '已完成', '回执核对通过后必须标记已完成，不得停留在待复核')
    assert.ok(finished.finishedAt)
    assert.equal(finished.operation, 'original')
    const result = finished.result || {}
    assert.equal(result.mode, 'original')
    assert.equal(result.commandId, created.commandId)
    assert.equal(result.restoreJobId, job.id)
    assert.equal(result.versionId, runId)
    assert.equal(result.targetDir, path.join(world.downloadRoot, '原文件恢复/批次-01'), 'targetDir 必须与上报根及目标路径精确匹配')
    assert.equal(result.manifestDigest, manifest.manifestDigest)
    assert.equal(result.selectionDigest, expected.selectionDigest)
    assert.equal(result.fileCount, expected.fileCount)
    assert.equal(result.directoryCount, expected.directoryCount)
    assert.equal(result.sizeBytes, expected.sizeBytes)
    assert.equal(result.verified, true)

    // 5) 逐文件读盘比对明文：所选文件与源文件逐字节一致。
    const targetDir = path.join(world.downloadRoot, '原文件恢复', '批次-01')
    for (const entryPath of expected.paths) {
      const target = path.join(targetDir, entryPath)
      if (expected.files.includes(entryPath)) {
        const restored = await readFile(target)
        const source = await readFile(path.join(world.tmpRoot, entryPath))
        assert.deepEqual(restored, source, `${entryPath} 恢复明文必须与源文件逐字节一致`)
      } else {
        const info = await stat(target)
        assert.ok(info.isDirectory(), `${entryPath}（含空目录）必须恢复为目录`)
      }
    }

    // 6) 未选条目不得落盘。
    for (const unselected of ['备份源/报表归档', '备份源/数据.txt', '备份源/未选文件.txt']) {
      assert.equal(existsSync(path.join(targetDir, unselected)), false, `未选择条目不得恢复：${unselected}`)
    }

    // 7) 落盘文件集合与选择精确一致（实现自有的回执/凭据等点文件除外）。
    const landed = (await walkRelative(targetDir)).filter(relative => !relative.split('/').pop().startsWith('.'))
    assert.deepEqual(landed.sort(), [...expected.files].sort(), '落盘文件集合必须与展开选择精确一致')

    // 8) 旧原包保留：恢复不得改动仓库中的原包对象。
    assert.deepEqual(await treeDigest(world.repositoryRoot), repositoryBefore, '原文件恢复必须原样保留旧原包')
    assert.ok(existsSync(path.join(world.repositoryRoot, TASK_SUBDIRECTORY, 'versions', runId, 'descriptor.json')))
  } finally {
    closeDatabase(world.db)
  }
})

// ---------------------------------------------------------------------------
// 四、默认目录与冲突目标（§11.7 第 2、4 条，需生产入口）。

test('端口无关：默认 original-<作业ID> 目录；冲突目标拒绝且不覆盖既有内容', async (t) => {
  const createOriginalRestore = requireOriginalEntry()
  const world = await buildWorld(t)
  try {
    const { runId } = await runRealBackup(world)
    const manifest = getBackupSetManifest(world.db, world.auth, runId)

    // 1) 缺省 targetPath：默认目录 original-<作业ID>。
    const createdDefault = createOriginalRestore(world.db, world.auth, runId, {
      mode: 'original',
      targetNodeId: world.nodeId,
      manifestDigest: manifest.manifestDigest,
      paths: ['备份源/数据.txt'],
    }, `req-default-${randomUUID()}`)
    const defaultJob = createdDefault.restoreJob
    assert.equal(defaultJob.targetPath, `original-${defaultJob.id}`)
    await runAgentCycle(world.agent)
    const defaultFinished = world.db.prepare('SELECT * FROM restore_jobs WHERE id=?').get(defaultJob.id)
    assert.equal(defaultFinished.status, '已完成', `默认目录恢复应完成：${defaultFinished.status}`)
    const defaultTarget = path.join(world.downloadRoot, `original-${defaultJob.id}`)
    assert.deepEqual(await readFile(path.join(defaultTarget, '备份源', '数据.txt')), world.standaloneData)

    // 2) 冲突目标：目标目录已被占用时拒绝，不覆盖、不写入任何恢复内容。
    const conflictRelative = '原文件恢复/已占用'
    const conflictDir = path.join(world.downloadRoot, conflictRelative)
    await mkdir(conflictDir, { recursive: true })
    const sentinel = Buffer.from('既有占用内容，恢复不得覆盖')
    await writeFile(path.join(conflictDir, '占用哨兵.txt'), sentinel)
    let conflictJob = null
    try {
      conflictJob = createOriginalRestore(world.db, world.auth, runId, {
        mode: 'original',
        targetNodeId: world.nodeId,
        targetPath: conflictRelative,
        manifestDigest: manifest.manifestDigest,
        paths: ['备份源/数据.txt'],
      }, `req-conflict-${randomUUID()}`).restoreJob
    } catch (error) {
      // 创建层即按“全新安全相对目录”拒绝同样符合 §11.7。
      assert.ok(Number.isInteger(error.status) && error.status >= 400 && error.status < 500,
        `冲突目标应在创建层以 4xx 拒绝，实际：${error.status} ${error.code}`)
    }
    if (conflictJob) {
      await runAgentCycle(world.agent)
      const conflictFinished = world.db.prepare('SELECT * FROM restore_jobs WHERE id=?').get(conflictJob.id)
      assert.notEqual(conflictFinished.status, '已完成', '冲突目标不得被判成已完成')
      assert.deepEqual(await readFile(path.join(conflictDir, '占用哨兵.txt')), sentinel, '冲突目录既有内容必须原样保留')
      assert.equal(existsSync(path.join(conflictDir, '备份源')), false, '冲突目录不得被写入任何恢复内容')
    }

    // 3) 已完成作业的落盘结果不被后续冲突尝试改动。
    assert.deepEqual(await readFile(path.join(defaultTarget, '备份源', '数据.txt')), world.standaloneData,
      '后续冲突尝试不得改动已完成恢复的落盘内容')
  } finally {
    closeDatabase(world.db)
  }
})

// ---------------------------------------------------------------------------
// 五、创建入口反例（§11.7 第 2、3 条，需生产入口）。

test('端口无关：原文件恢复入口反例——空选择、未知、重复、非法路径与截断清单', async (t) => {
  const createOriginalRestore = requireOriginalEntry()
  const world = await buildWorld(t)
  try {
    const { runId } = await runRealBackup(world)
    const manifest = getBackupSetManifest(world.db, world.auth, runId)
    const base = { mode: 'original', targetNodeId: world.nodeId, manifestDigest: manifest.manifestDigest }
    const request = (paths, extra = {}) => ({ ...base, ...extra, paths })

    assertRejected(() => createOriginalRestore(world.db, world.auth, runId, request([]), `req-neg-empty-${randomUUID()}`),
      '空 paths 选择')
    assertRejected(() => createOriginalRestore(world.db, world.auth, runId, request(['备份源/不存在.txt']), `req-neg-unknown-${randomUUID()}`),
      '未知清单路径')
    assertRejected(() => createOriginalRestore(world.db, world.auth, runId,
      request(['备份源/数据.txt', '备份源/数据.txt']), `req-neg-duplicate-${randomUUID()}`),
      '重复的相同路径')
    for (const illegal of ['/绝对路径/数据.txt', '备份源/../数据.txt', 'a\\数据.txt']) {
      assertRejected(() => createOriginalRestore(world.db, world.auth, runId, request([illegal]), `req-neg-path-${randomUUID()}`),
        `非法路径 ${illegal}`)
    }
    // 交叠选择（目录 + 其后代文件）不是错误：按 §11.7 只计一次。
    const overlap = createOriginalRestore(world.db, world.auth, runId,
      request(['备份源/报表', '备份源/报表/十二月.md']), `req-neg-overlap-${randomUUID()}`)
    assert.ok(overlap.restoreJob.id)
    assert.equal(overlap.restoreJob.operation, 'original')

    // 清单截断的批次不得进入原文件恢复（保留下载备份包/离线取回入口）。
    world.db.prepare('UPDATE backup_sets SET manifest_truncated=1 WHERE id=?').run(runId)
    const truncatedManifest = getBackupSetManifest(world.db, world.auth, runId)
    assert.equal(truncatedManifest.complete, false)
    assert.equal(truncatedManifest.truncated, true)
    assertRejected(() => createOriginalRestore(world.db, world.auth, runId, request(['备份源/数据.txt']), `req-neg-truncated-${randomUUID()}`),
      '截断清单批次的原文件恢复')

    // 所有被拒绝请求不得留下恢复作业或命令。
    assert.equal(world.db.prepare('SELECT COUNT(*) AS count FROM commands WHERE type=?').get('RESTORE_DOWNLOAD').count, 1,
      '只有交叠正例应产生原文件恢复命令')
  } finally {
    closeDatabase(world.db)
  }
})
