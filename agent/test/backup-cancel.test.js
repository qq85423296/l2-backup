import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { directBackup, scanSourceInventory } from '../src/backup.js'
import { BackupAgent } from '../src/agent.js'
import { LocalFsProvider } from '../src/local-fs.js'

function tempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix))
}

test('扫描和备份在收到中止信号后停止且不发布版本', async () => {
  const root = tempDir('l2-backup-cancel-')
  const source = path.join(root, 'source')
  const repository = path.join(root, 'repository')
  fs.mkdirSync(source)
  fs.mkdirSync(repository)
  fs.writeFileSync(path.join(source, 'a.txt'), 'cancel-me')
  fs.writeFileSync(path.join(source, 'b.txt'), 'cancel-me-too')
  try {
    const preAborted = new AbortController()
    preAborted.abort()
    await assert.rejects(
      () => scanSourceInventory([source], [source], [], { signal: preAborted.signal }),
      error => error.code === 'CANCELLED',
    )
    const controller = new AbortController()
    const provider = await LocalFsProvider.open(repository)
    await assert.rejects(
      () => directBackup({
        runId: 'run-cancel-test-1',
        taskId: 'task-cancel-test',
        nodeId: 'node-cancel-test',
        sourcePaths: [source],
        sourceRoots: [source],
        repositoryRoot: repository,
        provider,
        encrypted: true,
        masterKey: 'base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        signal: controller.signal,
        onProgress: async (stage) => {
          if (stage === '源文件扫描完成') controller.abort()
        },
      }),
      error => error.code === 'CANCELLED',
    )
    const versions = await fs.promises.readdir(path.join(repository, 'versions')).catch(() => [])
    assert.deepEqual(versions, [])
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('Agent 心跳取消通知中止对应运行中的控制器', () => {
  const controller = new AbortController()
  const agent = Object.create(BackupAgent.prototype)
  agent.activeRunControllers = new Map([['run-1', controller]])
  const count = BackupAgent.prototype.applyHeartbeatCancellations.call(agent, {
    cancelledRuns: [{ runId: 'run-1', taskId: 'task-1' }, { runId: 'run-unknown' }],
  })
  assert.equal(count, 2)
  assert.equal(controller.signal.aborted, true)
  assert.equal(controller.signal.reason?.code, 'CANCELLED')
  assert.equal(agent.activeRunControllers.size, 1)
})

test('网关本机 Agent 配置可关闭离线定时执行', () => {
  const agent = Object.create(BackupAgent.prototype)
  agent.config = { allowOfflineRuns: false }
  assert.deepEqual(agent.offlineRunContext(), { allowed: false, reason: 'OFFLINE_RUNS_DISABLED' })
})
