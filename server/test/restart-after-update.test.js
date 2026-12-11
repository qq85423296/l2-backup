import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import os from 'node:os'
import { spawn } from 'node:child_process'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { fileURLToPath } from 'node:url'

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url))
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'

const execFileAsync = promisify(execFile)

test('update restart supervisor starts the new version when no external manager recovers it', async t => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'l2-restart-supervisor-'))
  t.after(() => rm(base, { recursive: true, force: true }))
  await writeFile(path.join(base, 'start'), `
    import { writeFile } from 'node:fs/promises'
    await writeFile(new URL('./started.txt', import.meta.url), 'started')
    await writeFile(new URL('./started-port.txt', import.meta.url), process.env.PORT || '')
  `)
  const exited = spawn(process.execPath, ['-e', ''])
  const oldPid = exited.pid
  await new Promise(resolve => exited.once('close', resolve))
  // 先占用再释放一个随机本地端口，得到当前未提供健康检查的 URL。
  const probe = await import('node:net').then(({ createServer }) => createServer())
  await new Promise(resolve => probe.listen(0, '127.0.0.1', resolve))
  const port = probe.address().port
  await new Promise(resolve => probe.close(resolve))
  await execFileAsync(process.execPath, [
    path.resolve(TEST_DIR, '../../scripts/restart-after-update.mjs'), base, `http://127.0.0.1:${port}/health/ready`, 'test-version', String(oldPid),
  ], { timeout: 20000 })
  let marker = null
  for (let index = 0; index < 30; index += 1) {
    marker = await readFile(path.join(base, 'started.txt'), 'utf8').catch(() => null)
    if (marker) break
    await new Promise(resolve => setTimeout(resolve, 100))
  }
  assert.equal(marker, 'started')
  assert.equal(await readFile(path.join(base, 'started-port.txt'), 'utf8'), String(port))
  const restartedPid = await readFile(path.join(base, 'data', 'control', 'updates', 'restarted.pid'), 'utf8')
  assert.match(restartedPid, /^\d+\n$/)
})
