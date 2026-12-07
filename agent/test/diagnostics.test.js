import test from 'node:test'
import assert from 'node:assert/strict'
import os from 'node:os'
import path from 'node:path'
import { mkdir, mkdtemp, readFile, rm, stat } from 'node:fs/promises'
import {
  DIAGNOSTICS_MAX_BYTES,
  writeAgentDiagnostic,
} from '../src/diagnostics.js'

test('provider diagnostics preserve the real cause and redact credential-shaped text', async t => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'agent-diagnostics-'))
  t.after(() => rm(base, { recursive: true, force: true }))
  const spoolDir = path.join(base, 'spool', 'demo')
  const error = new Error('读取失败 token=very-secret-value')
  error.code = 'EACCES'
  error.cause = Object.assign(new Error('底层文件不可读'), { code: 'EACCES' })
  await writeAgentDiagnostic({ spoolDir, scope: 'open:demo', error })
  const file = path.join(base, 'spool', 'diagnostics.log')
  const text = await readFile(file, 'utf8')
  const row = JSON.parse(text.trim())
  assert.equal(row.code, 'EACCES')
  assert.equal(row.causeMessage, '底层文件不可读')
  assert.equal(row.scope, 'open:demo')
  assert.equal(text.includes('very-secret-value'), false)
  assert.match(text, /token=\[REDACTED\]/)
  assert.equal((await stat(file)).mode & 0o777, 0o600)
})

test('diagnostics rotate and clean old content instead of growing forever', async t => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'agent-diagnostics-rotate-'))
  t.after(() => rm(base, { recursive: true, force: true }))
  const spoolDir = path.join(base, 'spool', 'demo')
  // 真实写入超过上限，触发轮转；只留当前日志与一份旧归档。
  for (let index = 0; index < 180; index += 1) {
    await writeAgentDiagnostic({
      spoolDir,
      scope: 'rotate',
      error: Object.assign(new Error(`错误 ${index} ${'x'.repeat(1800)}`), { code: 'TEST_ERROR' }),
    })
  }
  const file = path.join(base, 'spool', 'diagnostics.log')
  const archive = `${file}.1`
  assert.ok((await stat(file)).size <= DIAGNOSTICS_MAX_BYTES)
  assert.ok((await stat(archive)).size <= DIAGNOSTICS_MAX_BYTES)
  const latest = await readFile(file, 'utf8')
  assert.match(latest, /错误 179/)
})

test('diagnostics never change provider outcome when the log path is unwritable or unsafe', async t => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'agent-diagnostics-unsafe-'))
  t.after(() => rm(base, { recursive: true, force: true }))
  const spoolDir = path.join(base, 'spool', 'demo')
  const parent = path.dirname(spoolDir)
  await writeAgentDiagnostic({ spoolDir: '', error: new Error('ignored') })
  await mkdir(parent, { recursive: true })
  const file = path.join(parent, 'diagnostics.log')
  await rm(file, { force: true })
  await mkdir(file, { recursive: true })
  // 目录占据日志路径：静默跳过，不抛错、不影响业务。
  await writeAgentDiagnostic({ spoolDir, error: new Error('ignored') })
  assert.equal((await stat(file)).isDirectory(), true)
})
