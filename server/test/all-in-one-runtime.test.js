import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import os from 'node:os'
import { chmod, mkdtemp, mkdir, readFile, rm, stat, writeFile } from 'node:fs/promises'

async function readRuntimeForTest(root) {
  const module = await import(`../../scripts/all-in-one.mjs?test=${encodeURIComponent(root)}`)
  return module._readRuntimeForTest()
}

const KEY_A = `base64:${Buffer.alloc(32, 17).toString('base64')}`
const KEY_B = `base64:${Buffer.alloc(32, 34).toString('base64')}`
const TOKEN = 'C'.repeat(64)

function runtimeText() {
  return `CONTROL_BACKUP_KEY=${KEY_A}\nBACKUP_MASTER_KEY=${KEY_B}\nBOOTSTRAP_AGENT_TOKEN=${TOKEN}\n`
}

test('runtime file permissions are tightened to 0600 instead of failing initialization', async t => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'l2-runtime-permission-'))
  const previousRoot = process.env.APP_ROOT
  process.env.APP_ROOT = base
  t.after(async () => {
    if (previousRoot === undefined) delete process.env.APP_ROOT
    else process.env.APP_ROOT = previousRoot
    await rm(base, { recursive: true, force: true })
  })
  const runtimeDir = path.join(base, 'data', 'control')
  await mkdir(runtimeDir, { recursive: true })
  const file = path.join(runtimeDir, '.runtime')
  await writeFile(file, runtimeText(), { mode: 0o644 })
  const value = await readRuntimeForTest(base)
  assert.equal(value.CONTROL_BACKUP_KEY, KEY_A)
  assert.equal(value.BACKUP_MASTER_KEY, KEY_B)
  assert.equal(value.BOOTSTRAP_AGENT_TOKEN, TOKEN)
  assert.equal((await stat(file)).mode & 0o777, 0o600)
  assert.equal(await readFile(file, 'utf8'), runtimeText())
})

test('runtime content and key material remain unchanged after permission recovery', async t => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'l2-runtime-content-'))
  const previousRoot = process.env.APP_ROOT
  process.env.APP_ROOT = base
  t.after(async () => {
    if (previousRoot === undefined) delete process.env.APP_ROOT
    else process.env.APP_ROOT = previousRoot
    await rm(base, { recursive: true, force: true })
  })
  const runtimeDir = path.join(base, 'data', 'control')
  await mkdir(runtimeDir, { recursive: true })
  const file = path.join(runtimeDir, '.runtime')
  await writeFile(file, runtimeText(), { mode: 0o600 })
  const before = await readFile(file, 'utf8')
  await chmod(file, 0o644)
  const value = await readRuntimeForTest(base)
  assert.deepEqual(Object.keys(value).sort(), ['BACKUP_MASTER_KEY', 'BOOTSTRAP_AGENT_TOKEN', 'CONTROL_BACKUP_KEY'])
  assert.equal(await readFile(file, 'utf8'), before)
  assert.equal((await stat(file)).mode & 0o777, 0o600)
})
