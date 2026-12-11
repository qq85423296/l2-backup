#!/usr/bin/env node
import { spawn } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import path from 'node:path'

const [coreRoot, healthUrl, expectedVersion, serverPidText] = process.argv.slice(2)
const serverPid = Number(serverPidText)
if (!path.isAbsolute(coreRoot || '') || !/^https?:\/\//.test(healthUrl || '')
  || typeof expectedVersion !== 'string' || !expectedVersion || !Number.isSafeInteger(serverPid) || serverPid <= 0) {
  throw new Error('更新重启参数无效')
}

const delay = ms => new Promise(resolve => setTimeout(resolve, ms))

async function healthy() {
  try {
    const response = await fetch(healthUrl, { signal: AbortSignal.timeout(1500) })
    if (!response.ok) return false
    const body = await response.json()
    return body?.data?.version === expectedVersion && body?.data?.status === 'ok' && body?.data?.database === 'ok'
  } catch {
    return false
  }
}

async function processExited() {
  try {
    process.kill(serverPid, 0)
    return false
  } catch (error) {
    if (error?.code === 'ESRCH') return true
    throw error
  }
}

// 先等旧控制面退出，再给外部进程管理器 5 秒恢复窗口。已经恢复就不重复启动。
const exitDeadline = Date.now() + 30000
while (!(await processExited())) {
  if (Date.now() >= exitDeadline) throw new Error('旧控制面进程未在时限内退出')
  await delay(200)
}
const externalDeadline = Date.now() + 5000
while (Date.now() < externalDeadline) {
  if (await healthy()) process.exit(0)
  await delay(250)
}
if (await healthy()) process.exit(0)

const child = spawn(process.execPath, [path.join(coreRoot, 'start')], {
  cwd: coreRoot,
  detached: true,
  stdio: 'ignore',
  env: { ...process.env, APP_ROOT: coreRoot },
})
child.unref()
const stateDir = path.join(coreRoot, 'data', 'control', 'updates')
mkdirSync(stateDir, { recursive: true, mode: 0o700 })
writeFileSync(path.join(stateDir, 'restarted.pid'), `${child.pid}\n`, { mode: 0o600 })
