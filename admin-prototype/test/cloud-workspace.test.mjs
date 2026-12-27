import test, { after, before, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createServer } from 'vite'

const root = fileURLToPath(new URL('..', import.meta.url))
const originalFetch = globalThis.fetch
const originalWindow = globalThis.window
let previousMode
let server
let cacheDir
let store
let service

const ok = data => new Response(JSON.stringify({ code: 'OK', data }), {
  status: 200,
  headers: { 'Content-Type': 'application/json' },
})

const failure = (status, code, message) => new Response(JSON.stringify({ code, message }), {
  status,
  headers: { 'Content-Type': 'application/json' },
})

function statusForCode(code) {
  return code === 'ACCOUNT_OWNER_REQUIRED' ? 403 : 409
}

function deferred() {
  let resolve
  let reject
  const promise = new Promise((res, rej) => { resolve = res; reject = rej })
  return { promise, resolve, reject }
}

function workspacePayload(overrides = {}) {
  return {
    account: {
      id: 'acc-a',
      name: '账号甲',
      provider: 'external-plugin-example',
      type: '外部插件',
      fixedBackupDirectory: '/L2云备份',
      status: 'ACTIVE',
    },
    quota: null,
    authorization: {
      status: 'SUCCEEDED',
      lastCheckedAt: '2026-12-27T00:00:00.000Z',
      error: '',
    },
    backupStats: { fileCount: 3, sizeBytes: 1024, pendingErrors: 1 },
    activity: [
      { id: 'activity-1', time: '2026-12-27T00:00:00.000Z', type: '目录浏览', status: 'SUCCEEDED', message: '目录浏览完成' },
    ],
    ...overrides,
  }
}

function quotaPayload(overrides = {}) {
  return {
    quota: {
      totalBytes: 1000,
      usedBytes: 250,
      freeBytes: 750,
      usedPercent: 25,
      source: 'plugin',
    },
    checkedAt: '2026-12-27T01:00:00.000Z',
    ...overrides,
  }
}

function browsePayload(entries, overrides = {}) {
  return {
    entries,
    nextCursor: null,
    truncated: false,
    provider: 'external-plugin-example',
    status: 'SUCCEEDED',
    browseId: null,
    ...overrides,
  }
}

function dirEntry(name, path = name) {
  return { name, type: 'directory', sizeBytes: null, modifiedAt: null, path }
}

function recyclePayload(items = [], overrides = {}) {
  return { items, nextCursor: null, truncated: false, ...overrides }
}

function installFetch(handler) {
  const calls = []
  globalThis.fetch = async (url, init = {}) => {
    const call = { url: String(url), init, headers: new Headers(init.headers) }
    calls.push(call)
    return handler(call, calls)
  }
  return calls
}

function hang(call) {
  return new Promise((_, reject) => {
    const signal = call.init.signal
    if (signal) {
      if (signal.aborted) reject(Object.assign(new Error('已取消'), { code: 'ABORT_ERR', status: 0 }))
      else signal.addEventListener('abort', () => reject(Object.assign(new Error('已取消'), { code: 'ABORT_ERR', status: 0 })), { once: true })
    }
  })
}

before(async () => {
  previousMode = process.env.VITE_APP_MODE
  process.env.VITE_APP_MODE = 'real'
  globalThis.window = {
    location: { origin: 'https://workspace.example.test' },
    dispatchEvent() {},
    setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
    clearTimeout: timer => globalThis.clearTimeout(timer),
  }
  cacheDir = mkdtempSync(join(process.env.TMPDIR || tmpdir(), 'cloud-workspace-test-'))
  server = await createServer({
    root,
    configFile: false,
    envDir: false,
    appType: 'custom',
    logLevel: 'silent',
    cacheDir,
    server: { middlewareMode: true, hmr: false },
    optimizeDeps: { noDiscovery: true },
  })
  store = await server.ssrLoadModule('/src/stores/cloudWorkspace.ts')
  service = await server.ssrLoadModule('/src/services/cloud-workspace.ts')
})

beforeEach(() => {
  globalThis.fetch = originalFetch
  if (store) {
    store.resetCloudWorkspace('')
  }
})

after(async () => {
  if (store) store.resetCloudWorkspace('')
  if (server) await server.close()
  if (cacheDir) rmSync(cacheDir, { recursive: true, force: true })
  globalThis.fetch = originalFetch
  globalThis.window = originalWindow
  if (previousMode === undefined) delete process.env.VITE_APP_MODE
  else process.env.VITE_APP_MODE = previousMode
})

test('workspace parser accepts null quota while separate quota parsing supports null and unknown fields', () => {
  const parsed = service.parseCloudWorkspace(workspacePayload(), 'acc-a')
  assert.equal(parsed.quota, null)
  assert.equal(parsed.account.name, '账号甲')
  assert.equal(parsed.backupStats.fileCount, 3)

  const legacy = service.parseCloudWorkspace(workspacePayload({
    quota: { totalBytes: null, usedBytes: null, freeBytes: null, usedPercent: null, source: 'unavailable' },
  }), 'acc-a')
  assert.deepEqual(legacy.quota, {
    totalBytes: null,
    usedBytes: null,
    freeBytes: null,
    usedPercent: null,
    source: 'unavailable',
  })

  assert.deepEqual(service.parseCloudQuota({ quota: null, checkedAt: '2026-12-27T01:00:00.000Z' }), {
    quota: null,
    checkedAt: '2026-12-27T01:00:00.000Z',
  })
  assert.deepEqual(service.parseCloudQuota(quotaPayload()), quotaPayload())
})

test('error classification separates account-level rejections from operation-level and capability errors', () => {
  const unauthorized = service.describeCloudWorkspaceError({ status: 401, code: 'UNAUTHORIZED', message: '登录状态已失效' }, '默认错误')
  assert.equal(unauthorized.accessError, true)
  assert.equal(unauthorized.accountLevel, true)
  assert.match(unauthorized.message, /登录状态已失效/)

  const forbidden = service.describeCloudWorkspaceError({ status: 403, code: 'FORBIDDEN', message: '' }, '默认错误')
  assert.equal(forbidden.accessError, true)
  assert.equal(forbidden.accountLevel, true)
  assert.match(forbidden.message, /无权访问/)

  const disabled = service.describeCloudWorkspaceError({ code: 'STORAGE_ACCOUNT_DISABLED', message: '' }, '默认错误')
  assert.equal(disabled.accessError, true)
  assert.equal(disabled.accountLevel, true)
  assert.match(disabled.message, /停用|授权已失效/)

  for (const [code, expected] of [
    ['ACCOUNT_AUTH_REQUIRED', /授权/],
    ['ACCOUNT_CREDENTIAL_REQUIRED', /凭据|授权/],
    ['ACCOUNT_CONTEXT_CHANGED', /发生变化|重新加载/],
    ['ACCOUNT_DELETED', /删除/],
    ['ACCOUNT_NOT_FOUND', /不存在|不可访问/],
    ['PROVIDER_AUTH_REQUIRED', /授权|失效/],
    ['ACCOUNT_OWNER_REQUIRED', /无权|所有者/],
    ['ACCOUNT_REVOKED', /吊销/],
    ['PROVIDER_DISABLED', /停用|失效|重新开启/],
  ]) {
    const detail = service.describeCloudWorkspaceError({ status: statusForCode(code), code, message: '' }, '默认错误')
    assert.equal(detail.accountLevel, true, code)
    assert.equal(detail.accessError, true, code)
    assert.match(detail.message, expected, code)
  }

  const unsupportedButUnauthorized = service.describeCloudWorkspaceError(
    { status: 401, code: 'UNKNOWN', message: '当前存储类型不支持该授权' }, '默认错误')
  assert.equal(unsupportedButUnauthorized.accountLevel, true)
  assert.equal(unsupportedButUnauthorized.accessError, true)
  assert.equal(unsupportedButUnauthorized.capabilityUnavailable, false)
  assert.match(unsupportedButUnauthorized.message, /登录状态|授权/)

  const forbiddenProtected = service.describeCloudWorkspaceError(
    { status: 403, code: 'FOLDER_DELETE_PROTECTED', message: '固定备份命名空间及其子目录禁止直接删除' }, '默认错误')
  assert.equal(forbiddenProtected.accountLevel, false)
  assert.equal(forbiddenProtected.accessError, false)
  assert.match(forbiddenProtected.message, /禁止直接删除/)

  const notEmpty = service.describeCloudWorkspaceError({ status: 409, code: 'FOLDER_NOT_EMPTY', message: '目录非空，不能删除' }, '默认错误')
  assert.equal(notEmpty.accountLevel, false)
  assert.equal(notEmpty.accessError, false)

  const capability = service.describeCloudWorkspaceError({ code: 'CAPABILITY_UNAVAILABLE', message: '' }, '默认错误')
  assert.equal(capability.accessError, false)
  assert.equal(capability.accountLevel, false)
  assert.equal(capability.capabilityUnavailable, true)

  const timeout = service.describeCloudWorkspaceError({ code: 'TIMEOUT', message: '' }, '默认错误')
  assert.equal(timeout.timeout, true)
  assert.equal(timeout.accountLevel, false)
  assert.match(timeout.message, /超时/)
})

test('service keeps default workspace compatibility while overview can skip quota and query quota separately', async () => {
  const calls = installFetch(call => {
    if (call.url.endsWith('/workspace?includeQuota=0')) return Promise.resolve(ok(workspacePayload()))
    if (call.url.endsWith('/workspace')) {
      return Promise.resolve(ok(workspacePayload({
        quota: { totalBytes: 100, usedBytes: 40, freeBytes: 60, usedPercent: 40, source: 'plugin' },
      })))
    }
    if (call.url.endsWith('/quota')) return Promise.resolve(ok({ quota: null, checkedAt: '2026-12-27T03:00:00.000Z' }))
    throw new Error(`unexpected request ${call.url}`)
  })
  const legacy = await service.getCloudWorkspace('acc-a')
  assert.equal(legacy.quota.totalBytes, 100)
  assert.equal(calls[0].url, '/api/v1/storage-accounts/acc-a/workspace')

  const overview = await service.getCloudWorkspace('acc-a', { includeQuota: false })
  assert.equal(overview.quota, null)
  assert.equal(calls[1].url, '/api/v1/storage-accounts/acc-a/workspace?includeQuota=0')

  const quota = await service.getCloudQuota('acc-a')
  assert.deepEqual(quota, { quota: null, checkedAt: '2026-12-27T03:00:00.000Z' })
  assert.equal(calls[2].url, '/api/v1/storage-accounts/acc-a/quota')
})

test('directory results render while overview and quota requests are still pending', async () => {
  const workspaceGate = deferred()
  const quotaGate = deferred()
  const calls = installFetch(call => {
    if (call.url.includes('/workspace')) return workspaceGate.promise
    if (call.url.includes('/quota')) return quotaGate.promise
    if (call.url.includes('/browse')) return Promise.resolve(ok(browsePayload([dirEntry('备份目录')])))
    throw new Error(`unexpected request ${call.url}`)
  })
  store.resetCloudWorkspace('acc-a')
  const directoryPromise = store.loadCloudDirectory('acc-a', '')
  const workspacePromise = store.loadCloudWorkspace('acc-a')
  const quotaPromise = store.loadCloudQuota('acc-a')

  await directoryPromise
  assert.deepEqual(store.cloudWorkspaceState.entries.map(entry => entry.name), ['备份目录'])
  assert.equal(store.cloudWorkspaceState.directoryLoaded, true)
  assert.equal(store.cloudWorkspaceState.directoryLoading, false)
  assert.equal(store.cloudWorkspaceState.workspaceLoading, true)
  assert.equal(store.cloudWorkspaceState.quotaLoading, true)
  assert.equal(store.cloudWorkspaceState.workspace, null)
  assert.equal(store.cloudWorkspaceState.quota, null)

  const workspaceCall = calls.find(call => call.url.includes('/workspace'))
  assert.match(workspaceCall.url, /\/api\/v1\/storage-accounts\/acc-a\/workspace\?includeQuota=0$/)
  assert.ok(calls.some(call => /\/api\/v1\/storage-accounts\/acc-a\/quota$/.test(call.url)))

  workspaceGate.resolve(ok(workspacePayload()))
  await workspacePromise
  assert.equal(store.cloudWorkspaceState.workspace.account.name, '账号甲')
  assert.equal(store.cloudWorkspaceState.workspace.quota, null)
  assert.equal(store.cloudWorkspaceState.workspaceLoading, false)
  assert.equal(store.cloudWorkspaceState.quotaLoading, true)

  quotaGate.resolve(ok(quotaPayload()))
  await quotaPromise
  assert.equal(store.cloudWorkspaceState.quota.totalBytes, 1000)
  assert.equal(store.cloudWorkspaceState.quotaCheckedAt, '2026-12-27T01:00:00.000Z')
  assert.equal(store.cloudWorkspaceState.quotaLoading, false)
  assert.equal(store.cloudWorkspaceState.quotaError, '')
})

test('overview failure does not block directory or quota and can be retried locally', async () => {
  installFetch(call => {
    if (call.url.includes('/workspace')) return Promise.resolve(failure(503, 'OVERVIEW_UNAVAILABLE', '统计服务暂不可用'))
    if (call.url.includes('/quota')) return Promise.resolve(ok(quotaPayload()))
    if (call.url.includes('/browse')) return Promise.resolve(ok(browsePayload([dirEntry('可访问目录')])))
    throw new Error(`unexpected request ${call.url}`)
  })
  store.resetCloudWorkspace('acc-a')
  await Promise.all([
    store.loadCloudDirectory('acc-a', ''),
    store.loadCloudWorkspace('acc-a'),
    store.loadCloudQuota('acc-a'),
  ])
  assert.deepEqual(store.cloudWorkspaceState.entries.map(entry => entry.name), ['可访问目录'])
  assert.equal(store.cloudWorkspaceState.directoryError, '')
  assert.equal(store.cloudWorkspaceState.workspace, null)
  assert.match(store.cloudWorkspaceState.workspaceError, /统计服务暂不可用/)
  assert.equal(store.cloudWorkspaceState.quota.totalBytes, 1000)
  assert.equal(store.cloudWorkspaceState.quotaError, '')

  let retried = false
  installFetch(call => {
    retried = true
    assert.match(call.url, /\/workspace\?includeQuota=0$/)
    return Promise.resolve(ok(workspacePayload({ backupStats: { fileCount: 9, sizeBytes: 2048, pendingErrors: 0 } })))
  })
  await store.loadCloudWorkspace('acc-a')
  assert.equal(retried, true)
  assert.equal(store.cloudWorkspaceState.workspaceError, '')
  assert.equal(store.cloudWorkspaceState.workspace.backupStats.fileCount, 9)
  assert.deepEqual(store.cloudWorkspaceState.entries.map(entry => entry.name), ['可访问目录'])
})

test('quota capability failure and slow requests only mark quota unknown and can be retried', async () => {
  installFetch(call => {
    if (call.url.includes('/workspace')) return Promise.resolve(ok(workspacePayload()))
    if (call.url.includes('/quota')) return Promise.resolve(failure(409, 'CAPABILITY_UNAVAILABLE', '当前存储类型不支持容量查询'))
    if (call.url.includes('/browse')) return Promise.resolve(ok(browsePayload([dirEntry('目录甲')])))
    throw new Error(`unexpected request ${call.url}`)
  })
  store.resetCloudWorkspace('acc-a')
  await Promise.all([
    store.loadCloudDirectory('acc-a', ''),
    store.loadCloudWorkspace('acc-a'),
    store.loadCloudQuota('acc-a'),
  ])
  assert.equal(store.cloudWorkspaceState.workspace.account.name, '账号甲')
  assert.deepEqual(store.cloudWorkspaceState.entries.map(entry => entry.name), ['目录甲'])
  assert.equal(store.cloudWorkspaceState.quota, null)
  assert.equal(store.cloudWorkspaceState.quotaLoaded, true)
  assert.equal(store.cloudWorkspaceState.quotaLoading, false)
  assert.match(store.cloudWorkspaceState.quotaError, /不支持容量查询/)

  installFetch(call => {
    assert.match(call.url, /\/quota$/)
    return Promise.resolve(ok(quotaPayload()))
  })
  await store.loadCloudQuota('acc-a')
  assert.equal(store.cloudWorkspaceState.quotaError, '')
  assert.equal(store.cloudWorkspaceState.quota.totalBytes, 1000)

  let workspaceSettled = false
  let quotaSettled = false
  installFetch(call => {
    if (call.url.includes('/workspace')) return hang(call).finally(() => { workspaceSettled = true })
    if (call.url.includes('/quota')) return hang(call).finally(() => { quotaSettled = true })
    if (call.url.includes('/browse')) return Promise.resolve(ok(browsePayload([dirEntry('目录乙')])))
    throw new Error(`unexpected request ${call.url}`)
  })
  store.resetCloudWorkspace('acc-a')
  const directoryPromise = store.loadCloudDirectory('acc-a', '')
  const slowWorkspace = store.loadCloudWorkspace('acc-a', { timeoutMs: 25 })
  const slowQuota = store.loadCloudQuota('acc-a', { timeoutMs: 25 })
  await directoryPromise
  await Promise.all([slowWorkspace, slowQuota])
  assert.equal(workspaceSettled, true)
  assert.equal(quotaSettled, true)
  assert.deepEqual(store.cloudWorkspaceState.entries.map(entry => entry.name), ['目录乙'])
  assert.equal(store.cloudWorkspaceState.workspace, null)
  assert.match(store.cloudWorkspaceState.workspaceError, /超时/)
  assert.equal(store.cloudWorkspaceState.quota, null)
  assert.match(store.cloudWorkspaceState.quotaError, /超时/)
  assert.equal(store.cloudWorkspaceState.workspaceLoading, false)
  assert.equal(store.cloudWorkspaceState.quotaLoading, false)
})

test('account switch ignores stale overview, quota and directory responses and errors', async () => {
  const workspaceA = deferred()
  const quotaA = deferred()
  const directoryA = deferred()
  installFetch(call => {
    if (call.url.includes('/acc-a/workspace')) return workspaceA.promise
    if (call.url.includes('/acc-a/quota')) return quotaA.promise
    if (call.url.includes('/acc-a/browse')) return directoryA.promise
    if (call.url.includes('/acc-b/workspace')) return Promise.resolve(ok(workspacePayload({ account: { ...workspacePayload().account, id: 'acc-b', name: '账号乙' } })))
    if (call.url.includes('/acc-b/quota')) return Promise.resolve(ok(quotaPayload({ quota: { totalBytes: 2000, usedBytes: 500, freeBytes: 1500, usedPercent: 25, source: 'plugin' }, checkedAt: '2026-12-27T02:00:00.000Z' })))
    if (call.url.includes('/acc-b/browse')) return Promise.resolve(ok(browsePayload([dirEntry('乙目录')])))
    throw new Error(`unexpected request ${call.url}`)
  })
  store.resetCloudWorkspace('acc-a')
  const staleDirectory = store.loadCloudDirectory('acc-a', '')
  const staleWorkspace = store.loadCloudWorkspace('acc-a')
  const staleQuota = store.loadCloudQuota('acc-a')

  store.resetCloudWorkspace('acc-b')
  await Promise.all([
    store.loadCloudDirectory('acc-b', ''),
    store.loadCloudWorkspace('acc-b'),
    store.loadCloudQuota('acc-b'),
  ])
  assert.equal(store.cloudWorkspaceState.workspace.account.name, '账号乙')
  assert.equal(store.cloudWorkspaceState.quota.totalBytes, 2000)
  assert.deepEqual(store.cloudWorkspaceState.entries.map(entry => entry.name), ['乙目录'])
  assert.equal(store.cloudWorkspaceState.workspaceError, '')
  assert.equal(store.cloudWorkspaceState.quotaError, '')
  assert.equal(store.cloudWorkspaceState.directoryError, '')

  directoryA.resolve(ok(browsePayload([dirEntry('甲目录')])))
  quotaA.resolve(ok(quotaPayload()))
  workspaceA.reject(Object.assign(new Error('登录状态已失效'), { status: 401, code: 'UNAUTHORIZED' }))
  await Promise.allSettled([staleDirectory, staleWorkspace, staleQuota])
  assert.equal(store.cloudWorkspaceState.workspace.account.name, '账号乙')
  assert.equal(store.cloudWorkspaceState.quota.totalBytes, 2000)
  assert.deepEqual(store.cloudWorkspaceState.entries.map(entry => entry.name), ['乙目录'])
  assert.equal(store.cloudWorkspaceState.workspaceError, '')
  assert.equal(store.cloudWorkspaceState.quotaError, '')
  assert.equal(store.cloudWorkspaceState.directoryError, '')
})

test('directory switch ignores stale entries and stale errors', async () => {
  const first = deferred()
  const second = deferred()
  installFetch(call => {
    const path = new URL(call.url, 'https://workspace.example.test').searchParams.get('path')
    if (path === 'dir-1') return first.promise
    if (path === 'dir-2') return second.promise
    throw new Error(`unexpected request ${call.url}`)
  })
  store.resetCloudWorkspace('acc-a')
  const firstLoad = store.loadCloudDirectory('acc-a', 'dir-1')
  const secondLoad = store.loadCloudDirectory('acc-a', 'dir-2')
  second.resolve(ok(browsePayload([dirEntry('二号目录内容')])))
  await secondLoad
  assert.equal(store.cloudWorkspaceState.directoryPath, 'dir-2')
  assert.deepEqual(store.cloudWorkspaceState.entries.map(entry => entry.name), ['二号目录内容'])

  first.resolve(failure(500, 'DIRECTORY_FAILED', '旧目录响应失败'))
  await firstLoad
  assert.equal(store.cloudWorkspaceState.directoryPath, 'dir-2')
  assert.deepEqual(store.cloudWorkspaceState.entries.map(entry => entry.name), ['二号目录内容'])
  assert.equal(store.cloudWorkspaceState.directoryError, '')
  assert.equal(store.cloudWorkspaceState.directoryLoading, false)
})

test('simultaneous account-level failures produce one explicit account error and clear all workspace data', async () => {
  installFetch(call => {
    if (call.url.includes('/workspace')) return Promise.resolve(ok(workspacePayload()))
    if (call.url.includes('/quota')) return Promise.resolve(ok(quotaPayload()))
    if (call.url.includes('/browse')) return Promise.resolve(ok(browsePayload([dirEntry('目录甲')])))
    if (call.url.includes('/recycle-bin')) return Promise.resolve(ok(recyclePayload([{ id: 'r1', name: '旧文件', path: '/旧文件', sizeBytes: 10, deletedAt: '2026-12-27T00:00:00.000Z', type: 'file' }])))
    throw new Error(`unexpected request ${call.url}`)
  })
  store.resetCloudWorkspace('acc-a')
  await Promise.all([
    store.loadCloudDirectory('acc-a', ''),
    store.loadCloudWorkspace('acc-a'),
    store.loadCloudQuota('acc-a'),
    store.loadCloudRecycleBin('acc-a'),
  ])
  assert.equal(store.cloudWorkspaceState.entries.length, 1)
  assert.equal(store.cloudWorkspaceState.recycleItems.length, 1)

  installFetch(call => {
    if (call.url.includes('/workspace')) return Promise.resolve(failure(401, 'UNAUTHORIZED', '登录状态已失效'))
    if (call.url.includes('/quota')) return Promise.resolve(failure(403, 'FORBIDDEN', '无权访问该存储空间'))
    if (call.url.includes('/browse')) return Promise.resolve(failure(403, 'STORAGE_ACCOUNT_DISABLED', '存储空间已停用'))
    if (call.url.includes('/recycle-bin')) return Promise.resolve(failure(403, 'FORBIDDEN', '无权查看回收站'))
    throw new Error(`unexpected request ${call.url}`)
  })
  await Promise.all([
    store.loadCloudWorkspace('acc-a'),
    store.loadCloudQuota('acc-a'),
    store.loadCloudDirectory('acc-a', ''),
    store.loadCloudRecycleBin('acc-a'),
  ])
  assert.equal(store.cloudWorkspaceState.workspace, null)
  assert.equal(store.cloudWorkspaceState.quota, null)
  assert.deepEqual(store.cloudWorkspaceState.entries, [])
  assert.deepEqual(store.cloudWorkspaceState.recycleItems, [])
  assert.match(store.cloudWorkspaceState.accountError, /登录状态|无权|停用/)
  assert.ok(store.cloudWorkspaceState.accountErrorCode)
  assert.equal(store.cloudWorkspaceState.workspaceError, '')
  assert.equal(store.cloudWorkspaceState.quotaError, '')
  assert.equal(store.cloudWorkspaceState.directoryError, '')
  assert.equal(store.cloudWorkspaceState.recycleError, '')
  assert.equal(store.cloudWorkspaceState.workspaceLoading, false)
  assert.equal(store.cloudWorkspaceState.quotaLoading, false)
  assert.equal(store.cloudWorkspaceState.directoryLoading, false)
  assert.equal(store.cloudWorkspaceState.recycleLoading, false)
})

test('a single account-level rejection clears every view, blocks late successes and supports explicit reload', async () => {
  installFetch(call => {
    if (call.url.includes('/workspace')) return Promise.resolve(ok(workspacePayload()))
    if (call.url.includes('/quota')) return Promise.resolve(ok(quotaPayload()))
    if (call.url.includes('/browse')) return Promise.resolve(ok(browsePayload([dirEntry('旧目录')])))
    if (call.url.includes('/recycle-bin')) return Promise.resolve(ok(recyclePayload([{ id: 'r1', name: '旧回收', path: '/旧回收', sizeBytes: 10, deletedAt: '2026-12-27T00:00:00.000Z', type: 'file' }])))
    throw new Error(`unexpected request ${call.url}`)
  })
  store.resetCloudWorkspace('acc-a')
  await Promise.all([
    store.loadCloudWorkspace('acc-a'),
    store.loadCloudQuota('acc-a'),
    store.loadCloudDirectory('acc-a', ''),
    store.loadCloudRecycleBin('acc-a'),
  ])
  assert.equal(store.cloudWorkspaceState.workspace.account.name, '账号甲')
  assert.equal(store.cloudWorkspaceState.entries.length, 1)
  assert.equal(store.cloudWorkspaceState.recycleItems.length, 1)

  const lateWorkspace = deferred()
  const lateQuota = deferred()
  const lateRecycle = deferred()
  installFetch(call => {
    if (call.url.includes('/browse')) {
      return Promise.resolve(failure(403, 'ACCOUNT_AUTH_REQUIRED', '当前存储类型不支持该授权'))
    }
    if (call.url.includes('/workspace')) return lateWorkspace.promise
    if (call.url.includes('/quota')) return lateQuota.promise
    if (call.url.includes('/recycle-bin')) return lateRecycle.promise
    throw new Error(`unexpected request ${call.url}`)
  })
  const workspaceLoad = store.loadCloudWorkspace('acc-a')
  const quotaLoad = store.loadCloudQuota('acc-a')
  const directoryLoad = store.loadCloudDirectory('acc-a', '')
  const recycleLoad = store.loadCloudRecycleBin('acc-a')
  await directoryLoad
  assert.match(store.cloudWorkspaceState.accountError, /授权/)
  assert.equal(store.cloudWorkspaceState.accountErrorCode, 'ACCOUNT_AUTH_REQUIRED')
  assert.equal(store.cloudWorkspaceState.workspace, null)
  assert.equal(store.cloudWorkspaceState.quota, null)
  assert.deepEqual(store.cloudWorkspaceState.entries, [])
  assert.deepEqual(store.cloudWorkspaceState.recycleItems, [])

  lateWorkspace.resolve(ok(workspacePayload({ account: { ...workspacePayload().account, name: '迟到账号' } })))
  lateQuota.resolve(ok(quotaPayload()))
  lateRecycle.resolve(ok(recyclePayload([{ id: 'late', name: '迟到回收', path: '/迟到回收', sizeBytes: 1, deletedAt: '2026-12-27T00:00:00.000Z', type: 'file' }])))
  await Promise.all([workspaceLoad, quotaLoad, directoryLoad, recycleLoad])
  assert.equal(store.cloudWorkspaceState.workspace, null)
  assert.equal(store.cloudWorkspaceState.quota, null)
  assert.deepEqual(store.cloudWorkspaceState.entries, [])
  assert.deepEqual(store.cloudWorkspaceState.recycleItems, [])
  assert.equal(store.cloudWorkspaceState.accountErrorCode, 'ACCOUNT_AUTH_REQUIRED')
  assert.match(store.cloudWorkspaceState.accountError, /授权/)

  installFetch(call => {
    if (call.url.includes('/workspace')) return Promise.resolve(ok(workspacePayload()))
    if (call.url.includes('/quota')) return Promise.resolve(ok(quotaPayload()))
    if (call.url.includes('/browse')) return Promise.resolve(ok(browsePayload([dirEntry('重新加载目录')])))
    throw new Error(`unexpected request ${call.url}`)
  })
  await store.reloadCloudWorkspace('acc-a', '')
  assert.equal(store.cloudWorkspaceState.accountError, '')
  assert.equal(store.cloudWorkspaceState.accountErrorCode, '')
  assert.equal(store.cloudWorkspaceState.workspace.account.name, '账号甲')
  assert.equal(store.cloudWorkspaceState.quota.totalBytes, 1000)
  assert.deepEqual(store.cloudWorkspaceState.entries.map(entry => entry.name), ['重新加载目录'])
})

test('account revoked and provider disabled rejections clear loaded views with accurate Chinese messages', async () => {
  for (const [code, rawMessage, expected] of [
    ['ACCOUNT_REVOKED', '存储账号已被中心吊销，不能继续创建或使用任务', /吊销/],
    ['PROVIDER_DISABLED', '该存储类型已停用并使此账号失效；请由管理员重新开启', /停用.*失效|重新开启/],
  ]) {
    installFetch(call => {
      if (call.url.includes('/workspace')) return Promise.resolve(ok(workspacePayload()))
      if (call.url.includes('/quota')) return Promise.resolve(ok(quotaPayload()))
      if (call.url.includes('/browse')) return Promise.resolve(ok(browsePayload([dirEntry('待清理目录')])))
      if (call.url.includes('/recycle-bin')) return Promise.resolve(ok(recyclePayload([{ id: 'r1', name: '待清理回收', path: '/待清理回收', sizeBytes: 1, deletedAt: '2026-12-27T00:00:00.000Z', type: 'file' }])))
      throw new Error(`unexpected request ${call.url}`)
    })
    store.resetCloudWorkspace('acc-a')
    await Promise.all([
      store.loadCloudWorkspace('acc-a'),
      store.loadCloudQuota('acc-a'),
      store.loadCloudDirectory('acc-a', ''),
      store.loadCloudRecycleBin('acc-a'),
    ])
    assert.equal(store.cloudWorkspaceState.entries.length, 1)
    const lateWorkspace = deferred()
    const lateDirectory = deferred()
    installFetch(call => {
      if (call.url.includes('/quota')) return Promise.resolve(failure(409, code, rawMessage))
      if (call.url.includes('/workspace')) return lateWorkspace.promise
      if (call.url.includes('/browse')) return lateDirectory.promise
      throw new Error(`unexpected request ${call.url}`)
    })
    const workspaceLoad = store.loadCloudWorkspace('acc-a')
    const quotaLoad = store.loadCloudQuota('acc-a')
    const directoryLoad = store.loadCloudDirectory('acc-a', '')
    await quotaLoad
    assert.equal(store.cloudWorkspaceState.accountErrorCode, code)
    assert.match(store.cloudWorkspaceState.accountError, expected)
    assert.equal(store.cloudWorkspaceState.workspace, null)
    assert.equal(store.cloudWorkspaceState.quota, null)
    assert.deepEqual(store.cloudWorkspaceState.entries, [])
    assert.deepEqual(store.cloudWorkspaceState.recycleItems, [])
    lateWorkspace.resolve(ok(workspacePayload({ account: { ...workspacePayload().account, name: '迟到账号' } })))
    lateDirectory.resolve(ok(browsePayload([dirEntry('迟到目录')])))
    await Promise.all([workspaceLoad, quotaLoad, directoryLoad])
    assert.equal(store.cloudWorkspaceState.workspace, null)
    assert.deepEqual(store.cloudWorkspaceState.entries, [])
    assert.equal(store.cloudWorkspaceState.accountErrorCode, code)
    assert.match(store.cloudWorkspaceState.accountError, expected)
  }
})

test('directory operation, capability and timeout rejections do not clear available directory data', async () => {
  installFetch(call => {
    if (call.url.includes('/workspace')) return Promise.resolve(ok(workspacePayload()))
    if (call.url.includes('/quota')) return Promise.resolve(ok(quotaPayload()))
    if (call.url.includes('/browse')) return Promise.resolve(ok(browsePayload([dirEntry('可用目录')])))
    throw new Error(`unexpected request ${call.url}`)
  })
  store.resetCloudWorkspace('acc-a')
  await Promise.all([
    store.loadCloudWorkspace('acc-a'),
    store.loadCloudQuota('acc-a'),
    store.loadCloudDirectory('acc-a', ''),
  ])
  const protectedDetail = store.handleCloudWorkspaceAccountError(
    { status: 403, code: 'FOLDER_DELETE_PROTECTED', message: '固定备份命名空间及其子目录禁止直接删除' }, 'acc-a')
  assert.equal(protectedDetail.accountLevel, false)
  assert.equal(store.cloudWorkspaceState.accountError, '')
  assert.equal(store.cloudWorkspaceState.workspace.account.name, '账号甲')
  assert.deepEqual(store.cloudWorkspaceState.entries.map(entry => entry.name), ['可用目录'])
  assert.equal(store.cloudWorkspaceState.quota.totalBytes, 1000)

  const notEmptyDetail = store.handleCloudWorkspaceAccountError(
    { status: 409, code: 'FOLDER_NOT_EMPTY', message: '目录非空，不能删除' }, 'acc-a')
  assert.equal(notEmptyDetail.accountLevel, false)
  const capabilityDetail = store.handleCloudWorkspaceAccountError(
    { status: 403, code: 'CAPABILITY_UNAVAILABLE', message: '当前存储类型不支持该操作' }, 'acc-a')
  assert.equal(capabilityDetail.accountLevel, false)
  assert.equal(store.cloudWorkspaceState.accountError, '')
  assert.deepEqual(store.cloudWorkspaceState.entries.map(entry => entry.name), ['可用目录'])
})

test('folder writes send Idempotency-Key, parse direct folder responses and keep old record status compatibility', async () => {
  const calls = installFetch(call => {
    if (call.url.endsWith('/folders') && call.init.method === 'POST') {
      const body = JSON.parse(String(call.init.body || '{}'))
      if (body.name === '已存在目录') {
        return Promise.resolve(ok({ folder: { folderId: 'folder-3', status: 'SUCCEEDED', parentPath: '', path: '已存在目录', name: '已存在目录', created: false, existed: true } }))
      }
      return Promise.resolve(ok({ folder: { folderId: 'folder-1', status: 'pending', parentPath: '', path: '新建目录', name: '新建目录' } }))
    }
    if (call.url.endsWith('/folders') && call.init.method === 'DELETE') {
      const body = JSON.parse(String(call.init.body || '{}'))
      if (body.name === '已不存在目录') {
        return Promise.resolve(ok({ folder: { folderId: 'folder-4', status: 'SUCCEEDED', parentPath: '', path: '已不存在目录', name: '已不存在目录', deleted: false } }))
      }
      return Promise.resolve(ok({ folder: { folderId: 'folder-2', status: 'SUCCEEDED', parentPath: '', path: '旧目录', name: '旧目录' } }))
    }
    if (call.url.includes('/folders/folder-1')) {
      return Promise.resolve(ok({ folder: { folderId: 'folder-1', status: 'UNKNOWN', parentPath: '', path: '新建目录', name: '新建目录' } }))
    }
    throw new Error(`unexpected request ${call.url}`)
  })
  store.resetCloudWorkspace('acc-a')
  const created = await store.createCloudFolder('acc-a', '', '新建目录', 'idem-create-1')
  assert.equal(created.status, 'PENDING')
  assert.equal(created.folderId, 'folder-1')
  assert.equal(created.path, '新建目录')
  assert.equal(calls[0].url, '/api/v1/storage-accounts/acc-a/folders')
  assert.equal(calls[0].init.method, 'POST')
  assert.equal(calls[0].headers.get('Idempotency-Key'), 'idem-create-1')

  await store.createCloudFolder('acc-a', '', '自动键目录')
  const generatedKey = calls[1].headers.get('Idempotency-Key')
  assert.ok(generatedKey)
  assert.notEqual(generatedKey, 'idem-create-1')

  const deleted = await store.deleteCloudFolder('acc-a', '', '旧目录', 'idem-delete-1')
  assert.equal(deleted.status, 'SUCCEEDED')
  assert.equal(calls[2].init.method, 'DELETE')
  assert.equal(calls[2].headers.get('Idempotency-Key'), 'idem-delete-1')

  const existing = await store.createCloudFolder('acc-a', '', '已存在目录', 'idem-create-existing')
  assert.equal(existing.status, 'SUCCEEDED')
  assert.equal(existing.created, false)
  assert.equal(existing.existed, true)
  const missing = await store.deleteCloudFolder('acc-a', '', '已不存在目录', 'idem-delete-missing')
  assert.equal(missing.status, 'SUCCEEDED')
  assert.equal(missing.deleted, false)

  const record = await store.getCloudFolderOperation('acc-a', 'folder-1')
  assert.equal(record.status, 'UNKNOWN')
  assert.equal(calls[5].init.method, 'GET')
})

test('workspace page keeps directory outside workspace condition and exposes local retry/idempotency hooks', () => {
  const page = readFileSync(new URL('../src/views/workspace/CloudWorkspacePage.vue', import.meta.url), 'utf8')
  assert.doesNotMatch(page, /<template v-if="workspace">/)
  assert.match(page, /v-if="cloudWorkspaceState\.quotaError"/)
  assert.match(page, /重试容量/)
  assert.match(page, /void loadCloudQuota\(id\)/)
  assert.match(page, /ensureFolderIdempotencyKey\(/)
  assert.match(page, /createCloudFolder\(requestAccountId, requestPath, name, idempotencyKey\)/)
  assert.match(page, /deleteCloudFolder\(requestAccountId, requestPath, name, idempotencyKey\)/)
  assert.match(page, /目录操作结果未知/)
  assert.match(page, /cloudWorkspaceState\.accountError/)
  assert.match(page, /重新加载/)
  assert.match(page, /reloadAccountWorkspace/)
  assert.match(page, /handleCloudWorkspaceAccountError/)
  assert.match(page, /目录已存在，未重复创建/)
  assert.match(page, /目录已不存在，无需再次删除/)
  assert.match(page, /目录操作请求异常中断，结果未知，请先刷新目录核查，不要自动重发。/)
  assert.match(page, /selectedEntry\.value = null/)
  assert.match(page, /accountContextEpoch/)
  assert.match(page, /resetDownloadTransfer/)
  assert.match(page, /clearUploadTransfer/)
  assert.match(page, /isCurrentAccountContext/)
  assert.match(page, /isCurrentUpload/)
  assert.match(page, /createCloudDownloadUrl\(requestAccountId, path, \{ signal: controller\.signal \}\)/)
  assert.match(page, /completeCloudUpload\(requestAccountId, uploadIdValue, uploadShaValue, idempotencyKey, signal\)/)
  assert.match(page, /prepareCloudUpload\(requestAccountId, \{/)
  assert.match(page, /loadCloudDirectory\(requestAccountId, targetPath\)/)
  assert.match(page, /watch\(accountId, id => \{\s+accountContextEpoch \+= 1\s+resetDownloadTransfer\(\)\s+clearUploadTransfer\(\)/)
  assert.match(page, /watch\(\(\) => cloudWorkspaceState\.accountError, message => \{\s+if \(!message\) return\s+accountContextEpoch \+= 1\s+resetDownloadTransfer\(\)\s+clearUploadTransfer\(\)/)
  assert.match(page, /onBeforeUnmount\(\(\) => \{\s+accountContextEpoch \+= 1\s+resetDownloadTransfer\(\)\s+clearUploadTransfer\(\)/)
  assert.doesNotMatch(page, /agent/i)
  assert.doesNotMatch(page, /cloudWorkspaceState\.workspaceError[\s\S]{0,200}v-if="workspace"/)

  const storeSource = readFileSync(new URL('../src/stores/cloudWorkspace.ts', import.meta.url), 'utf8')
  assert.match(storeSource, /getCloudWorkspace\(accountId, \{ includeQuota: false, signal \}\)/)
  assert.match(storeSource, /getCloudQuota\(accountId, \{ signal \}\)/)
  assert.match(storeSource, /describeCloudWorkspaceError/)
  assert.match(storeSource, /accountError/)
  assert.match(storeSource, /handleCloudWorkspaceAccountError/)
  assert.match(storeSource, /applyAccountLevelRejection/)
  assert.match(storeSource, /invalidateCloudWorkspaceRequests/)
  assert.match(storeSource, /createRequestId\(\)/)
})
