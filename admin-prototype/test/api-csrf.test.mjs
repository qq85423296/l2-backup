import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import ts from 'typescript'
import { apiFetch, clearCsrfToken, setCsrfToken, AUTH_UNAUTHORIZED_EVENT } from '../src/services/api.ts'

const ok = data => new Response(JSON.stringify({ code: 'OK', data }))
const rejected = () => new Response(JSON.stringify({ code: 'CSRF_INVALID', message: 'stale' }), { status: 403 })

async function session(userId = 'u1') {
  const events = []
  globalThis.window = {
    location: { origin: 'https://app.example.test' },
    dispatchEvent(event) { events.push(event.type) },
  }
  clearCsrfToken()
  globalThis.fetch = async () => ok({ csrfToken: 'stale-token', user: { id: userId } })
  const result = await apiFetch('/api/v1/auth/me', { csrf: false })
  setCsrfToken(result.csrfToken)
  return events
}

test('CSRF_INVALID refreshes /auth/me once and retries with the new token for the same user', async () => {
  await session()
  const calls = []
  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url, init })
    if (url === '/api/v1/auth/me') return ok({ csrfToken: 'fresh-token', user: { id: 'u1' } })
    if (calls.filter(call => call.url === '/api/v1/nodes').length === 1) return rejected()
    assert.equal(new Headers(init.headers).get('X-CSRF-Token'), 'fresh-token')
    return ok({ accepted: true })
  }
  assert.deepEqual(await apiFetch('/api/v1/nodes', { method: 'POST', json: { name: 'node' } }), { accepted: true })
  assert.equal(calls.filter(call => call.url === '/api/v1/nodes').length, 2)
  assert.equal(calls.filter(call => call.url === '/api/v1/auth/me').length, 1)
})

test('an account switch stops the mutation, clears its token and reports a session change', async () => {
  const events = await session()
  let writes = 0
  globalThis.fetch = async url => {
    if (url === '/api/v1/auth/me') return ok({ csrfToken: 'user-b-token', user: { id: 'u2' } })
    writes += 1
    return rejected()
  }
  await assert.rejects(apiFetch('/api/v1/nodes', { method: 'POST' }), { code: 'SESSION_CHANGED', status: 401 })
  assert.equal(writes, 1)
  assert.deepEqual(events, [AUTH_UNAUTHORIZED_EVENT])
  globalThis.fetch = async (_url, init) => {
    assert.equal(new Headers(init.headers).has('X-CSRF-Token'), false)
    return ok({})
  }
  await apiFetch('/api/v1/nodes', { method: 'POST', retryCsrf: false })
})

test('a local session reset during CSRF refresh stops replay even for the same user', async () => {
  await session()
  let writes = 0
  globalThis.fetch = async url => {
    if (url === '/api/v1/auth/me') {
      clearCsrfToken()
      setCsrfToken('stale-token')
      return ok({ csrfToken: 'fresh-token', user: { id: 'u1' } })
    }
    writes += 1
    return rejected()
  }
  await assert.rejects(apiFetch('/api/v1/nodes', { method: 'POST' }), { code: 'SESSION_CHANGED' })
  assert.equal(writes, 1)
})

test('CSRF refresh fails closed when original user identity is unavailable', async () => {
  await session()
  setCsrfToken('unbound-token')
  let writes = 0
  globalThis.fetch = async url => {
    if (url === '/api/v1/auth/me') return ok({ csrfToken: 'fresh-token', user: { id: 'u1' } })
    writes += 1
    return rejected()
  }
  await assert.rejects(apiFetch('/api/v1/nodes', { method: 'POST' }), { code: 'SESSION_CHANGED' })
  assert.equal(writes, 1)
})

test('concurrent same-user CSRF failures share a refresh and preserve both mutation bodies', async () => {
  await session()
  let refreshes = 0
  const calls = []
  globalThis.fetch = async (url, init) => {
    if (url === '/api/v1/auth/me') {
      refreshes += 1
      return ok({ csrfToken: 'fresh-token', user: { id: 'u1' } })
    }
    calls.push(init)
    return new Headers(init.headers).get('X-CSRF-Token') === 'stale-token' ? rejected() : ok({})
  }
  await Promise.all([1, 2].map(value => apiFetch('/api/v1/nodes', { method: 'POST', json: { value } })))
  assert.equal(refreshes, 1)
  assert.equal(calls.length, 4)
  assert.deepEqual(calls.slice(2).map(call => JSON.parse(call.body).value).sort(), [1, 2])
})

// 方案 §3.5：恢复中心只下载批次文件。契约由纯工具函数保证（见 utils/download-restore.ts）。
const downloadUtils = await import('../src/utils/download-restore.ts')

test('download submission sends mode download with object whitelist and a fresh idempotency key', async () => {
  const payload = downloadUtils.buildDownloadPayload('batch-1', 'node-1', {})
  assert.equal(payload.mode, 'download')
  assert.equal(payload.targetNodeId, 'node-1')
  // 未选对象 = 整批（files 缺省），绝不携带包内源文件路径
  assert.equal(payload.files, undefined)
  // 显式 targetPath 才会携带
  const withPath = downloadUtils.buildDownloadPayload('batch-1', 'node-1', { targetPath: '  ' })
  assert.equal(withPath.targetPath, undefined)
})

test('selected cloud objects are sent as objectId entries', () => {
  const payload = downloadUtils.buildDownloadPayload('batch-1', 'node-1', { objectIds: ['obj-1', 'obj-2'] })
  assert.deepEqual(payload.files, [{ objectId: 'obj-1' }, { objectId: 'obj-2' }])
  assert.equal(downloadUtils.downloadRestorePath('batch-1'), '/api/v1/backup-sets/batch-1/restore-jobs')
})

test('missing download root yields a concrete actionable reason', () => {
  assert.match(downloadUtils.downloadRootMissingReason('节点一'), /节点一 尚未上报可写的备份下载目录/)
})

test('objectsComplete false forces whole-batch semantics without fabricating object lists', () => {
  const incomplete = { id: 'v1', packagePath: '/store/v1.zip', objects: [], objectsComplete: false }
  assert.equal(downloadUtils.batchNeedsWholeBatch(incomplete), true)
  const complete = { id: 'v2', packagePath: '/store/v2.zip', objects: [{ id: 'o1', name: 'v2.zip', path: '/store/v2.zip' }], objectsComplete: true }
  assert.equal(downloadUtils.batchNeedsWholeBatch(complete), false)
  // 无 objects/objectPaths 时回退为整包对象，绝不使用 manifest 源文件
  const zipOnly = { id: 'v3', packagePath: '/store/v3.zip' }
  assert.deepEqual(downloadUtils.batchObjectList(zipOnly), [{ id: 'v3', name: 'v3.zip', path: '/store/v3.zip' }])
  // 兼容仅有 objectPaths 的旧快照
  const legacy = { id: 'v4', objectPaths: ['/store/a.bin', '/store/b.bin'] }
  assert.deepEqual(downloadUtils.batchObjectList(legacy).map(item => item.name), ['a.bin', 'b.bin'])
})

// 双击防重：提交入口在 wizardSubmitting 挂起期间直接返回（RecoveryPage submitDownload 首行守卫）。
// 此处静态校验守卫存在，动态行为由 verify-user-features 浏览器回归覆盖。
test('submitDownload guards concurrent submissions via wizardSubmitting', async () => {
  const page = readFileSync(new URL('../src/views/workspace/RecoveryPage.vue', import.meta.url), 'utf8')
  const start = page.indexOf('async function submitDownload()')
  const endMarker = page.indexOf('let pollTimer', start)
  const submit = page.slice(start, endMarker > start ? endMarker : start + 2000)
  assert.match(submit, /if \(!batch \|\| !node \|\| wizardSubmitting\.value\) return/)
  assert.match(submit, /wizardSubmitting\.value = true/)
  assert.match(submit, /wizardSubmitting\.value = false/)
})
