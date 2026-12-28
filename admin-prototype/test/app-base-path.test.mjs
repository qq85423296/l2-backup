import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import {
  appPath,
  appRootUrl,
  currentAppBase,
  joinAppPath,
  normalizeAppBase,
  safeWorkspaceRedirectPath,
  stripAppBase,
} from '../src/utils/app-path.ts'
import { apiFetch, clearCsrfToken, setCsrfToken } from '../src/services/api.ts'

const ok = data => new Response(JSON.stringify({ code: 'OK', data }))
const rejected = () => new Response(JSON.stringify({ code: 'CSRF_INVALID', message: 'stale' }), { status: 403 })

test('normalizeAppBase accepts canonical site-internal bases and normalizes the trailing slash', () => {
  assert.equal(normalizeAppBase('/'), '/')
  assert.equal(normalizeAppBase('/sub/'), '/sub/')
  assert.equal(normalizeAppBase('/sub'), '/sub/')
  assert.equal(normalizeAppBase('/nested/base/'), '/nested/base/')
  assert.equal(normalizeAppBase('  /sub  '), '/sub/')
})

test('normalizeAppBase rejects unsafe or non-local bases by falling back to the standalone root', () => {
  for (const value of ['', 'sub/', 'https://gateway.example.test/sub/', '//sub/', '/sub//x', '/a/../b', '/a/./b', '/sub?q=1', '/sub#top', undefined, null, 42, {}]) {
    assert.equal(normalizeAppBase(value), '/')
  }
})

test('joinAppPath prefixes root-absolute in-app paths once and keeps search and hash', () => {
  assert.equal(joinAppPath('/sub/', '/api/v1/nodes'), '/sub/api/v1/nodes')
  assert.equal(joinAppPath('/sub/', '/api/v1/nodes?limit=9&order=desc#top'), '/sub/api/v1/nodes?limit=9&order=desc#top')
  assert.equal(joinAppPath('/', '/api/v1/nodes'), '/api/v1/nodes')
  assert.equal(joinAppPath('/a/b/', '/login'), '/a/b/login')
})

test('joinAppPath never double-prefixes and leaves foreign input untouched', () => {
  assert.equal(joinAppPath('/sub/', '/sub/api/v1/nodes'), '/sub/api/v1/nodes')
  assert.equal(joinAppPath('/sub/', '/sub/api/v1/nodes?x=1'), '/sub/api/v1/nodes?x=1')
  assert.equal(joinAppPath('/sub/', '/sub'), '/sub')
  assert.equal(joinAppPath('/sub/', '/sub?next=1'), '/sub?next=1')
  // 相似前缀不得误判为已带基路径
  assert.equal(joinAppPath('/sub/', '/subpage/api'), '/sub/subpage/api')
  assert.equal(joinAppPath('/sub/', '/other/api'), '/sub/other/api')
  // 外部绝对地址与相对路径不参与拼接，交由调用方按契约校验
  assert.equal(joinAppPath('/sub/', 'https://direct.example.test/upload'), 'https://direct.example.test/upload')
  assert.equal(joinAppPath('/sub/', 'relative/path'), 'relative/path')
})

test('stripAppBase removes the base prefix and keeps foreign paths intact', () => {
  assert.equal(stripAppBase('/sub/', '/sub/api/v1/nodes'), '/api/v1/nodes')
  assert.equal(stripAppBase('/sub/', '/sub/api/v1/nodes?x=1'), '/api/v1/nodes?x=1')
  assert.equal(stripAppBase('/sub/', '/sub'), '/')
  assert.equal(stripAppBase('/sub/', '/api/v1/nodes'), '/api/v1/nodes')
  assert.equal(stripAppBase('/', '/api/v1/nodes'), '/api/v1/nodes')
  assert.equal(stripAppBase('/sub/', '/othersub/api'), '/othersub/api')
  assert.equal(stripAppBase('/sub/', '/sublogin'), '/sublogin')
})

test('currentAppBase defaults to the standalone root outside the bundler', () => {
  assert.equal(currentAppBase(), '/')
  assert.equal(appPath('/api/v1/nodes'), '/api/v1/nodes')
  assert.equal(appRootUrl('https://app.example.test'), 'https://app.example.test')
})

test('appPath and appRootUrl apply an explicit deployment base without a trailing slash in URLs', () => {
  assert.equal(appPath('/api/v1/nodes', '/sub/'), '/sub/api/v1/nodes')
  assert.equal(appPath('/api/v1/nodes', '/sub'), '/sub/api/v1/nodes')
  assert.equal(appRootUrl('https://app.example.test', '/sub/'), 'https://app.example.test/sub')
  assert.equal(appRootUrl('https://app.example.test', '/nested/base/'), 'https://app.example.test/nested/base')
  assert.equal(appRootUrl('https://app.example.test', '/'), 'https://app.example.test')
})

test('workspace redirects accept based and baseless same-origin destinations only', () => {
  const origin = 'https://app.example.test'
  assert.equal(safeWorkspaceRedirectPath('/sub/', origin, '/sub/app/tasks?batch=b1'), '/app/tasks?batch=b1')
  assert.equal(safeWorkspaceRedirectPath('/sub/', origin, '/sub/app/tasks#run'), '/app/tasks#run')
  assert.equal(safeWorkspaceRedirectPath('/sub/', origin, '/app/tasks'), '/app/tasks')
  assert.equal(safeWorkspaceRedirectPath('/', origin, '/app/tasks'), '/app/tasks')
  assert.equal(safeWorkspaceRedirectPath('/sub/', origin, '/sub/admin/users'), '/admin/users')
  assert.equal(safeWorkspaceRedirectPath('/sub/', origin, '/sub'), '/app/overview')
  assert.equal(safeWorkspaceRedirectPath('/sub/', origin, '/login?redirect=/sub/app/x'), '/app/overview')
  assert.equal(safeWorkspaceRedirectPath('/sub/', origin, '/othersub/app/tasks'), '/app/overview')
  // 站外目标一律回退，禁止开放外域跳转
  assert.equal(safeWorkspaceRedirectPath('/sub/', origin, 'https://evil.example.test/app/tasks'), '/app/overview')
  assert.equal(safeWorkspaceRedirectPath('/sub/', origin, '//evil.example.test/app/tasks'), '/app/overview')
  assert.equal(safeWorkspaceRedirectPath('/sub/', origin, ''), '/app/overview')
  assert.equal(safeWorkspaceRedirectPath('/sub/', origin, 'not a url %'), '/app/overview')
})

async function sessionWithBase(baseUrl) {
  globalThis.window = {
    location: { origin: 'https://app.example.test' },
    dispatchEvent() {},
  }
  clearCsrfToken()
  globalThis.fetch = async () => ok({ csrfToken: 'stale-token', user: { id: 'u1' } })
  const result = await apiFetch('/api/v1/auth/me', { csrf: false, baseUrl })
  setCsrfToken(result.csrfToken)
}

test('apiFetch routes API calls and the CSRF refresh through the deployment base path', async () => {
  await sessionWithBase('/sub/')
  const calls = []
  globalThis.fetch = async (url, init = {}) => {
    calls.push(url)
    if (url === '/sub/api/v1/auth/me') return ok({ csrfToken: 'fresh-token', user: { id: 'u1' } })
    if (calls.filter(call => call === '/sub/api/v1/nodes').length === 1) return rejected()
    assert.equal(new Headers(init.headers).get('X-CSRF-Token'), 'fresh-token')
    return ok({ accepted: true })
  }
  assert.deepEqual(await apiFetch('/api/v1/nodes', { method: 'POST', json: { name: 'node' }, baseUrl: '/sub/' }), { accepted: true })
  assert.deepEqual(calls, ['/sub/api/v1/nodes', '/sub/api/v1/auth/me', '/sub/api/v1/nodes'])
})

test('apiFetch keeps the default standalone root when no base override is given', async () => {
  await sessionWithBase(undefined)
  const calls = []
  globalThis.fetch = async url => { calls.push(url); return ok({ ready: true }) }
  await apiFetch('/api/v1/workspace')
  assert.deepEqual(calls, ['/api/v1/workspace'])
})

test('a double base prefix is never produced for already-prefixed request paths', async () => {
  globalThis.window = {
    location: { origin: 'https://app.example.test' },
    dispatchEvent() {},
  }
  const calls = []
  globalThis.fetch = async url => { calls.push(url); return ok({}) }
  await apiFetch('/sub/api/v1/workspace', { baseUrl: '/sub/' })
  assert.deepEqual(calls, ['/sub/api/v1/workspace'])
})

test('absolute external URLs stay rejected regardless of the deployment base', async () => {
  globalThis.window = {
    location: { origin: 'https://app.example.test' },
    dispatchEvent() {},
  }
  globalThis.fetch = async () => ok({})
  await assert.rejects(apiFetch('https://evil.example.test/api/v1/nodes', { baseUrl: '/sub/' }), { code: 'CROSS_ORIGIN_REQUEST' })
})

// 路由、事件流与安装命令必须全部走构建基路径，避免子路径部署下静默回退到站点根。
test('the router history and redirect whitelist are derived from the build base', () => {
  const router = readFileSync(new URL('../src/router/index.ts', import.meta.url), 'utf8')
  assert.match(router, /createWebHistory\(import\.meta\.env\.BASE_URL\)/)
  const runtime = readFileSync(new URL('../src/config/runtime.ts', import.meta.url), 'utf8')
  assert.match(runtime, /safeWorkspaceRedirectPath\(currentAppBase\(\), window\.location\.origin, value\)/)
  const api = readFileSync(new URL('../src/services/api.ts', import.meta.url), 'utf8')
  assert.match(api, /joinAppPath\(base, path\)/)
  assert.match(api, /stripAppBase\(base, target\.pathname\)/)
})

test('event streams resolve through appPath and install commands through appRootUrl', () => {
  for (const file of ['../src/components/RunLogsDrawer.vue', '../src/views/workspace/RunsPage.vue']) {
    const source = readFileSync(new URL(file, import.meta.url), 'utf8')
    assert.match(source, /new EventSource\(appPath\(/, `${file} 必须通过 appPath 拼接事件流地址`)
  }
  for (const file of ['../src/views/NodesPage.vue', '../src/views/workspace/NodesPage.vue']) {
    const source = readFileSync(new URL(file, import.meta.url), 'utf8')
    assert.match(source, /buildNodeInstallCommand\(appRootUrl\(window\.location\.origin\)/, `${file} 的安装命令必须包含应用基路径`)
  }
})
