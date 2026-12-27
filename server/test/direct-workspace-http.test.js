import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import os from 'node:os'
import { createHash } from 'node:crypto'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { createUser, login, request, startTestServer } from './helpers.js'
import { importGenericAccountCredential } from '../src/services/storage-vault.js'
import { closeDatabase, openDatabase } from '../src/db.js'

/**
 * 1.0.14 网盘工作区独立访问（方案 11.6）端到端回归。
 *
 * 公开可运行：合成外部插件使用无供应商特征 id 与本地未签名安装形态
 * （生产 loader 全流程发现、哈希校验并装载），凭据为保险库合成值，
 * 固定备份根使用组织默认目录，不引用私有夹具、真实数据或真实签名；
 * 插件事件日志只记录合成账号标识，不记录凭据正文（即使是合成的）。
 *
 * 接口契约：GET /workspace?includeQuota=0 跳过上游容量（quota:null、
 * 不打开插件会话）；默认 /workspace 为旧版 1.0.12 前端兼容，容量不可
 * 用/慢/超时降级为数值字段全 null 的未知对象（禁止伪 0）；独立
 * GET /api/v1/storage-accounts/:id/quota 未知仍为 quota:null。上游插件
 * 自身授权失效（401/AUTH 族）统一映射 HTTP 409 PROVIDER_AUTH_REQUIRED
 * 并提示重新授权，不触发本系统登出；本系统未登录仍真实返回 401；本
 * 地未授权账号保持 409 ACCOUNT_AUTH_REQUIRED。目录 /browse、回收站
 * /recycle-bin、POST/DELETE /folders 直连（幂等键、终态
 * SUCCEEDED/FAILED/UNKNOWN、UNKNOWN 重放不二次写入）。无节点或节点
 * 全离线可用，直读不产生 Agent 命令。
 *
 * 夹具说明：合成插件 id 在构造前从“临时实际测试库”的 storage_accounts
 * provider 枚举动态读取——有枚举的库选用其允许的非本地 id（一次建号成
 * 功，严格保留源端约束，不关闭、不绕过任何 CHECK；测试源不写死任何
 * 厂商名，插件工厂全部是通用合成实现，不加载真实插件）；无枚举的公开
 * 库使用 synthetic-drive。
 */

const FALLBACK_PLUGIN_ID = 'synthetic-drive'
const ROOT_REF = 'synthetic-fixed-root'
const TEST_DIR = fileURLToPath(new URL('.', import.meta.url))
const PAGE_SIZE = 2
const UNKNOWN_QUOTA = { totalBytes: null, usedBytes: null, freeBytes: null, usedPercent: null, source: 'unknown' }
const AUTH_FAILURE_MESSAGE = '网盘授权已失效，请重新授权'

let PLUGIN_ID = FALLBACK_PLUGIN_ID

const ACCOUNT_LABELS = Object.freeze({
  'synthetic-token-ok': 'fixture-quota-ok',
  'synthetic-token-quota-missing': 'fixture-capacity-unavailable',
  'synthetic-token-auth-error': 'fixture-auth-rejected',
  'synthetic-token-quota-slow': 'fixture-capacity-slow',
  'synthetic-token-folders': 'fixture-folders',
  'synthetic-token-folder-unknown': 'fixture-folder-unknown',
})

async function resolveRegistrablePluginId() {
  // 构造合成插件前，先用临时实际测试库读取 storage_accounts 的 provider
  // 枚举：有枚举的库选其允许的非本地 id（不写死厂商名），无枚举的公开库
  // 使用 synthetic-drive。一次建号即可成功，任何源端约束原样生效。
  const base = await mkdtemp(path.join(os.tmpdir(), 'direct-workspace-schema-'))
  try {
    const db = openDatabase(path.join(base, 'probe.db'))
    try {
      const table = db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='storage_accounts'").get()
      const enumMatch = /CHECK\(\s*provider\s+IN\s*\(([^)]+)\)/i.exec(String(table?.sql || ''))
      const allowed = enumMatch ? [...enumMatch[1].matchAll(/'([^']+)'/g)].map(match => match[1]) : []
      const firstNonLocal = allowed.find(id => id !== 'local-fs')
      return { pluginId: firstNonLocal || FALLBACK_PLUGIN_ID, enumCount: allowed.length }
    } finally {
      closeDatabase(db)
    }
  } finally {
    await rm(base, { recursive: true, force: true })
  }
}

async function materializeSyntheticPlugin(pluginId) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'direct-workspace-http-'))
  const pluginRoot = path.join(base, 'plugins', pluginId)
  const versionRoot = path.join(pluginRoot, '1.0.0')
  await mkdir(path.join(versionRoot, 'agent'), { recursive: true })
  await mkdir(path.join(versionRoot, 'server'), { recursive: true })
  const errorsUrl = pathToFileURL(path.resolve(TEST_DIR, '../src/lib/errors.js')).href
  const callLog = path.join(base, 'plugin-calls.jsonl')
  const entry = [
    "import { ApiError } from " + JSON.stringify(errorsUrl),
    "const CALL_LOG = " + JSON.stringify(callLog),
    "const ACCOUNT_LABELS = " + JSON.stringify(ACCOUNT_LABELS),
    "async function logCall(entry) {",
    "  const { appendFile } = await import('node:fs/promises')",
    "  await appendFile(CALL_LOG, JSON.stringify(entry) + '\\n', 'utf8')",
    "}",
    "function labelOf(token) {",
    "  return ACCOUNT_LABELS[token] || 'fixture-unmapped'",
    "}",
    "function page(items, cursor) {",
    "  const offset = Number(cursor || 0)",
    "  const slice = items.slice(offset, offset + " + PAGE_SIZE + ")",
    "  const nextCursor = offset + " + PAGE_SIZE + " < items.length ? String(offset + " + PAGE_SIZE + ") : ''",
    "  return { items: slice, nextCursor, truncated: Boolean(nextCursor) }",
    "}",
    "export function createL2Provider(options = {}) {",
    "  const token = String((options.credential && options.credential.token) || '')",
    "  const label = labelOf(token)",
    "  return {",
    "    id: " + JSON.stringify(pluginId) + ",",
    "    type: 'cloud',",
    "    capabilities: { accountAuth: true, accountBrowse: true, quota: true, recycle: true, folder: true },",
    "    async accountStatus() {",
    "      await logCall({ method: 'accountStatus', account: label })",
    "      return { authorized: true, status: 'READY', accountName: 'fixture@example.test' }",
    "    },",
    "    async useAccount(input) {",
    "      await logCall({ method: 'useAccount', account: label })",
    "      if (label === 'fixture-auth-rejected') {",
    "        throw new ApiError(401, 'PROVIDER_AUTH_REQUIRED', '合成上游拒绝当前凭据，需要重新授权')",
    "      }",
    "    },",
    "    async browseDirectory(input) {",
    "      await logCall({ method: 'browseDirectory', account: label, path: input.path || '' })",
    "      const browsePath = input.path || ''",
    "      const names = [",
    "        ['documents', 'directory', 0],",
    "        ['readme.txt', 'file', 12],",
    "        ['备份说明.md', 'file', 48],",
    "        ['media', 'directory', 0],",
    "        ['z-summary.txt', 'file', 3],",
    "      ]",
    "      const result = page(names.map(([name, type, sizeBytes]) => ({",
    "        name, type, sizeBytes,",
    "        path: browsePath ? browsePath + '/' + name : name,",
    "        modifiedAt: '2026-12-01T00:00:00.000Z',",
    "      })), input.cursor)",
    "      return result",
    "    },",
    "    async storageQuota(input) {",
    "      await logCall({ method: 'storageQuota', account: label })",
    "      if (label === 'fixture-capacity-slow') return new Promise(() => {})",
    "      if (label === 'fixture-capacity-unavailable') {",
    "        throw new ApiError(503, 'PROVIDER_UNAVAILABLE', '合成上游容量统计暂不可用')",
    "      }",
    "      return {",
    "        totalBytes: 1000000000000, usedBytes: 400000000000,",
    "        freeBytes: 600000000000, usedPercent: 40, source: 'upstream',",
    "      }",
    "    },",
    "    async listRecycleBin(input) {",
    "      await logCall({ method: 'listRecycleBin', account: label, cursor: input.cursor || null })",
    "      return page([",
    "        { name: 'old-report.txt', path: '/old-report.txt', sizeBytes: 21, deletedAt: '2026-12-01T00:00:00.000Z', type: 'file' },",
    "        { name: '旧目录', path: '/旧目录', sizeBytes: 0, deletedAt: '2026-12-02T00:00:00.000Z', type: 'directory' },",
    "        { name: 'extra.bin', path: '/extra.bin', sizeBytes: 5, deletedAt: '2026-12-03T00:00:00.000Z', type: 'file' },",
    "      ], input.cursor)",
    "    },",
    "    async createFolder(input) {",
    "      await logCall({ method: 'createFolder', account: label, path: input.path })",
    "      if (label === 'fixture-folder-unknown') throw new Error('synthetic upstream connection lost')",
    "      return { created: true, path: input.path }",
    "    },",
    "    async deleteFolder(input) {",
    "      await logCall({ method: 'deleteFolder', account: label, path: input.path })",
    "      return { deleted: true, deletedPath: input.path }",
    "    },",
    "  }",
    "}",
  ].join('\n') + '\n'
  const files = new Map([
    ['agent/index.js', Buffer.from(entry, 'utf8')],
    ['agent/package.json', Buffer.from('{"type":"module"}\n', 'utf8')],
    ['server/provider.json', Buffer.from(JSON.stringify({
      id: pluginId,
      name: '合成直读存储',
      authMode: 'official-direct',
      capabilities: { accountAuth: true, accountBrowse: true, quota: true, recycle: true, folder: true },
    }), 'utf8')],
  ])
  for (const [name, content] of files) {
    await writeFile(path.join(versionRoot, name), content, { mode: 0o600 })
  }
  const manifest = {
    app: 'l2-backup', kind: 'storage-plugin', apiVersion: 1,
    id: pluginId, version: '1.0.0', name: '合成直读存储',
    entry: 'agent/index.js', signature: 'local-unsigned',
    files: Object.fromEntries([...files].map(([name, content]) => [name, createHash('sha256').update(content).digest('hex')])),
  }
  await writeFile(path.join(versionRoot, 'manifest.json'), JSON.stringify(manifest), { mode: 0o600 })
  const now = new Date().toISOString()
  await writeFile(path.join(pluginRoot, 'current.json'), JSON.stringify({
    id: pluginId, version: '1.0.0', enabled: true, runtimeEnabled: true, installedAt: now, updatedAt: now,
  }), { mode: 0o600 })
  return {
    base, pluginDir: path.join(base, 'plugins'), callLog,
    async cleanup() { await rm(base, { recursive: true, force: true }) },
  }
}

let server, plugin, admin, owner, otherUser
let okAccountId, missingAccountId, authErrorAccountId, slowAccountId, foldersAccountId, unknownAccountId, pendingAccountId

async function readPluginCalls() {
  try {
    const text = await readFile(plugin.callLog, 'utf8')
    return text.split('\n').filter(Boolean).map(line => JSON.parse(line))
  } catch {
    return []
  }
}

function callsFor(calls, method, label) {
  return calls.filter(call => call.method === method && call.account === label)
}

function commandCount() {
  return server.db.prepare('SELECT COUNT(*) AS count FROM commands').get().count
}

async function createAccountRow(session, name) {
  // 一次建号成功：插件 id 已从源端 provider 枚举解析，不重试、不关闭、
  // 不绕过任何约束。
  const created = await request(server, 'POST', '/api/v1/storage-accounts', {
    cookie: session.cookie, csrf: session.csrf,
    body: { providerId: PLUGIN_ID, name, nodeIds: [], config: {} },
  })
  assert.equal(created.status, 201, created.text)
  assert.equal(created.body.data.account.accountStatus, 'pending-authorization')
  assert.equal(created.body.data.account.provider, PLUGIN_ID)
  return created.body.data.account.id
}

async function syntheticAccount(session, token, name) {
  const accountId = await createAccountRow(session, name)
  const row = server.db.prepare('SELECT config_json FROM storage_accounts WHERE id=?').get(accountId)
  const nextConfig = {
    ...JSON.parse(row.config_json || '{}'),
    profile: 'default', dedicatedRootRef: ROOT_REF, authGeneration: 1, currentAuthId: 'synthetic-auth-1',
  }
  server.db.prepare("UPDATE storage_accounts SET status='active', root=?, config_json=? WHERE id=?")
    .run(ROOT_REF, JSON.stringify(nextConfig), accountId)
  const imported = importGenericAccountCredential(server.db, accountId,
    { account: 'fixture@example.test', token }, { baseCredentialVersion: 0 })
  assert.equal(imported.credentialVersion, 1)
  return accountId
}

before(async () => {
  // 合成插件构造前：从临时实际测试库解析可注册的插件 id（源端枚举内
  // 的非本地 id，或无枚举公开库的 synthetic-drive），建号一次成功。
  const resolved = await resolveRegistrablePluginId()
  PLUGIN_ID = resolved.pluginId
  plugin = await materializeSyntheticPlugin(PLUGIN_ID)
  server = await startTestServer({ env: { L2_PLUGIN_DIR: plugin.pluginDir } })
  admin = await login(server)
  owner = await login(server, await createUser(server, admin, {
    email: 'workspace-owner@example.test', name: '工作区归属用户', nodeIds: [], accountIds: [],
  }))
  otherUser = await login(server, await createUser(server, admin, {
    email: 'workspace-other@example.test', name: '其他用户', nodeIds: [], accountIds: [],
  }))
  okAccountId = await syntheticAccount(owner, 'synthetic-token-ok', '合成配额正常')
  missingAccountId = await syntheticAccount(owner, 'synthetic-token-quota-missing', '合成容量不可用')
  authErrorAccountId = await syntheticAccount(owner, 'synthetic-token-auth-error', '合成鉴权失效')
  slowAccountId = await syntheticAccount(owner, 'synthetic-token-quota-slow', '合成容量缓慢')
  foldersAccountId = await syntheticAccount(owner, 'synthetic-token-folders', '合成目录操作')
  unknownAccountId = await syntheticAccount(owner, 'synthetic-token-folder-unknown', '合成目录未知')
  pendingAccountId = await createAccountRow(owner, '合成本地未授权')
})

after(async () => {
  await server.cleanup()
  await plugin.cleanup()
})

test('本系统未登录真实 401；写操作缺 CSRF 被拒绝', async () => {
  const anonymous = await request(server, 'GET', `/api/v1/storage-accounts/${okAccountId}/workspace`)
  assert.equal(anonymous.status, 401)
  const noCsrfCreate = await request(server, 'POST', `/api/v1/storage-accounts/${foldersAccountId}/folders`, {
    cookie: owner.cookie, body: { parentPath: '', name: 'no-csrf' },
  })
  assert.equal(noCsrfCreate.status, 403)
  const noCsrfDelete = await request(server, 'DELETE', `/api/v1/storage-accounts/${foldersAccountId}/folders`, {
    cookie: owner.cookie, body: { parentPath: '', name: 'no-csrf' },
  })
  assert.equal(noCsrfDelete.status, 403)
}, { timeout: 60_000 })

test('跨用户访问他人账号按资源隐藏返回 404', async () => {
  const response = await request(server, 'GET', `/api/v1/storage-accounts/${okAccountId}/workspace?includeQuota=0`, {
    cookie: otherUser.cookie,
  })
  assert.equal(response.status, 404)
  assert.equal(response.body.code, 'ACCOUNT_NOT_FOUND')
}, { timeout: 60_000 })

test('源端约束联调：枚举内合成插件一次建号，未注册 provider 被拒', async () => {
  assert.notEqual(PLUGIN_ID, 'local-fs', '夹具 id 必须是非本地可注册 id')
  const rejected = await request(server, 'POST', '/api/v1/storage-accounts', {
    cookie: owner.cookie, csrf: owner.csrf,
    body: { providerId: 'unregistered-generic-drive', name: '未注册类型', nodeIds: [], config: {} },
  })
  assert.equal(rejected.status, 409, rejected.text)
  assert.equal(rejected.body.code, 'PLUGIN_NOT_READY')
  const rows = server.db.prepare('SELECT COUNT(*) AS count FROM storage_accounts WHERE provider=?').get(PLUGIN_ID)
  assert.equal(rows.count, 7, '全部合成账号均一次建号成功，无重试无绕过')
}, { timeout: 60_000 })

test('本地未授权账号保持 409，凭据缺失先于授权状态拒绝', async () => {
  const credentialMissing = await request(server, 'GET', `/api/v1/storage-accounts/${pendingAccountId}/workspace?includeQuota=0`, {
    cookie: owner.cookie,
  })
  assert.equal(credentialMissing.status, 409)
  assert.equal(credentialMissing.body.code, 'ACCOUNT_CREDENTIAL_REQUIRED')

  const imported = importGenericAccountCredential(server.db, pendingAccountId,
    { account: 'fixture@example.test', token: 'synthetic-token-pending' }, { baseCredentialVersion: 0 })
  assert.equal(imported.credentialVersion, 1)
  const overview = await request(server, 'GET', `/api/v1/storage-accounts/${pendingAccountId}/workspace?includeQuota=0`, {
    cookie: owner.cookie,
  })
  assert.equal(overview.status, 409)
  assert.equal(overview.body.code, 'ACCOUNT_AUTH_REQUIRED')
  const quota = await request(server, 'GET', `/api/v1/storage-accounts/${pendingAccountId}/quota`, {
    cookie: owner.cookie,
  })
  assert.equal(quota.status, 409)
  assert.equal(quota.body.code, 'ACCOUNT_AUTH_REQUIRED')
}, { timeout: 60_000 })

test('includeQuota=0 概览跳过上游容量且不产生节点命令', async () => {
  const response = await request(server, 'GET', `/api/v1/storage-accounts/${okAccountId}/workspace?includeQuota=0`, {
    cookie: owner.cookie,
  })
  assert.equal(response.status, 200, response.text)
  const data = response.body.data
  assert.equal(data.account.id, okAccountId)
  assert.equal(data.account.provider, PLUGIN_ID)
  assert.equal(data.account.fixedBackupDirectory, '/L2云备份')
  assert.equal(data.account.status, 'active')
  assert.equal(data.quota, null)
  assert.equal(data.authorization.status, 'SUCCEEDED')
  assert.ok(Number.isFinite(Date.parse(data.authorization.lastCheckedAt)))
  assert.deepEqual(data.backupStats, { backupSetCount: 0, backupBytes: 0, fileCount: 0 })
  assert.deepEqual(data.recentActivity, [])
  const calls = await readPluginCalls()
  assert.equal(callsFor(calls, 'storageQuota', 'fixture-quota-ok').length, 0,
    'includeQuota=0 不得打开上游容量查询')
  assert.equal(callsFor(calls, 'useAccount', 'fixture-quota-ok').length, 0,
    'includeQuota=0 不得打开插件会话')
  assert.equal(commandCount(), 0, '直读概览不得产生任何 Agent 命令')
}, { timeout: 60_000 })

test('默认概览：容量正常、不可用降级未知对象、插件鉴权失效 409 不登出', async () => {
  const ok = await request(server, 'GET', `/api/v1/storage-accounts/${okAccountId}/workspace`, {
    cookie: owner.cookie,
  })
  assert.equal(ok.status, 200, ok.text)
  assert.deepEqual(ok.body.data.quota, {
    totalBytes: 1000000000000, usedBytes: 400000000000,
    freeBytes: 600000000000, usedPercent: 40, source: 'upstream',
  })
  const calls = await readPluginCalls()
  assert.equal(callsFor(calls, 'storageQuota', 'fixture-quota-ok').length, 1)

  const missing = await request(server, 'GET', `/api/v1/storage-accounts/${missingAccountId}/workspace`, {
    cookie: owner.cookie,
  })
  assert.equal(missing.status, 200, missing.text)
  assert.deepEqual(missing.body.data.quota, UNKNOWN_QUOTA,
    '旧版前端兼容：容量不可用必须返回数值字段全 null 的可解析未知对象，禁止伪 0')
  assert.equal(missing.body.data.account.id, missingAccountId)

  const authFailure = await request(server, 'GET', `/api/v1/storage-accounts/${authErrorAccountId}/workspace`, {
    cookie: owner.cookie,
  })
  assert.equal(authFailure.status, 409, '插件自身授权失效必须 409，不得以 401 触发页面登出工作区')
  assert.equal(authFailure.body.code, 'PROVIDER_AUTH_REQUIRED')
  assert.equal(authFailure.body.message, AUTH_FAILURE_MESSAGE)
  assert.equal(commandCount(), 0)
}, { timeout: 60_000 })

test('慢配额挂起时目录先完成，概览有界等待后返回未知对象', async () => {
  const pendingOverview = request(server, 'GET', `/api/v1/storage-accounts/${slowAccountId}/workspace`, {
    cookie: owner.cookie,
  })
  const directoryStarted = Date.now()
  const directory = await request(server, 'GET', `/api/v1/storage-accounts/${slowAccountId}/browse`, {
    cookie: owner.cookie,
  })
  assert.equal(directory.status, 200, directory.text)
  assert.equal(directory.body.data.status, 'SUCCEEDED')
  assert.equal(directory.body.data.entries.length, PAGE_SIZE)
  assert.ok(Date.now() - directoryStarted < 5000, '目录必须先于挂起的容量返回')

  const overview = await pendingOverview
  assert.equal(overview.status, 200, overview.text)
  assert.deepEqual(overview.body.data.quota, UNKNOWN_QUOTA,
    '容量等待超时按未知对象降级，不得整页失败')
  assert.equal(commandCount(), 0)
}, { timeout: 120_000 })

test('独立 /quota 查询：正常、未知 quota:null、插件鉴权失效 409', async () => {
  const ok = await request(server, 'GET', `/api/v1/storage-accounts/${okAccountId}/quota`, {
    cookie: owner.cookie,
  })
  assert.equal(ok.status, 200, ok.text)
  assert.deepEqual(ok.body.data.quota, {
    totalBytes: 1000000000000, usedBytes: 400000000000,
    freeBytes: 600000000000, usedPercent: 40, source: 'upstream',
  })
  assert.ok(Number.isFinite(Date.parse(ok.body.data.checkedAt)))

  const missing = await request(server, 'GET', `/api/v1/storage-accounts/${missingAccountId}/quota`, {
    cookie: owner.cookie,
  })
  assert.equal(missing.status, 200, missing.text)
  assert.equal(missing.body.data.quota, null, '/quota 的未知值保持 quota:null')
  assert.ok(Number.isFinite(Date.parse(missing.body.data.checkedAt)))

  const authFailure = await request(server, 'GET', `/api/v1/storage-accounts/${authErrorAccountId}/quota`, {
    cookie: owner.cookie,
  })
  assert.equal(authFailure.status, 409)
  assert.equal(authFailure.body.code, 'PROVIDER_AUTH_REQUIRED')
  assert.equal(authFailure.body.message, AUTH_FAILURE_MESSAGE)
  assert.equal(commandCount(), 0)
}, { timeout: 60_000 })

test('目录直读分页与回收站按需分页', async () => {
  const first = await request(server, 'GET', `/api/v1/storage-accounts/${okAccountId}/browse`, {
    cookie: owner.cookie,
  })
  assert.equal(first.status, 200, first.text)
  assert.equal(first.body.data.provider, PLUGIN_ID)
  assert.equal(first.body.data.entries.length, PAGE_SIZE)
  assert.equal(first.body.data.truncated, true)
  for (const entry of first.body.data.entries) {
    assert.equal(typeof entry.name, 'string')
    assert.ok(['file', 'directory'].includes(entry.type))
    assert.equal(entry.path, entry.name, '白名单条目路径必须是当前目录直接子项')
    assert.equal(typeof entry.modifiedAt, 'string')
  }
  const names = first.body.data.entries.map(entry => entry.name)
  const second = await request(server, 'GET',
    `/api/v1/storage-accounts/${okAccountId}/browse?cursor=${first.body.data.nextCursor}`, { cookie: owner.cookie })
  assert.equal(second.status, 200, second.text)
  assert.equal(second.body.data.entries.length, PAGE_SIZE)
  names.push(...second.body.data.entries.map(entry => entry.name))
  const third = await request(server, 'GET',
    `/api/v1/storage-accounts/${okAccountId}/browse?cursor=${second.body.data.nextCursor}`, { cookie: owner.cookie })
  assert.equal(third.status, 200, third.text)
  assert.equal(third.body.data.entries.length, 1)
  assert.equal(third.body.data.nextCursor, null)
  assert.equal(third.body.data.truncated, false)
  names.push(...third.body.data.entries.map(entry => entry.name))
  assert.deepEqual(names.sort(), ['documents', 'media', 'readme.txt', 'z-summary.txt', '备份说明.md'].sort())

  const recycleFirst = await request(server, 'GET', `/api/v1/storage-accounts/${okAccountId}/recycle-bin`, {
    cookie: owner.cookie,
  })
  assert.equal(recycleFirst.status, 200, recycleFirst.text)
  assert.equal(recycleFirst.body.data.items.length, PAGE_SIZE)
  assert.equal(recycleFirst.body.data.truncated, true)
  for (const item of recycleFirst.body.data.items) {
    assert.ok(['file', 'directory'].includes(item.type))
    assert.ok(Number.isFinite(Date.parse(item.deletedAt)))
    assert.equal(typeof item.path, 'string')
  }
  const recycleSecond = await request(server, 'GET',
    `/api/v1/storage-accounts/${okAccountId}/recycle-bin?cursor=${recycleFirst.body.data.nextCursor}`, { cookie: owner.cookie })
  assert.equal(recycleSecond.status, 200, recycleSecond.text)
  assert.equal(recycleSecond.body.data.items.length, 1)
  assert.equal(recycleSecond.body.data.nextCursor, null)
  assert.equal(recycleSecond.body.data.truncated, false)
  assert.equal(commandCount(), 0)
}, { timeout: 60_000 })

test('空目录创建与删除直接返回终态，幂等重放与 UNKNOWN 不二次写入', async () => {
  const key = 'folder-create-e2e-1'
  const first = await request(server, 'POST', `/api/v1/storage-accounts/${foldersAccountId}/folders`, {
    cookie: owner.cookie, csrf: owner.csrf, key, body: { parentPath: '', name: 'documents' },
  })
  assert.equal(first.status, 200, first.text)
  assert.equal(first.body.data.folder.status, 'SUCCEEDED')
  assert.equal(first.body.data.folder.path, 'documents')
  assert.equal(first.body.data.folder.name, 'documents')
  assert.equal(first.body.data.folder.parentPath, '')
  assert.equal(first.body.data.folder.created, true)
  assert.ok(first.body.data.folder.folderId)
  assert.ok(Number.isFinite(Date.parse(first.body.data.folder.finishedAt)))

  const replay = await request(server, 'POST', `/api/v1/storage-accounts/${foldersAccountId}/folders`, {
    cookie: owner.cookie, csrf: owner.csrf, key, body: { parentPath: '', name: 'documents' },
  })
  assert.equal(replay.status, 200, replay.text)
  assert.deepEqual(replay.body.data, first.body.data)
  const callsAfterReplay = await readPluginCalls()
  assert.equal(callsFor(callsAfterReplay, 'createFolder', 'fixture-folders').length, 1,
    '同键重放不得重复写入')

  const conflict = await request(server, 'POST', `/api/v1/storage-accounts/${foldersAccountId}/folders`, {
    cookie: owner.cookie, csrf: owner.csrf, key, body: { parentPath: '', name: 'other-name' },
  })
  assert.equal(conflict.status, 409)
  assert.equal(conflict.body.code, 'IDEMPOTENCY_CONFLICT')

  const legacyClient = await request(server, 'POST', `/api/v1/storage-accounts/${foldersAccountId}/folders`, {
    cookie: owner.cookie, csrf: owner.csrf, body: { parentPath: 'documents', name: 'nested' },
  })
  assert.equal(legacyClient.status, 200, legacyClient.text)
  assert.equal(legacyClient.body.data.folder.status, 'SUCCEEDED')
  assert.equal(legacyClient.body.data.folder.path, 'documents/nested')

  const removed = await request(server, 'DELETE', `/api/v1/storage-accounts/${foldersAccountId}/folders`, {
    cookie: owner.cookie, csrf: owner.csrf, key: 'folder-delete-e2e-1', body: { parentPath: '', name: 'documents' },
  })
  assert.equal(removed.status, 200, removed.text)
  assert.equal(removed.body.data.folder.status, 'SUCCEEDED')
  assert.equal(removed.body.data.folder.path, 'documents')
  assert.equal(removed.body.data.folder.deleted, true)

  const unknownKey = 'folder-unknown-e2e-1'
  const unknown = await request(server, 'POST', `/api/v1/storage-accounts/${unknownAccountId}/folders`, {
    cookie: owner.cookie, csrf: owner.csrf, key: unknownKey, body: { parentPath: '', name: 'unclear' },
  })
  assert.equal(unknown.status, 200, unknown.text)
  assert.equal(unknown.body.data.folder.status, 'UNKNOWN')
  assert.equal(unknown.body.data.folder.error.code, 'FOLDER_UNKNOWN')
  assert.equal(unknown.body.data.folder.path, null)
  const unknownReplay = await request(server, 'POST', `/api/v1/storage-accounts/${unknownAccountId}/folders`, {
    cookie: owner.cookie, csrf: owner.csrf, key: unknownKey, body: { parentPath: '', name: 'unclear' },
  })
  assert.equal(unknownReplay.status, 200, unknownReplay.text)
  assert.deepEqual(unknownReplay.body.data, unknown.body.data)
  const callsAfterUnknown = await readPluginCalls()
  assert.equal(callsFor(callsAfterUnknown, 'createFolder', 'fixture-folder-unknown').length, 1,
    'UNKNOWN 结果按确定性分类缓存，重放绝不自动重发写入')

  const unsafe = await request(server, 'POST', `/api/v1/storage-accounts/${foldersAccountId}/folders`, {
    cookie: owner.cookie, csrf: owner.csrf, body: { parentPath: '..', name: 'documents' },
  })
  assert.equal(unsafe.status, 400)
  assert.equal(unsafe.body.code, 'UNSAFE_PATH')

  assert.equal(commandCount(), 0, '目录直连不得产生任何 Agent 命令或伪造节点')
}, { timeout: 60_000 })

test('删除全部节点后直读概览、容量、回收站与浏览仍可用', async () => {
  server.db.prepare('DELETE FROM storage_account_nodes').run()
  server.db.prepare('DELETE FROM nodes').run()
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM nodes').get().count, 0)
  for (const route of ['workspace?includeQuota=0', 'quota', 'browse', 'recycle-bin']) {
    const response = await request(server, 'GET', `/api/v1/storage-accounts/${okAccountId}/${route}`, {
      cookie: owner.cookie,
    })
    assert.equal(response.status, 200, `${route}: ${response.text}`)
  }
  assert.equal(commandCount(), 0)
}, { timeout: 60_000 })
