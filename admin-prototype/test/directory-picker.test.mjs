import test, { after, afterEach, before, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import * as Vue from 'vue'
import { createServer } from 'vite'
import vue from '@vitejs/plugin-vue'
import { compileScript, compileTemplate, parse } from 'vue/compiler-sfc'
import {
  DIRECTORY_PICKER_BRIDGE_KEY,
  createDirectoryPickerFlow,
  directoryPickerBridgeAvailable,
  resolveDirectoryPickerBridge,
} from '../src/utils/directory-picker.ts'

/**
 * L2 内嵌目录选择器回归（平台中立公开入口）。
 *
 * 第一部分直接执行 utils/directory-picker.ts 的流程状态机：
 * 取消、桥接失败、同步/刷新失败、单飞防双击、同步发起与多次选择。
 * 第二部分经 Vite 加载真实 OverviewPage.vue，用自定义渲染器挂载真实组件，
 * 对真实模板与真实点击处理器执行端到端回归（非字符串检查）。
 */

const projectRoot = fileURLToPath(new URL('..', import.meta.url))

function deferred() {
  let resolve
  let reject
  const promise = new Promise((res, rej) => { resolve = res; reject = rej })
  return { promise, resolve, reject }
}

// ---------------------------------------------------------------------------
// 第一部分：目录选择流程状态机（纯工具，真实执行）
// ---------------------------------------------------------------------------

function bridgeScope(pickDirectory) {
  return { [DIRECTORY_PICKER_BRIDGE_KEY]: { pickDirectory } }
}

function recordHarness() {
  const order = []
  const harness = {
    order,
    pickCalls: 0,
    syncCalls: 0,
    refreshCalls: 0,
    pickOutcome: 'granted',
    pickError: null,
  }
  const flow = createDirectoryPickerFlow({
    scope: bridgeScope(() => {
      harness.pickCalls += 1
      order.push('pick')
      if (harness.pickError) return Promise.reject(harness.pickError)
      return Promise.resolve(harness.pickOutcome)
    }),
    syncDirectories: () => {
      harness.syncCalls += 1
      order.push('sync')
      return Promise.resolve({ directories: [] })
    },
    refreshWorkspace: () => {
      harness.refreshCalls += 1
      order.push('refresh')
      return Promise.resolve()
    },
  })
  harness.flow = flow
  return harness
}

test('桥接解析只接受 window.l2DirectoryPicker.pickDirectory 函数形态', () => {
  const valid = { pickDirectory: async () => 'granted' }
  assert.equal(resolveDirectoryPickerBridge({ [DIRECTORY_PICKER_BRIDGE_KEY]: valid }), valid)
  assert.equal(resolveDirectoryPickerBridge({}), null)
  assert.equal(resolveDirectoryPickerBridge({ [DIRECTORY_PICKER_BRIDGE_KEY]: null }), null)
  assert.equal(resolveDirectoryPickerBridge({ [DIRECTORY_PICKER_BRIDGE_KEY]: { pickDirectory: 'yes' } }), null)
  assert.equal(resolveDirectoryPickerBridge(null), null)
  assert.equal(resolveDirectoryPickerBridge(undefined), null)
  assert.equal(resolveDirectoryPickerBridge('window'), null)
  assert.equal(directoryPickerBridgeAvailable(bridgeScope(valid.pickDirectory)), true)
  assert.equal(directoryPickerBridgeAvailable({}), false)
})

test('缺省作用域在调用时读取全局 window，不缓存旧结果', () => {
  const previous = globalThis.window
  const pickDirectory = async () => 'cancelled'
  try {
    globalThis.window = { [DIRECTORY_PICKER_BRIDGE_KEY]: { pickDirectory } }
    assert.equal(typeof resolveDirectoryPickerBridge().pickDirectory, 'function')
    assert.equal(directoryPickerBridgeAvailable(), true)
    globalThis.window = {}
    assert.equal(directoryPickerBridgeAvailable(), false)
  } finally {
    if (previous === undefined) delete globalThis.window
    else globalThis.window = previous
  }
})

test('granted 后仅先同步目录授权再刷新工作区，顺序固定且不缓存授权数据', async () => {
  const harness = recordHarness()
  const result = await harness.flow.start()
  assert.equal(result.kind, 'granted')
  assert.deepEqual(harness.order, ['pick', 'sync', 'refresh'])
  assert.equal(harness.flow.isBusy(), false)
  // 流程对象不携带任何授权路径或目录数据
  assert.deepEqual(Object.keys(harness.flow).sort(), ['isBusy', 'start'])
})

test('用户取消保持安静：不同步、不刷新、不报错', async () => {
  const harness = recordHarness()
  harness.pickOutcome = 'cancelled'
  const result = await harness.flow.start()
  assert.deepEqual(result, { kind: 'cancelled' })
  assert.equal(harness.syncCalls, 0)
  assert.equal(harness.refreshCalls, 0)
  assert.equal(harness.flow.isBusy(), false)
})

test('桥接 reject 只给固定中文指引，不透出原始错误或路径', async () => {
  const harness = recordHarness()
  harness.pickError = new Error('host-sdk 测试宿主 /var/secret-path 原始平台错误')
  const result = await harness.flow.start()
  assert.equal(result.kind, 'failed')
  assert.equal(result.message, '目录选择未完成，请重试，或在应用设置中完成目录授权后刷新。')
  assert.doesNotMatch(result.message, /host-sdk|测试宿主|secret|原始|\/var/)
  assert.equal(harness.syncCalls, 0)
  assert.equal(harness.refreshCalls, 0)
})

test('桥接返回非法结果视为失败并给中文指引', async () => {
  for (const outcome of ['ok', '', undefined, null, 1]) {
    const harness = recordHarness()
    harness.pickOutcome = outcome
    const result = await harness.flow.start()
    assert.equal(result.kind, 'failed', `结果 ${String(outcome)} 必须判为失败`)
    assert.match(result.message, /目录选择未完成/)
    assert.equal(harness.syncCalls, 0)
  }
})

test('作用域没有桥接时返回不可用指引，不抛异常', async () => {
  const flow = createDirectoryPickerFlow({
    scope: {},
    syncDirectories: () => Promise.resolve(),
    refreshWorkspace: () => Promise.resolve(),
  })
  const result = await flow.start()
  assert.equal(result.kind, 'unavailable')
  assert.equal(result.message, '目录选择入口暂不可用，请在应用设置中完成目录授权后刷新。')
})

test('同步目录授权失败时透传服务端中文错误，且不再刷新工作区', async () => {
  const order = []
  const flow = createDirectoryPickerFlow({
    scope: bridgeScope(() => { order.push('pick'); return Promise.resolve('granted') }),
    syncDirectories: () => { order.push('sync'); return Promise.reject(new Error('网关目录授权校验失败，请稍后重试。')) },
    refreshWorkspace: () => { order.push('refresh'); return Promise.resolve() },
  })
  const result = await flow.start()
  assert.equal(result.kind, 'failed')
  assert.equal(result.message, '网关目录授权校验失败，请稍后重试。')
  assert.deepEqual(order, ['pick', 'sync'])
  assert.equal(flow.isBusy(), false)
})

test('非中文原始异常回落为固定中文指引', async () => {
  const flow = createDirectoryPickerFlow({
    scope: bridgeScope(() => Promise.resolve('granted')),
    syncDirectories: () => Promise.reject(new Error('fetch failed: ECONNRESET /tmp/raw.sock')),
    refreshWorkspace: () => Promise.resolve(),
  })
  const result = await flow.start()
  assert.equal(result.message, '同步目录授权失败，请稍后重试。')
  assert.doesNotMatch(result.message, /ECONNRESET|raw\.sock|fetch failed/)
})

test('工作区刷新失败给出指引且不污染单飞状态', async () => {
  const order = []
  let failRefresh = true
  const flow = createDirectoryPickerFlow({
    scope: bridgeScope(() => Promise.resolve('granted')),
    syncDirectories: () => { order.push('sync'); return Promise.resolve({}) },
    refreshWorkspace: () => {
      order.push('refresh')
      return failRefresh ? Promise.reject(new Error('real workspace snapshot failed')) : Promise.resolve()
    },
  })
  const result = await flow.start()
  assert.equal(result.kind, 'failed')
  assert.equal(result.message, '目录授权已更新，但刷新工作区失败，请稍后重试或点击刷新目录授权。')
  assert.equal(flow.isBusy(), false)
  // 状态未污染：紧接着可以再次发起新流程并成功
  failRefresh = false
  const second = await flow.start()
  assert.equal(second.kind, 'granted')
  assert.deepEqual(order, ['sync', 'refresh', 'sync', 'refresh'])
})

test('选择调用在 start() 调用链内同步发起，无需等待微任务', async () => {
  const pick = deferred()
  let calls = 0
  const flow = createDirectoryPickerFlow({
    scope: bridgeScope(() => { calls += 1; return pick.promise }),
    syncDirectories: () => Promise.resolve(),
    refreshWorkspace: () => Promise.resolve(),
  })
  const pending = flow.start()
  assert.equal(calls, 1, 'pickDirectory 必须在 await 之前同步调用')
  pick.resolve('cancelled')
  assert.deepEqual(await pending, { kind: 'cancelled' })
})

test('进行中重复发起被单飞忽略，结束后可再次发起', async () => {
  const harness = recordHarness()
  harness.pickOutcome = 'granted'
  const first = harness.flow.start()
  const second = harness.flow.start()
  assert.equal(harness.pickCalls, 1, '第二次发起不得再次弹出选择')
  assert.equal(harness.flow.isBusy(), true)
  assert.deepEqual(await second, { kind: 'busy' })
  assert.deepEqual(await first, { kind: 'granted' })
  assert.equal(harness.flow.isBusy(), false)
  // 支持多次选择与重复申请
  const third = await harness.flow.start()
  assert.equal(third.kind, 'granted')
  assert.equal(harness.pickCalls, 2)
  assert.equal(harness.syncCalls, 2)
  assert.equal(harness.refreshCalls, 2)
})

// ---------------------------------------------------------------------------
// 第二部分：真实 OverviewPage.vue 端到端回归
// ---------------------------------------------------------------------------

let stubDir
let realServer
let demoServer
let realPage
let demoPage
let realChildren
let demoChildren
let realStore
let realLive
let demoStore
let iconsModule
let createFakeApp
let activeApp

const CHILD_MODULES = [
  '/src/components/PageHeader.vue',
  '/src/components/MetricCard.vue',
  '/src/components/PanelCard.vue',
  '/src/components/StatusTag.vue',
  '/src/components/TrendChart.vue',
]

function writeStubs() {
  writeFileSync(join(stubDir, 'element-plus.mjs'), `
const messages = () => (globalThis.__l2PickerMessages ??= [])
function record(type, message) { messages().push({ type, message: String(message) }) }
export function ElMessage(options) {
  if (typeof options === 'string') record('info', options)
  else record(options && options.type ? options.type : 'info', options && options.message !== undefined ? options.message : '')
  return { close() {} }
}
ElMessage.success = message => record('success', message)
ElMessage.error = message => record('error', message)
ElMessage.warning = message => record('warning', message)
ElMessage.info = message => record('info', message)
export default ElMessage
`)
  writeFileSync(join(stubDir, 'vue-router.mjs'), `
export function useRouter() { return globalThis.__l2PickerRouter ?? { push() {} } }
export function useRoute() { return globalThis.__l2PickerRoute ?? { query: {}, path: '/app/overview' } }
export default { install() {} }
`)
  const icons = ['AlarmClock', 'ArrowRight', 'CircleCheck', 'Connection', 'FolderOpened', 'List', 'Plus', 'Refresh', 'Warning']
  writeFileSync(join(stubDir, 'icons.mjs'), icons.map(name => `export const ${name} = { name: '${name}', render: () => null }\n`).join(''))
}

async function createViteServer() {
  return createServer({
    root: projectRoot,
    configFile: false,
    envDir: false,
    appType: 'custom',
    logLevel: 'silent',
    optimizeDeps: { noDiscovery: true },
    plugins: [vue()],
    resolve: {
      alias: [
        { find: /^element-plus$/, replacement: join(stubDir, 'element-plus.mjs') },
        { find: /^@element-plus\/icons-vue$/, replacement: join(stubDir, 'icons.mjs') },
        { find: /^vue-router$/, replacement: join(stubDir, 'vue-router.mjs') },
      ],
    },
    server: { middlewareMode: true, hmr: false },
  })
}

/** SSR 加载真实 SFC 后，为缺少客户端 render 的组件补编译模板，保证可交互挂载。 */
async function loadSfcModule(server, moduleUrl) {
  const mod = await server.ssrLoadModule(moduleUrl)
  const component = mod.default
  if (component && typeof component.render !== 'function' && typeof component.ssrRender === 'function') {
    const filename = join(projectRoot, moduleUrl)
    const source = readFileSync(filename, 'utf8')
    const { descriptor, errors } = parse(source, { filename })
    if (errors.length || !descriptor.template) throw new Error(`SFC 解析失败：${moduleUrl}`)
    // script setup 的模板绑定必须经 $setup（setupState）访问，绑定元数据不可省略
    const script = compileScript(descriptor, { id: moduleUrl, inlineTemplate: false })
    const compiled = compileTemplate({
      source: descriptor.template.content,
      filename,
      id: moduleUrl,
      compilerOptions: { mode: 'function', bindingMetadata: script.bindings },
    })
    if (compiled.errors.length) throw new Error(`模板编译失败：${moduleUrl}`)
    component.render = new Function('Vue', compiled.code)(Vue)
  }
  return component
}

function createNodeOps() {
  let nextId = 0
  const createNode = (tag, text = null) => ({ tag, id: ++nextId, children: [], text, props: {}, parent: null })
  const detach = child => {
    if (child.parent) {
      const index = child.parent.children.indexOf(child)
      if (index >= 0) child.parent.children.splice(index, 1)
      child.parent = null
    }
  }
  return {
    createElement: tag => createNode(tag),
    createText: text => createNode('#text', String(text)),
    createComment: text => createNode('#comment', String(text)),
    setText: (node, text) => { node.text = String(text) },
    setElementText: (el, text) => { el.text = String(text); el.children = [] },
    insert: (child, parent, anchor) => {
      detach(child)
      child.parent = parent
      const index = anchor ? parent.children.indexOf(anchor) : -1
      if (index === -1) parent.children.push(child)
      else parent.children.splice(index, 0, child)
    },
    remove: child => detach(child),
    parentNode: node => node.parent,
    nextSibling: node => {
      if (!node.parent) return null
      const siblings = node.parent.children
      const index = siblings.indexOf(node)
      return index >= 0 && index + 1 < siblings.length ? siblings[index + 1] : null
    },
    patchProp: (el, key, previousValue, nextValue) => { el.props[key] = nextValue },
  }
}

const nodeOps = createNodeOps()
createFakeApp = component => Vue.createRenderer(nodeOps).createApp(component)

function globalElementStubs() {
  const h = Vue.h
  return {
    ElButton: { name: 'ElButton', setup: (props, { slots }) => () => h('button', { type: 'button' }, slots.default ? slots.default() : []) },
    ElAlert: {
      name: 'ElAlert',
      props: ['title', 'description', 'type', 'closable', 'showIcon'],
      setup: props => () => h('div', { class: 'el-alert' }, [`${props.title ?? ''}${props.description ?? ''}`]),
    },
    ElTable: { name: 'ElTable', props: ['data'], setup: (props, { slots }) => () => h('div', { class: 'el-table' }, slots.default ? slots.default() : []) },
    ElTableColumn: { name: 'ElTableColumn', setup: () => () => null },
    ElEmpty: { name: 'ElEmpty', props: ['description', 'imageSize'], setup: props => () => h('div', { class: 'el-empty' }, [props.description ?? '']) },
    ElIcon: { name: 'ElIcon', setup: (props, { slots }) => () => h('i', { class: 'el-icon' }, slots.default ? slots.default() : []) },
  }
}

function textOf(node) {
  if (!node) return ''
  if (node.tag === '#text') return String(node.text ?? '')
  if (node.tag === '#comment') return ''
  let out = node.text ? String(node.text) : ''
  for (const child of node.children) out += textOf(child)
  return out
}

function walk(node, visit) {
  visit(node)
  for (const child of [...node.children]) walk(child, visit)
}

function clickableByText(root, label) {
  const found = []
  walk(root, node => {
    if (typeof node.props.onClick === 'function' && textOf(node).includes(label)) found.push(node)
  })
  return found
}

function panelText(root) {
  const panels = []
  walk(root, node => { if (node.tag === 'section' && textOf(node).includes('本机备份设置')) panels.push(node) })
  return panels.map(panel => textOf(panel)).join('\n')
}

async function mountOverview(component, childComponents) {
  const app = createFakeApp(component)
  // SSR 编译的 setup 包装会调用 useSSRContext()；注入最小上下文供其登记模块
  app.provide(Symbol.for('v-scx'), { modules: new Set() })
  for (const [name, stub] of Object.entries(globalElementStubs())) app.component(name, stub)
  for (const [name, stub] of Object.entries(childComponents)) app.component(name, stub)
  for (const [name, stub] of Object.entries(iconsModule)) app.component(name, stub)
  const root = nodeOps.createElement('root')
  app.mount(root)
  await Vue.nextTick()
  activeApp = app
  return root
}

function click(node) {
  const result = node.props.onClick({ stopPropagation() {}, preventDefault() {} })
  return result
}

/** 等待点击处理器与其触发的界面更新全部落定。 */
async function settle(pending) {
  await pending
  await Vue.nextTick()
}

// --- 全局 mock：window / fetch / 消息 ---

let fetchCalls = []
let fetchHandler = null

const ok = data => new Response(JSON.stringify({ code: 'OK', data }), { status: 200, headers: { 'Content-Type': 'application/json' } })
const apiFailure = (status, code, message) => new Response(JSON.stringify({ code, message }), { status, headers: { 'Content-Type': 'application/json' } })

function workspacePayload(overrides = {}) {
  return {
    defaultBackupDirectory: '/L2云备份',
    gateway: null,
    profile: { name: '合成用户', email: 'synthetic@example.test', organization: '合成组织', role: 'user', scope: '本机备份' },
    nodes: [],
    accounts: [],
    tasks: [],
    runs: [],
    versions: [],
    recovery: [],
    retention: [],
    alerts: [],
    sessions: [],
    activities: [],
    channels: [],
    subscriptions: { success: false, failure: false, unknown: false, storage: false, recovery: false, quietStart: '', quietEnd: '' },
    ...overrides,
  }
}

const gatewaySnapshot = paths => ({ enabled: true, localNodeId: 'local-1', authorizedPaths: paths, storageAccountId: null })

function installWindow({ bridge } = {}) {
  const windowMock = {
    location: { origin: 'https://l2.example.test' },
    matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {} }),
    setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
    clearTimeout: timer => globalThis.clearTimeout(timer),
    dispatchEvent() {},
  }
  if (bridge) windowMock[DIRECTORY_PICKER_BRIDGE_KEY] = bridge
  globalThis.window = windowMock
  return windowMock
}

function seedGateway(store, paths, enabled = true) {
  store.gateway = enabled ? gatewaySnapshot(paths) : null
}

before(async () => {
  stubDir = mkdtempSync(join(tmpdir(), 'l2-picker-stubs-'))
  writeStubs()
  iconsModule = await import(pathToFileURL(join(stubDir, 'icons.mjs')).href)

  process.env.VITE_APP_MODE = 'real'
  realServer = await createViteServer()
  realPage = await loadSfcModule(realServer, '/src/views/workspace/OverviewPage.vue')
  realChildren = {}
  for (const moduleUrl of CHILD_MODULES) {
    realChildren[moduleUrl.split('/').pop().replace('.vue', '')] = await loadSfcModule(realServer, moduleUrl)
  }
  const storeModule = await realServer.ssrLoadModule('/src/stores/workspace.ts')
  realStore = storeModule.workspaceState
  realLive = await realServer.ssrLoadModule('/src/stores/live.ts')

  process.env.VITE_APP_MODE = 'demo'
  demoServer = await createViteServer()
  demoPage = await loadSfcModule(demoServer, '/src/views/workspace/OverviewPage.vue')
  demoChildren = {}
  for (const moduleUrl of CHILD_MODULES) {
    demoChildren[moduleUrl.split('/').pop().replace('.vue', '')] = await loadSfcModule(demoServer, moduleUrl)
  }
  demoStore = (await demoServer.ssrLoadModule('/src/stores/workspace.ts')).workspaceState
})

beforeEach(() => {
  globalThis.__l2PickerMessages = []
  globalThis.__l2PickerRouter = { push() {} }
  fetchCalls = []
  fetchHandler = null
  globalThis.fetch = async (url, init = {}) => {
    const call = { url: String(url), method: String(init.method ?? 'GET'), body: init.body ?? null }
    fetchCalls.push(call)
    if (!fetchHandler) throw new Error(`未预期的网络请求：${call.url}`)
    return fetchHandler(call, fetchCalls)
  }
  installWindow({})
  realLive.resetWorkspaceState()
  demoStore.gateway = null
})

afterEach(() => {
  if (activeApp) {
    activeApp.unmount()
    activeApp = null
  }
})

after(async () => {
  if (realServer) await realServer.close()
  if (demoServer) await demoServer.close()
  if (stubDir) rmSync(stubDir, { recursive: true, force: true })
})

// --- 真实页面回归用例 ---

test('真实网关空态：有桥接时同时提供“选择授权目录”与“刷新目录授权”，指引不含平台名', async () => {
  seedGateway(realStore, [])
  installWindow({ bridge: { pickDirectory: () => Promise.resolve('cancelled') } })
  const root = await mountOverview(realPage, realChildren)
  const pickButtons = clickableByText(root, '选择授权目录')
  const refreshButtons = clickableByText(root, '刷新目录授权')
  assert.equal(pickButtons.length, 1, '空态必须提供统一的“选择授权目录”入口')
  assert.equal(refreshButtons.length, 1, '原有“刷新目录授权”必须保留')
  const text = panelText(root)
  assert.match(text, /还没有已授权的目录/)
  assert.match(text, /选择授权目录/)
  assert.match(text, /请点击“选择授权目录”选择要保护的目录；也可以先在应用设置中完成授权，再点击刷新目录授权。系统会按当前用户身份校验目录权限，不会展示其他用户的目录。/)
  assert.doesNotMatch(text, /测试宿主|套接字|SDK/i)
})

test('无桥接时不出现选择入口，仅保留可手动刷新与中立指引', async () => {
  seedGateway(realStore, [])
  installWindow({})
  const root = await mountOverview(realPage, realChildren)
  assert.equal(clickableByText(root, '选择授权目录').length, 0, '无桥接时不得渲染选择入口')
  assert.equal(clickableByText(root, '刷新目录授权').length, 1)
  const text = panelText(root)
  assert.match(text, /应用设置/)
  assert.doesNotMatch(text, /选择授权目录/)
  assert.match(text, /请在应用设置中为本应用添加要保护的目录，然后点击刷新目录授权。系统会按当前用户身份校验目录权限，不会展示其他用户的目录。/)
  assert.doesNotMatch(text, /测试宿主|套接字|SDK/i)
})

test('已授权态同样提供统一文本的“选择授权目录”和原刷新入口', async () => {
  seedGateway(realStore, ['/backup/合成目录一'])
  installWindow({ bridge: { pickDirectory: () => Promise.resolve('cancelled') } })
  const root = await mountOverview(realPage, realChildren)
  const pickButtons = clickableByText(root, '选择授权目录')
  const refreshButtons = clickableByText(root, '刷新目录授权')
  assert.equal(pickButtons.length, 1, '已授权态必须继续提供“选择授权目录”（支持追加授权）')
  assert.equal(refreshButtons.length, 1)
  const text = panelText(root)
  assert.match(text, /已授权 1 个目录/)
  assert.match(text, /设置备份策略/)
})

test('点击“选择授权目录”同步发起桥接，成功后仅 POST 授权同步再刷新，以服务器为准', async () => {
  seedGateway(realStore, [])
  const pick = deferred()
  installWindow({ bridge: { pickDirectory: () => { pick.sync = true; return pick.promise } } })
  const root = await mountOverview(realPage, realChildren)
  const button = clickableByText(root, '选择授权目录')[0]
  let serverPaths = ['/backup/合成目录一', '/backup/合成目录二']
  fetchHandler = call => {
    if (call.url === '/api/v1/gateway/directories') return ok({ directories: serverPaths, revoked: 0 })
    if (call.url === '/api/v1/workspace') return ok(workspacePayload({ gateway: gatewaySnapshot(serverPaths) }))
    throw new Error(`意外的请求：${call.url}`)
  }
  const pending = click(button)
  assert.equal(pick.sync, true, '桥接必须在用户手势调用链内同步发起')
  await Vue.nextTick()
  assert.equal(button.props.loading, true, '进行中按钮处于加载态，防双击')
  pick.resolve('granted')
  await pending
  await Vue.nextTick()
  assert.deepEqual(fetchCalls.map(call => `${call.method} ${call.url}`), [
    'POST /api/v1/gateway/directories',
    'GET /api/v1/workspace',
  ], '成功后仅依次执行授权同步与工作区刷新')
  const post = fetchCalls[0]
  assert.deepEqual(JSON.parse(post.body), {}, '不得把客户端路径注入授权请求')
  assert.deepEqual(realStore.gateway.authorizedPaths, serverPaths, '授权目录以服务器快照为准')
  assert.match(panelText(root), /已授权 2 个目录/)
  assert.deepEqual(globalThis.__l2PickerMessages, [{ type: 'success', message: '已更新目录授权，以服务器最新授权为准' }])
  // 空态分支已切换为已授权分支，取当前按钮确认加载态复位、无状态污染
  assert.equal(clickableByText(root, '选择授权目录')[0].props.loading, false, '结束后加载态复位，无状态污染')
})

test('用户在系统选择器中取消：不发起任何请求、不报错、可再次发起', async () => {
  seedGateway(realStore, [])
  let pickCalls = 0
  installWindow({ bridge: { pickDirectory: () => { pickCalls += 1; return Promise.resolve(pickCalls === 1 ? 'cancelled' : 'granted') } } })
  const root = await mountOverview(realPage, realChildren)
  fetchHandler = () => { throw new Error('取消流程不得发起网络请求') }
  const button = clickableByText(root, '选择授权目录')[0]
  await settle(click(button))
  assert.equal(pickCalls, 1)
  assert.deepEqual(fetchCalls, [])
  assert.deepEqual(globalThis.__l2PickerMessages, [], '取消不报错也不提示')
  assert.equal(button.props.loading, false)
  // 取消后可再次发起：第二次授权成功
  fetchHandler = call => {
    if (call.url === '/api/v1/gateway/directories') return ok({ directories: [] })
    if (call.url === '/api/v1/workspace') return ok(workspacePayload({ gateway: gatewaySnapshot(['/backup/合成目录一']) }))
    throw new Error(`意外的请求：${call.url}`)
  }
  await settle(click(button))
  assert.equal(pickCalls, 2)
  assert.deepEqual(realStore.gateway.authorizedPaths, ['/backup/合成目录一'])
})

test('桥接失败：只给固定中文指引，不透出原始错误或路径，未发起网络请求', async () => {
  seedGateway(realStore, [])
  installWindow({ bridge: { pickDirectory: () => Promise.reject(new Error('原始平台异常 /var/secret 测试宿主')) } })
  const root = await mountOverview(realPage, realChildren)
  const button = clickableByText(root, '选择授权目录')[0]
  await click(button)
  assert.deepEqual(fetchCalls, [])
  assert.equal(globalThis.__l2PickerMessages.length, 1)
  const message = globalThis.__l2PickerMessages[0]
  assert.equal(message.type, 'error')
  assert.equal(message.message, '目录选择未完成，请重试，或在应用设置中完成目录授权后刷新。')
  assert.doesNotMatch(message.message, /原始|secret|测试宿主|\/var/)
  assert.equal(button.props.loading, false)
})

test('双击防抖：快速连点只发起一次选择与一次同步', async () => {
  seedGateway(realStore, [])
  const pick = deferred()
  let pickCalls = 0
  installWindow({ bridge: { pickDirectory: () => { pickCalls += 1; return pick.promise } } })
  const root = await mountOverview(realPage, realChildren)
  fetchHandler = call => {
    if (call.url === '/api/v1/gateway/directories') return ok({ directories: [] })
    if (call.url === '/api/v1/workspace') return ok(workspacePayload({ gateway: gatewaySnapshot(['/backup/合成目录一']) }))
    throw new Error(`意外的请求：${call.url}`)
  }
  const button = clickableByText(root, '选择授权目录')[0]
  const first = click(button)
  const second = click(button)
  pick.resolve('granted')
  await first
  await second
  await Vue.nextTick()
  assert.equal(pickCalls, 1, '第二次点击被忽略，不再次弹出选择')
  assert.equal(fetchCalls.filter(call => call.url === '/api/v1/gateway/directories').length, 1)
  assert.equal(fetchCalls.filter(call => call.url === '/api/v1/workspace').length, 1)
  assert.deepEqual(realStore.gateway.authorizedPaths, ['/backup/合成目录一'])
})

test('原“刷新目录授权”入口保持独立可用', async () => {
  seedGateway(realStore, [])
  installWindow({ bridge: { pickDirectory: () => Promise.resolve('cancelled') } })
  const root = await mountOverview(realPage, realChildren)
  fetchHandler = call => {
    if (call.url === '/api/v1/gateway/directories') return ok({ directories: ['/backup/合成目录一'] })
    if (call.url === '/api/v1/workspace') return ok(workspacePayload({ gateway: gatewaySnapshot(['/backup/合成目录一']) }))
    throw new Error(`意外的请求：${call.url}`)
  }
  const refresh = clickableByText(root, '刷新目录授权')[0]
  await settle(click(refresh))
  assert.deepEqual(fetchCalls.map(call => call.url), ['/api/v1/gateway/directories', '/api/v1/workspace'])
  assert.match(panelText(root), /已授权 1 个目录/)
  assert.deepEqual(globalThis.__l2PickerMessages.map(item => item.message), ['已刷新目录授权'])
})

test('授权同步失败：透出服务端中文错误，不刷新工作区，面板保持原状且可重试', async () => {
  seedGateway(realStore, ['/backup/原目录'])
  installWindow({ bridge: { pickDirectory: () => Promise.resolve('granted') } })
  const root = await mountOverview(realPage, realChildren)
  let failures = 0
  fetchHandler = call => {
    if (call.url === '/api/v1/gateway/directories') {
      failures += 1
      return failures === 1 ? apiFailure(403, 'GATEWAY_IDENTITY_REQUIRED', '当前请求没有网关身份') : ok({ directories: [] })
    }
    if (call.url === '/api/v1/workspace') return ok(workspacePayload({ gateway: gatewaySnapshot(['/backup/合成目录二']) }))
    throw new Error(`意外的请求：${call.url}`)
  }
  const button = clickableByText(root, '选择授权目录')[0]
  await settle(click(button))
  assert.equal(fetchCalls.filter(call => call.url === '/api/v1/workspace').length, 0, '同步失败不得继续刷新')
  assert.deepEqual(globalThis.__l2PickerMessages, [{ type: 'error', message: '当前请求没有网关身份' }])
  assert.deepEqual(realStore.gateway.authorizedPaths, ['/backup/原目录'], '界面授权状态未被客户端数据污染')
  // 失败后可立即重试并成功
  await settle(click(button))
  assert.deepEqual(realStore.gateway.authorizedPaths, ['/backup/合成目录二'])
  assert.equal(button.props.loading, false)
})

test('工作区刷新失败：给出中文指引且释放按钮，随后可再次选择', async () => {
  seedGateway(realStore, [])
  let workspaceFails = true
  installWindow({ bridge: { pickDirectory: () => Promise.resolve('granted') } })
  const root = await mountOverview(realPage, realChildren)
  fetchHandler = call => {
    if (call.url === '/api/v1/gateway/directories') return ok({ directories: [] })
    if (call.url === '/api/v1/workspace') {
      if (workspaceFails) return apiFailure(500, 'WORKSPACE_SNAPSHOT_FAILED', '工作区快照生成失败，请稍后重试。')
      return ok(workspacePayload({ gateway: gatewaySnapshot(['/backup/合成目录一']) }))
    }
    throw new Error(`意外的请求：${call.url}`)
  }
  const button = clickableByText(root, '选择授权目录')[0]
  await settle(click(button))
  assert.deepEqual(globalThis.__l2PickerMessages, [{ type: 'error', message: '工作区快照生成失败，请稍后重试。' }])
  assert.equal(button.props.loading, false)
  workspaceFails = false
  await settle(click(button))
  assert.deepEqual(realStore.gateway.authorizedPaths, ['/backup/合成目录一'])
  assert.match(panelText(root), /已授权 1 个目录/)
})

test('多次选择与撤权：授权结果始终跟随服务器最新快照，不保留旧数据', async () => {
  seedGateway(realStore, [])
  installWindow({ bridge: { pickDirectory: () => Promise.resolve('granted') } })
  const root = await mountOverview(realPage, realChildren)
  const snapshots = [
    ['/backup/合成目录一'],
    [],
    ['/backup/合成目录三'],
  ]
  let index = 0
  fetchHandler = call => {
    if (call.url === '/api/v1/gateway/directories') return ok({ directories: snapshots[Math.min(index, snapshots.length - 1)] })
    if (call.url === '/api/v1/workspace') return ok(workspacePayload({ gateway: gatewaySnapshot(snapshots[Math.min(index, snapshots.length - 1)]) }))
    throw new Error(`意外的请求：${call.url}`)
  }
  const button = clickableByText(root, '选择授权目录')[0]
  await settle(click(button))
  assert.deepEqual(realStore.gateway.authorizedPaths, ['/backup/合成目录一'])
  assert.match(panelText(root), /已授权 1 个目录/)
  index = 1
  await settle(click(button))
  assert.deepEqual(realStore.gateway.authorizedPaths, [], '撤权后不得保留旧授权数据')
  assert.match(panelText(root), /还没有已授权的目录/, '空结果回到空态引导')
  index = 2
  await click(button)
  assert.deepEqual(realStore.gateway.authorizedPaths, ['/backup/合成目录三'])
  // 账号切换（登录/登出会重置工作区状态）后不残留旧目录
  realLive.resetWorkspaceState()
  await Vue.nextTick()
  assert.equal(realStore.gateway, null)
  assert.equal(panelText(root), '', '网关面板随账号切换关闭')
})

test('独立部署（真实模式但无网关授权）不渲染本机备份设置面板', async () => {
  realStore.gateway = null
  installWindow({ bridge: { pickDirectory: () => Promise.resolve('granted') } })
  const root = await mountOverview(realPage, realChildren)
  assert.equal(panelText(root), '')
  assert.equal(clickableByText(root, '刷新目录授权').length, 0)
})

test('演示模式不受影响：即使存在桥接也不出现本机备份设置面板', async () => {
  demoStore.gateway = gatewaySnapshot(['/backup/合成目录一'])
  installWindow({ bridge: { pickDirectory: () => Promise.resolve('granted') } })
  const root = await mountOverview(demoPage, demoChildren)
  assert.equal(panelText(root), '', '演示模式不渲染网关面板')
  assert.equal(clickableByText(root, '选择授权目录').length, 0)
  assert.equal(clickableByText(root, '刷新目录授权').length, 0)
})
