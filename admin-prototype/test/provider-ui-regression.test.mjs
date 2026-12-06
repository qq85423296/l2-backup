import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { join } from 'node:path'

const root = fileURLToPath(new URL('../src', import.meta.url))

/**
 * 通用能力元数据回归：界面行为必须经 provider-catalog 依据类型元数据
 * （authMode / capabilities / authSchema）解析，不得以 Provider id 字面量分支。
 * 本文件不枚举、也不识别任何具体存储供应商；唯一允许出现在分支中的
 * id 字面量是公开核心自带的内置本地/NAS 驱动。
 */
const BUILT_IN_LOCAL_DRIVER = 'local-fs'
/** typeof 类型守卫会命中同样的比较语法，属于类型检查而非 id 分支。 */
const TYPEOF_TYPE_NAMES = new Set(['string', 'number', 'boolean', 'object', 'undefined', 'function', 'symbol', 'bigint'])

function listFiles(dir) {
  const entries = []
  for (const name of readdirSync(dir)) {
    const full = join(dir, name)
    if (statSync(full).isDirectory()) entries.push(...listFiles(full))
    else if (/\.(vue|ts|mjs|html)$/.test(name)) entries.push(full)
  }
  return entries
}

/** 以 Provider id 字面量做行为分支的模式（组件与用户端视图禁止）。 */
const PROVIDER_ID_BRANCH = /(?:provider|driver)\s*(?:===|!==)\s*['"`]([a-z][a-z0-9-]*)['"`]/g

function providerIdBranches(files) {
  const offenders = []
  for (const file of files) {
    const content = readFileSync(file, 'utf8')
    const pattern = new RegExp(PROVIDER_ID_BRANCH.source, 'g')
    let match
    while ((match = pattern.exec(content)) !== null) {
      const id = match[1]
      if (id !== BUILT_IN_LOCAL_DRIVER && !TYPEOF_TYPE_NAMES.has(id)) offenders.push({ file, id })
    }
  }
  return offenders
}

test('workspace components and views never branch on provider ids', () => {
  const files = [...listFiles(join(root, 'components')), ...listFiles(join(root, 'views/workspace'))]
  const offenders = providerIdBranches(files)
  assert.deepEqual(offenders, [], `界面行为必须经 provider-catalog 元数据解析，不得以 Provider id 字面量分支：${JSON.stringify(offenders)}`)
})

test('storage page renders provider type names from account metadata only', () => {
  const page = readFileSync(join(root, 'views/workspace/StoragePage.vue'), 'utf8')
  // 类型列使用账号 DTO 内嵌名称或目录快照元数据，前端不维护 id→名称映射表。
  assert.match(page, /providerTypeLabel\(row\)/)
  assert.match(page, /resolveAccountProviderUi/)
  assert.doesNotMatch(page, /OFFICIAL_DIRECT_PROVIDERS/)
})

test('storage account creation defaults derive from authSchema metadata', () => {
  const dialog = readFileSync(join(root, 'components/StorageAccountCreateDialog.vue'), 'utf8')
  // 默认 config 来自 authSchema properties.default；打开对话框不预选任何特定类型。
  assert.match(dialog, /buildDefaultAccountConfig\(provider\.authSchema\)/)
  assert.doesNotMatch(dialog, /selectedProviderId\.value\s*=\s*['"][a-z0-9-]+['"]/)
})

test('enabled providers stay selectable without runtime-auth or capability gating (旧实现反例)', () => {
  // 用户规则"只要启动都是开放的，用户都可以使用"：选择门仅剩管理员未
  // 启用。对话框不得再以运行时授权/授权模块/不支持创建禁选或误导文案。
  const dialog = readFileSync(join(root, 'components/StorageAccountCreateDialog.vue'), 'utf8')
  assert.doesNotMatch(dialog, /运行时未授权/)
  assert.doesNotMatch(dialog, /待联调/)
  assert.doesNotMatch(dialog, /runtimeAuthorized=true 时可选/)
  assert.doesNotMatch(dialog, /运行时已授权的 Provider/)
  assert.doesNotMatch(dialog, /不支持创建/)
  const providerTypes = readFileSync(join(root, 'types/provider.ts'), 'utf8')
  // providerUnavailableReason 不得引用运行时授权或任何能力声明做选择门；
  // 唯一分支是管理员启用开关。本组对 0.2.21 旧实现失败（accountCreation 反例）。
  assert.doesNotMatch(providerTypes, /runtimeAuthorized === false/)
  assert.doesNotMatch(providerTypes, /directAuthorization === false/)
  assert.doesNotMatch(providerTypes, /accountCreation === false/)
  assert.doesNotMatch(providerTypes, /不支持创建存储空间/)
  assert.match(providerTypes, /if \(!enabled\)/)
})

test('browser drawer download entry is capability-driven', () => {
  const drawerPath = join(root, 'components/StorageBrowserDrawer.vue')
  const drawer = readFileSync(drawerPath, 'utf8')
  assert.match(drawer, /nodeStagingDownload/)
  const offenders = providerIdBranches([drawerPath])
  assert.deepEqual(offenders, [])
})

test('task wizard behavior comes from provider metadata', () => {
  const wizardPath = join(root, 'components/TaskWizard.vue')
  const wizard = readFileSync(wizardPath, 'utf8')
  assert.match(wizard, /resolveAccountProviderUi/)
  assert.match(wizard, /encryptionPolicy/)
  assert.match(wizard, /manualTestTasks|serverManagedTarget/)
  const offenders = providerIdBranches([wizardPath])
  assert.deepEqual(offenders, [])
})

test('backup browsing availability is capability-driven', () => {
  const dialogPath = join(root, 'components/BackupBrowserDialog.vue')
  const dialog = readFileSync(dialogPath, 'utf8')
  assert.match(dialog, /resolveAccountProviderUi/)
  assert.match(dialog, /backupBrowse/)
  const offenders = providerIdBranches([dialogPath])
  assert.deepEqual(offenders, [])
})
