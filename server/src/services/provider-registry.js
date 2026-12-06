import { ApiError } from '../lib/errors.js'
import { nowIso, transaction } from '../db.js'
import { audit, requireAdmin } from '../policy.js'
import { directAuthorizationProviders, hasDirectAuthorization } from '../../../agent/src/plugins/registry.js'

export const FIXED_BACKUP_DIRECTORY = '/L2云备份'
export const LEGACY_FIXED_BACKUP_DIRECTORY = '/统一备份中心'
const EDITABLE_FIELDS = new Set(['enabled', 'description', 'invalidateExisting'])
const LEGACY_DESCRIPTIONS = new Set([
  '已验证的本地文件系统 Provider；管理开关不代表生产覆盖或远端物理删除能力。',
  '仅可管理 UI 可见性；真实授权、上传、回读、配额与成本仍等待真实 P0 证据。',
])

// Authorization is a capability of an installed, verified plugin, never an ID allowlist.
export function isOfficialDirectProvider(id) {
  return externalProviders.get(id)?.capabilities?.accountAuth === true
    || externalProviders.get(id)?.capabilities?.directAuthorization === true
}

export function officialDirectProviderName(id) {
  return externalProviders.get(id)?.name || id
}

// createControlPlane replaces this snapshot only after the signed installer has
// verified every enabled payload. Database rows alone can never add a provider.
let externalProviders = new Map()
export function configureExternalProviderDefinitions(definitions = []) {
  if (!Array.isArray(definitions)) throw new TypeError('external provider definitions must be an array')
  const next = new Map()
  for (const definition of definitions) {
    if (!definition || typeof definition !== 'object' || Array.isArray(definition)
      || !/^[a-z][a-z0-9-]{0,63}$/.test(definition.id || '') || next.has(definition.id)
      || definition.id === 'local-fs') {
      throw new TypeError('invalid or unauthorized external provider definition')
    }
    next.set(definition.id, Object.freeze({
      ...definition,
      driver: definition.id,
      // External definitions originate from a fully verified installed package.
      // Their disk pointer supplies the initial management state; an existing DB
      // configuration remains authoritative after the first seed.
      enabled: definition.enabled === false ? 0 : 1,
      runtimeEnabled: definition.runtimeEnabled ?? definition.enabled ?? true,
      authSchema: definition.authSchema || { type: 'object', properties: {}, additionalProperties: false },
      capabilities: definition.capabilities || {},
    }))
  }
  externalProviders = next
}

function pluginProviders() {
  const providers = new Map()
  for (const [id, definition] of externalProviders) providers.set(id, definition)
  return providers
}

const BUILT_IN_PROVIDERS = Object.freeze({
  'local-fs': {
    id: 'local-fs',
    driver: 'local-fs',
    name: '本地 / NAS 文件系统',
    description: '本地或 NAS 文件系统直接备份；不支持生产覆盖，版本删除由 Agent 删除描述符并尝试回收不可达对象。',
    authMode: 'local-path',
    authSchema: {
      type: 'object',
      properties: {
        root: { type: 'string', minLength: 1, description: '由存储账号流程校验的 POSIX 绝对路径' },
      },
      required: ['root'],
      additionalProperties: false,
    },
    capabilities: {
      productionWrite: true,
      productionOverwrite: false,
      physicalDelete: true,
      accountCreation: true,
      accountBrowse: true,
      recoveryDownload: true,
      cloudProvider: false,
    },
    enabled: 1,
  },

})

function builtIn(driver) {
  const definition = externalProviders.get(driver) || BUILT_IN_PROVIDERS[driver]
  if (!definition) {
    throw new ApiError(500, 'UNKNOWN_PROVIDER_DRIVER', 'Provider 定义使用了未注册的 driver')
  }
  return definition
}

function objectFromJson(value, fallback) {
  try {
    const parsed = JSON.parse(value)
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : fallback
  } catch {
    return fallback
  }
}

function providerDto(row, stats = {}) {
  const definition = builtIn(row.driver)
  const authSchema = definition.authSchema
  const storedCapabilities = objectFromJson(row.capabilities_json, {})
  const officialDirect = isOfficialDirectProvider(row.driver)
  const directRuntimeAvailable = officialDirect && row.runtime_enabled !== false && hasDirectAuthorization(row.driver)
    && directAuthorizationProviders().includes(row.driver)
  // Built-in capabilities describe the implemented driver contract. Legacy rows
  // may contain stale feature flags; they cannot downgrade or upgrade the code.
  const capabilities = {
    ...definition.capabilities,
    ...(officialDirect ? {
      runtimeAvailable: directRuntimeAvailable,
      directAuthorization: directRuntimeAvailable,
    } : {}),
  }
  const runtimeEnabled = row.runtime_enabled ?? definition.runtimeEnabled ?? true

  return {
    id: row.id,
    driver: row.driver,
    name: row.name,
    description: row.description,
    authSchema,
    authMode: definition.authMode,
    capabilities,
    enabled: Boolean(row.enabled),
    invalidateExisting: Boolean(row.invalidate_existing),
    runtimeEnabled: Boolean(runtimeEnabled),
    accountsUsingCount: Number(stats.accounts || 0),
    tasksUsingCount: Number(stats.tasks || 0),
    status: officialDirect
      ? (!row.enabled ? 'disabled' : directRuntimeAvailable ? 'READY' : 'UNVERIFIED')
      : (row.enabled ? 'enabled' : 'disabled'),
    cloud: definition.capabilities.cloudProvider === true,
  }
}

function officialDirectRow(definition, configuration) {
  return {
    id: definition.id,
    driver: definition.driver,
    name: definition.name,
    description: configuration?.description ?? definition.description,
    auth_schema_json: JSON.stringify(definition.authSchema),
    capabilities_json: JSON.stringify(definition.capabilities),
    enabled: configuration?.enabled ?? definition.enabled,
    invalidate_existing: configuration?.invalidate_existing ?? 0,
    runtime_enabled: definition.runtimeEnabled ?? definition.enabled ?? true,
    created_at: configuration?.created_at,
    updated_at: configuration?.updated_at,
  }
}

export function ensureProviderRegistrySchema(db) {
  // Keep the legacy table and its CHECK constraint unchanged. Run/version
  // execution evidence remains limited to established drivers; official-direct
  // account rows are enabled by their own storage_accounts migration.
  db.exec(`
    CREATE TABLE IF NOT EXISTS provider_definitions (
      id TEXT PRIMARY KEY,
      driver TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      auth_schema_json TEXT NOT NULL,
      capabilities_json TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
      invalidate_existing INTEGER NOT NULL DEFAULT 0 CHECK(invalidate_existing IN (0,1)),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS provider_plugin_configs (
      id TEXT PRIMARY KEY,
      description TEXT NOT NULL DEFAULT '',
      enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
      invalidate_existing INTEGER NOT NULL DEFAULT 0 CHECK(invalidate_existing IN (0,1)),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
  `)

  const timestamp = nowIso()
  const insert = db.prepare(`INSERT INTO provider_definitions(
      id,driver,name,description,auth_schema_json,capabilities_json,enabled,created_at,updated_at
    ) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
      name=excluded.name,auth_schema_json=excluded.auth_schema_json,capabilities_json=excluded.capabilities_json`)
  for (const definition of Object.values(BUILT_IN_PROVIDERS)) {
    insert.run(definition.id, definition.driver, definition.name, definition.description,
      JSON.stringify(definition.authSchema), JSON.stringify(definition.capabilities),
      definition.enabled, timestamp, timestamp)
  }
  // Preserve dormant plugin management state without executing historical definitions.
  db.exec(`INSERT INTO provider_plugin_configs(id,description,enabled,invalidate_existing,created_at,updated_at)
    SELECT id,description,enabled,invalidate_existing,created_at,updated_at FROM provider_definitions
    WHERE driver <> 'local-fs' ON CONFLICT(id) DO NOTHING`)

  const insertPlugin = db.prepare(`INSERT INTO provider_plugin_configs(
      id,description,enabled,created_at,updated_at
    ) VALUES(?,?,?,?,?) ON CONFLICT(id) DO NOTHING`)
  for (const [id, definition] of pluginProviders()) {
    insertPlugin.run(id, definition.description, definition.enabled ? 1 : 0, timestamp, timestamp)
  }
}

function catalogRows(db) {
  const legacyRows = db.prepare(`SELECT * FROM provider_definitions
    ORDER BY CASE WHEN driver='local-fs' THEN 0 ELSE 1 END,id`).all()
    .filter(row => Object.hasOwn(BUILT_IN_PROVIDERS, row.driver) || externalProviders.has(row.driver))
    .map(row => externalProviders.has(row.driver)
      ? { ...row, runtime_enabled: externalProviders.get(row.driver).runtimeEnabled }
      : row)
  const legacyIds = new Set(legacyRows.map(row => row.id))
  const configurations = new Map(db.prepare('SELECT * FROM provider_plugin_configs').all()
    .map(configuration => [configuration.id, configuration]))
  const pluginRows = [...pluginProviders().values()]
    .filter(definition => !legacyIds.has(definition.id))
    .map(definition => officialDirectRow(definition, configurations.get(definition.id)))
  return [...legacyRows, ...pluginRows]
}

function usageStats(db) {
  const accounts = new Map(db.prepare(`SELECT provider,COUNT(*) AS count FROM storage_accounts
    WHERE deleted_at IS NULL GROUP BY provider`).all().map(row => [row.provider, row.count]))
  const tasks = new Map(db.prepare(`SELECT a.provider,COUNT(*) AS count FROM backup_tasks t
    JOIN storage_accounts a ON a.id=t.target_account_id
    WHERE t.deleted_at IS NULL GROUP BY a.provider`).all().map(row => [row.provider, row.count]))
  return { accounts, tasks }
}

function dtoForRow(db, row, stats = null) {
  const usage = stats || usageStats(db)
  return providerDto(row, {
    accounts: usage.accounts.get(row.driver) || 0,
    tasks: usage.tasks.get(row.driver) || 0,
  })
}

export function getProviderDefinition(db, id) {
  ensureProviderRegistrySchema(db)
  const row = catalogRows(db).find(candidate => candidate.id === id || candidate.driver === id)
  if (!row) throw new ApiError(404, 'PROVIDER_NOT_FOUND', 'Provider 定义不存在')
  return dtoForRow(db, row)
}

export function listProviderDefinitions(db, { admin = false, catalog = false } = {}) {
  ensureProviderRegistrySchema(db)
  const includeUnavailable = admin === true || catalog === true
  const rows = catalogRows(db).filter(row => includeUnavailable || row.enabled)
  const stats = usageStats(db)
  return { items: rows.map(row => dtoForRow(db, row, stats)), nextCursor: null, hasMore: false }
}

export function assertProviderEnabled(db, providerId) {
  ensureProviderRegistrySchema(db)
  let provider = db.prepare('SELECT driver,enabled FROM provider_definitions WHERE driver=? OR id=?')
    .get(providerId, providerId)
  if (!provider && pluginProviders().has(providerId)) {
    const configured = db.prepare('SELECT enabled FROM provider_plugin_configs WHERE id=?').get(providerId)
    provider = { driver: providerId, enabled: configured?.enabled ?? 0 }
  }
  if (!Object.hasOwn(BUILT_IN_PROVIDERS, providerId) && !externalProviders.has(providerId)) {
    throw new ApiError(409, 'PLUGIN_NOT_READY', '存储插件尚未安装或加载，原有账号与凭据已保留')
  }
  if (!provider) throw new ApiError(400, 'PROVIDER_INVALID', '不支持的存储类型')
  if (!provider.enabled) throw new ApiError(409, 'PROVIDER_DISABLED', '该存储类型已被管理员停用')
  if (externalProviders.get(provider.driver)?.runtimeEnabled === false) {
    throw new ApiError(409, 'PLUGIN_NOT_READY', '该存储插件当前不可加载，请重新启用或重新加载')
  }
  return provider.driver
}

function validateUpdate(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new ApiError(400, 'PROVIDER_UPDATE_INVALID', 'Provider 更新请求必须是 JSON 对象')
  }
  if (Object.hasOwn(body, 'driver') && !Object.hasOwn(BUILT_IN_PROVIDERS, body.driver)
    && !pluginProviders().has(body.driver)) {
    throw new ApiError(400, 'UNKNOWN_PROVIDER_DRIVER', '不支持该 Provider driver')
  }
  const forbidden = Object.keys(body).find(key => !EDITABLE_FIELDS.has(key))
  if (forbidden) {
    throw new ApiError(400, 'PROVIDER_FIELD_NOT_EDITABLE', `只允许修改 enabled、invalidateExisting 和 description，收到字段 ${forbidden}`)
  }
  if (body.enabled !== undefined && typeof body.enabled !== 'boolean') {
    throw new ApiError(400, 'PROVIDER_ENABLED_INVALID', 'enabled 必须是布尔值')
  }
  if (body.description !== undefined && (typeof body.description !== 'string' || body.description.length > 1000)) {
    throw new ApiError(400, 'PROVIDER_DESCRIPTION_INVALID', 'description 必须是最长 1000 字符的字符串')
  }
  if (body.invalidateExisting !== undefined && typeof body.invalidateExisting !== 'boolean') {
    throw new ApiError(400, 'PROVIDER_INVALIDATE_INVALID', 'invalidateExisting 必须是布尔值')
  }
  if (body.enabled === true && body.invalidateExisting === true) {
    throw new ApiError(400, 'PROVIDER_INVALIDATE_INVALID', '重新启用存储类型时不能同时使已有账号失效')
  }
}

export function applyProviderAccountState(db, providerId, { enabled, invalidateExisting }, timestamp = nowIso()) {
  if (invalidateExisting && !enabled) {
    return db.prepare(`UPDATE storage_accounts SET provider_disabled_at=COALESCE(provider_disabled_at,?),updated_at=?
      WHERE provider=? AND deleted_at IS NULL`).run(timestamp, timestamp, providerId).changes
  }
  // Enabling again, or explicitly changing to “only forbid new accounts”, lifts
  // only the provider-owned marker. Credentials and manual task pause remain.
  return db.prepare(`UPDATE storage_accounts SET provider_disabled_at=NULL,updated_at=?
    WHERE provider=? AND provider_disabled_at IS NOT NULL`).run(timestamp, providerId).changes
}

export function providerImpact(db, providerId, invalidateExisting = false) {
  const stats = usageStats(db)
  return {
    accounts: stats.accounts.get(providerId) || 0,
    tasks: stats.tasks.get(providerId) || 0,
    invalidateExisting: Boolean(invalidateExisting),
  }
}

export function updateProviderDefinition(db, auth, id, body, requestId, config = null) {
  ensureProviderRegistrySchema(db)
  requireAdmin(auth)
  validateUpdate(body)

  const stored = db.prepare('SELECT * FROM provider_definitions WHERE id=?').get(id)
  const pluginDefinition = pluginProviders().get(id)
  const pluginConfig = pluginDefinition
    ? db.prepare('SELECT * FROM provider_plugin_configs WHERE id=?').get(id)
    : null
  if (!stored && !pluginDefinition) throw new ApiError(404, 'PROVIDER_NOT_FOUND', 'Provider 定义不存在')
  const existing = stored || officialDirectRow(pluginDefinition, pluginConfig)
  builtIn(existing.driver)
  const enabled = body.enabled === undefined ? Boolean(existing.enabled) : body.enabled
  const invalidateExisting = body.invalidateExisting === undefined
    ? (body.enabled === undefined ? Boolean(existing.invalidate_existing) : false)
    : body.invalidateExisting
  if (enabled && invalidateExisting) {
    throw new ApiError(400, 'PROVIDER_INVALIDATE_INVALID', '启用类型时 invalidateExisting 必须为 false')
  }

  if (externalProviders.has(id)) {
    if (!config) throw new ApiError(500, 'PLUGIN_RUNTIME_CONFIG_REQUIRED', '外部插件更新缺少运行时配置')
    return import('./plugin-packages.js').then(({ setPluginPackageEnabled }) =>
      setPluginPackageEnabled(db, config, auth, id, enabled, {
        description: body.description,
        invalidateExisting,
      }, requestId)).then(result => ({ provider: result.provider, impact: result.impact }))
  }

  return transaction(db, () => {
    const timestamp = nowIso()
    const description = body.description === undefined ? existing.description : body.description
    if (stored) {
      db.prepare('UPDATE provider_definitions SET enabled=?,invalidate_existing=?,description=?,updated_at=? WHERE id=?')
        .run(enabled ? 1 : 0, invalidateExisting ? 1 : 0, description, timestamp, id)
    } else {
      db.prepare('UPDATE provider_plugin_configs SET enabled=?,invalidate_existing=?,description=?,updated_at=? WHERE id=?')
        .run(enabled ? 1 : 0, invalidateExisting ? 1 : 0, description, timestamp, id)
    }
    const invalidatedAccounts = applyProviderAccountState(db, id, { enabled, invalidateExisting }, timestamp)
    const updated = stored
      ? db.prepare('SELECT * FROM provider_definitions WHERE id=?').get(id)
      : officialDirectRow(pluginDefinition, db.prepare('SELECT * FROM provider_plugin_configs WHERE id=?').get(id))
    const impact = providerImpact(db, id, invalidateExisting)
    audit(db, auth, '更新 Provider 定义', id, requestId, '成功', {
      driver: existing.driver,
      enabledBefore: Boolean(existing.enabled),
      enabledAfter: enabled,
      invalidateExisting,
      invalidatedAccounts,
      affectedAccounts: impact.accounts,
      affectedTasks: impact.tasks,
      descriptionChanged: description !== existing.description,
      inFlightOperationsCancelled: false,
    })
    return { provider: dtoForRow(db, updated), impact }
  })
}

export function providerSupports(db, providerId, capability) {
  return getProviderDefinition(db, providerId).capabilities?.[capability] === true
}

export function requireProviderCapability(db, providerId, capability) {
  if (!providerSupports(db, providerId, capability)) {
    throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', `存储插件未提供 ${capability} 能力`)
  }
}
