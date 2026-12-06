import path from 'node:path'
import { ApiError } from '../lib/errors.js'
import { canAccessNode, scopedNode } from '../policy.js'
import { hasPermission, requirePermission } from './access-control.js'
import { assertProviderEnabled, getProviderDefinition } from './provider-registry.js'

export { FIXED_BACKUP_DIRECTORY, LEGACY_FIXED_BACKUP_DIRECTORY } from './provider-registry.js'

export function accountConfig(account) {
  try {
    const value = JSON.parse(account.config_json || '{}')
    return value && typeof value === 'object' && !Array.isArray(value) ? value : {}
  } catch {
    throw new ApiError(409, 'ACCOUNT_CONFIG_INVALID', '存储账号配置无法解析')
  }
}

export function accountAuthGeneration(account) {
  const value = accountConfig(account).authGeneration ?? 0
  if (!Number.isSafeInteger(value) || value < 0) throw new ApiError(409, 'ACCOUNT_CONFIG_INVALID', '存储账号授权代次无效')
  return value
}

export function requireAccountOwner(account, auth) {
  if (auth.user.role !== 'admin' && (!account.owner_user_id || account.owner_user_id !== auth.user.id)) {
    throw new ApiError(403, 'ACCOUNT_OWNER_REQUIRED', '仅存储账号所有者可执行此操作')
  }
}

export function requireEnabledAccountProvider(db, account) {
  if (account.deleted_at) throw new ApiError(409, 'ACCOUNT_DELETED', '存储账号已删除，不能继续执行新操作')
  if (account.provider_disabled_at) throw new ApiError(409, 'PROVIDER_DISABLED', '该存储类型已停用并使此账号失效；请由管理员重新开启')
  const provider = getProviderDefinition(db, account.provider)
  if (!provider.enabled && !provider.invalidateExisting) {
    if (!provider.runtimeEnabled) throw new ApiError(409, 'PLUGIN_NOT_READY', '该存储插件当前不可加载，请重新启用或重新加载')
    return account.provider
  }
  return assertProviderEnabled(db, account.provider)
}

export function singleAccountNode(db, auth, account, { requireEnabled = true } = {}) {
  const bindings = db.prepare('SELECT node_id FROM storage_account_nodes WHERE account_id=? ORDER BY node_id').all(account.id)
  if (bindings.length === 0) throw new ApiError(409, 'ACCOUNT_NODE_REQUIRED', '请先在“我的节点”中选择使用此存储账号的节点')
  if (bindings.length !== 1) throw new ApiError(409, 'ACCOUNT_NODE_MISMATCH', '该存储账号必须且只能绑定一个 Agent 节点')
  const node = scopedNode(db, auth, bindings[0].node_id)
  if (requireEnabled && !node.enabled) throw new ApiError(409, 'NODE_DISABLED', '绑定节点已禁用')
  return node
}

export function selectOnlineNode(db, auth, {
  permission = 'version.read', nodeId = null, accountId = null, offlineCode = 'NODE_ONLINE_REQUIRED',
  requiredProvider = null, providerStatus = null, unavailableCode = offlineCode,
} = {}) {
  const online = node => node.enabled && !node.deleted_at && Number.isFinite(Date.parse(node.last_heartbeat || ''))
    && Date.now() - Date.parse(node.last_heartbeat) < 120000
  const providerRequired = requiredProvider !== null || providerStatus !== null
  const providerMatches = node => (requiredProvider === null || node.provider_type === requiredProvider)
    && (providerStatus === null || node.provider_status === providerStatus)
  const providerMessage = '在线 Agent 节点不满足该插件操作要求的类型或状态'
  if (nodeId) {
    const node = scopedNode(db, auth, nodeId)
    if (!online(node)) throw new ApiError(409, offlineCode, '操作需要一台心跳新鲜的在线 Agent 节点')
    if (!providerMatches(node)) throw new ApiError(409, unavailableCode, providerMessage)
    requirePermission(db, auth, permission, { nodeId: node.id, accountId })
    return node
  }
  const candidates = db.prepare(`SELECT * FROM nodes WHERE organization_id=? AND enabled=1 AND deleted_at IS NULL
    ORDER BY last_heartbeat DESC,id`).all(auth.user.organizationId)
  const onlineCandidates = candidates.filter(online)
  const compatibleCandidates = onlineCandidates.filter(providerMatches)
  const node = compatibleCandidates.find(candidate => canAccessNode(db, auth, candidate.id)
    && hasPermission(db, auth, permission, { nodeId: candidate.id, accountId }))
  if (!node) {
    if (providerRequired && compatibleCandidates.length > 0) {
      // Do not turn an authenticated caller's permission failure into a direct
      // authorization fallback merely because no compatible node was selectable.
      requirePermission(db, auth, permission, { accountId })
      throw new ApiError(403, 'PERMISSION_DENIED', '缺少可执行该 Provider 操作的在线节点权限')
    }
    if (providerRequired && onlineCandidates.length > 0) throw new ApiError(409, unavailableCode, providerMessage)
    throw new ApiError(409, offlineCode, '没有当前用户可操作且心跳新鲜的在线 Agent 节点')
  }
  return node
}

export function selectSystemOnlineNode(db, organizationId, preferredNodeId = null) {
  const rows = db.prepare(`SELECT * FROM nodes WHERE organization_id=? AND enabled=1 AND deleted_at IS NULL
    ORDER BY CASE WHEN id=? THEN 0 ELSE 1 END,last_heartbeat DESC,id`).all(organizationId, preferredNodeId)
  const node = rows.find(candidate => Number.isFinite(Date.parse(candidate.last_heartbeat || ''))
    && Date.now() - Date.parse(candidate.last_heartbeat) < 120000)
  if (!node) throw new ApiError(409, 'NODE_ONLINE_REQUIRED', '保留清理需要心跳新鲜的在线 Agent 节点')
  return node
}

export function assertCloudManualReady(db, account) {
  // Generic account gate for every external plug-in. Authorization state,
  // credential presence and generation are common runtime evidence; all
  // protocol fields remain opaque in config_json and are interpreted only by
  // the plug-in. Requiring a verified definition keeps uninstalled or disabled
  // plug-ins fail-closed even when a stale account row still exists.
  const definition = getProviderDefinition(db, account.provider)
  if (account.provider === 'local-fs') return { config: accountConfig(account), generation: 0, definition }
  if (!definition.runtimeEnabled) throw new ApiError(409, 'PLUGIN_NOT_READY', '该存储插件当前不可加载，请重新启用或重新加载')
  if (!account.credential_ciphertext || !Number.isSafeInteger(account.credential_version) || account.credential_version < 1) {
    throw new ApiError(409, 'ACCOUNT_CREDENTIAL_REQUIRED', '存储账号需要重新授权凭据')
  }
  const config = accountConfig(account)
  const generation = accountAuthGeneration(account)
  if (!['active', 'manual-test-ready'].includes(account.status) || !account.root || account.root === '/'
    || generation < 1) {
    throw new ApiError(409, 'ACCOUNT_AUTH_REQUIRED', '存储账号尚未完成有效授权和备份根目录绑定，不能执行该操作')
  }
  return { config, generation, definition }
}

export function snapshotForAccount(account, initiatorUserId = null, { historical = false, historicalLimitation } = {}) {
  const config = accountConfig(account)
  return {
    initiatorUserId,
    profile: config.profile || null,
    rootRef: account.root || null,
    namePath: config.namePath || null,
    authGeneration: accountAuthGeneration(account),
    ...(historical ? {
      historical: true,
      historicalLimitation: historicalLimitation || '历史记录缺少执行时快照；此处仅为可重建信息',
    } : {}),
  }
}

export function snapshotFromRun(run) {
  try {
    const value = JSON.parse(run.account_snapshot_json || '{}')
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('not object')
    return value
  } catch {
    throw new ApiError(409, 'ACCOUNT_SNAPSHOT_INVALID', '运行账号快照无法解析')
  }
}

const PACKAGE_NAMING_LAYOUT = 'node-account-task-zip-v1'
const PACKAGE_FILE = /^(\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}\.\d{3}Z)\.zip$/

function coordinatesRequired(message, details) {
  return new ApiError(409, 'COORDINATES_REQUIRED', message, details)
}

function snapshotObject(value, label = '版本快照') {
  let parsed
  try { parsed = JSON.parse(value || '{}') } catch { throw coordinatesRequired(`${label}无法解析，拒绝推定历史坐标`) }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw coordinatesRequired(`${label}格式无效，拒绝推定历史坐标`)
  return parsed
}

function packageSegment(value, label) {
  if (typeof value !== 'string') throw coordinatesRequired(`历史命名快照缺少 ${label}`)
  const normalized = value.trim().normalize('NFC')
  if (!normalized || normalized !== value || normalized.length > 120 || normalized === '.' || normalized === '..'
    || normalized.includes('/') || normalized.includes('\\') || /[\u0000-\u001f\u007f-\u009f]/.test(normalized)) {
    throw coordinatesRequired(`历史命名快照 ${label} 不是规范安全路径段`)
  }
  return normalized
}

function snapshotSubdirectory(value) {
  if (value === '') return ''
  if (typeof value !== 'string' || value.length > 1024 || value.includes('\0') || value.includes('\\')
    || path.posix.isAbsolute(value) || path.win32.isAbsolute(value)) {
    throw coordinatesRequired('历史任务快照 subdirectory 无效')
  }
  const segments = value.split('/')
  if (segments.some(segment => !segment || segment === '.' || segment === '..')) {
    throw coordinatesRequired('历史任务快照 subdirectory 包含不安全路径段')
  }
  return value
}

function validPackageTimestamp(value) {
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2})-(\d{2})-(\d{2})\.(\d{3})Z$/.exec(value)
  if (!match) return false
  const [, year, month, day, hour, minute, second, millis] = match
  const iso = `${year}-${month}-${day}T${hour}:${minute}:${second}.${millis}Z`
  const parsed = new Date(iso)
  return Number.isFinite(parsed.getTime()) && parsed.toISOString().replaceAll(':', '-') === value
}

export function cloudPackageFileName(runId, createdAt) {
  const trailing = /(\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}\.\d{3}Z)$/.exec(runId || '')?.[1]
  if (trailing) {
    if (!validPackageTimestamp(trailing)) throw coordinatesRequired('版本 runId 尾部 ZIP 时间戳无效')
    return `${trailing}.zip`
  }
  const parsed = new Date(createdAt || '')
  if (!Number.isFinite(parsed.getTime())) throw coordinatesRequired('无时间戳 runId 缺少版本 createdAt，无法确定 ZIP 文件名')
  return `${parsed.toISOString().replaceAll(':', '-')}.zip`
}

export function cloudPackagePath(packageNaming, runId, createdAt) {
  if (!packageNaming || typeof packageNaming !== 'object') throw coordinatesRequired('版本缺少不可变 packageNaming，不能定位 ZIP')
  return `${packageSegment(packageNaming.nodeName, 'nodeName')}/${packageSegment(packageNaming.accountName, 'accountName')}/${packageSegment(packageNaming.taskName, 'taskName')}/${cloudPackageFileName(runId, createdAt)}`
}

/** Freeze all coordinates needed by a fresh Agent; no schema change is required. */
export function snapshotForRunCoordinates(task, node, account, initiatorUserId = null) {
  const encryption = {
    encrypted: task.encrypted === 1 || task.encrypted === true,
    ...(task.encryption_legacy === 1 || task.encryption_legacy === true ? { encryptionLegacy: true } : {}),
  }
  const naming = {
    layout: PACKAGE_NAMING_LAYOUT,
    nodeName: packageSegment(node?.name, 'nodeName'),
    accountName: packageSegment(account?.name, 'accountName'),
    taskName: packageSegment(task?.name, 'taskName'),
    subdirectory: snapshotSubdirectory(task?.subdirectory ?? ''),
    ...encryption,
  }
  const taskSnapshot = {
    id: task.id,
    taskId: task.id,
    name: naming.taskName,
    taskName: naming.taskName,
    nodeId: task.node_id,
    nodeName: naming.nodeName,
    targetAccountId: account.id,
    accountId: account.id,
    accountName: naming.accountName,
    subdirectory: naming.subdirectory,
    provider: account.provider,
    revision: task.revision,
    configVersion: task.applied_version,
    ...encryption,
  }
  const accountSnapshot = {
    ...snapshotForAccount(account, initiatorUserId),
    accountName: naming.accountName,
    packageNaming: naming,
    taskSnapshot,
  }
  return { accountSnapshot, taskSnapshot, packageNaming: naming }
}

function legacyRunTaskSnapshot(db, version) {
  const command = db.prepare("SELECT run_id,payload_json FROM commands WHERE run_id=? AND type='BACKUP_RUN'").get(version.run_id)
  if (!command || command.run_id !== version.run_id) return null
  let payload
  try { payload = JSON.parse(command.payload_json || '{}') } catch { throw coordinatesRequired('原 BACKUP_RUN 快照无法解析') }
  if (!payload || typeof payload !== 'object' || payload.runId !== version.run_id) return null
  const task = payload.taskSnapshot || payload.task
  return task && typeof task === 'object' && !Array.isArray(task) ? task : null
}

/**
 * Resolve only durable run/version evidence. Current backup_tasks/storage_accounts
 * are deliberately never used to reconstruct historical naming. A future schema
 * migration may add dedicated columns, but must retain this fail-closed contract.
 */
export function versionOperationCoordinates(db, version, { requirePackageNaming = false } = {}) {
  const run = db.prepare('SELECT * FROM backup_runs WHERE id=?').get(version.run_id)
  if (!run || run.task_id !== version.task_id || run.node_id !== version.node_id
    || run.target_account_id !== version.target_account_id || run.provider !== version.provider) {
    throw coordinatesRequired('版本与运行身份坐标不一致，拒绝恢复、删除或下载')
  }
  let accountSnapshot = snapshotObject(version.account_snapshot_json, '版本账号快照')
  if (!accountSnapshot.rootRef && run.account_snapshot_json) accountSnapshot = snapshotObject(run.account_snapshot_json, '运行账号快照')
  if (accountSnapshot.historical === true) throw coordinatesRequired('迁移重建的账号信息不是执行时不可变快照')
  const taskSnapshot = accountSnapshot.taskSnapshot || legacyRunTaskSnapshot(db, version)
  if (!taskSnapshot) throw coordinatesRequired('版本缺少创建时任务命名快照；请使用具备历史快照的迁移或人工核查')
  const taskId = taskSnapshot.id || taskSnapshot.taskId
  const targetAccountId = taskSnapshot.targetAccountId || taskSnapshot.accountId
  if (taskId !== version.task_id || taskSnapshot.nodeId !== version.node_id || targetAccountId !== version.target_account_id
    || (taskSnapshot.provider !== undefined && taskSnapshot.provider !== version.provider)) {
    throw coordinatesRequired('任务快照与版本 task/node/account/provider 身份不一致')
  }
  const taskName = packageSegment(taskSnapshot.name || taskSnapshot.taskName, 'taskName')
  const subdirectory = snapshotSubdirectory(taskSnapshot.subdirectory ?? '')
  const rootRef = accountSnapshot.rootRef
  const authGeneration = accountSnapshot.authGeneration
  if (typeof rootRef !== 'string' || !rootRef || !Number.isSafeInteger(authGeneration)
    || authGeneration < (version.provider === 'local-fs' ? 0 : 1)) {
    throw new coordinatesRequired('版本账号快照缺少有效 rootRef/authGeneration')
  }
  const packageNaming = accountSnapshot.packageNaming || null
  if (requirePackageNaming && !packageNaming) throw coordinatesRequired('旧版本没有 ZIP packageNaming，禁止按当前名称猜测 ZIP 路径')
  if (packageNaming) {
    if ((packageNaming.layout !== undefined && packageNaming.layout !== PACKAGE_NAMING_LAYOUT)
      || packageSegment(packageNaming.taskName, 'taskName') !== taskName
      || snapshotSubdirectory(packageNaming.subdirectory ?? '') !== subdirectory
      || (taskSnapshot.accountName !== undefined && packageSegment(packageNaming.accountName, 'accountName') !== taskSnapshot.accountName)
      || (taskSnapshot.nodeName !== undefined && packageSegment(packageNaming.nodeName, 'nodeName') !== taskSnapshot.nodeName)) {
      throw coordinatesRequired('packageNaming 与任务快照不一致')
    }
    packageSegment(packageNaming.accountName, 'accountName')
    packageSegment(packageNaming.nodeName, 'nodeName')
  }
  const frozenTask = {
    ...taskSnapshot,
    id: version.task_id,
    taskId: version.task_id,
    name: taskName,
    taskName,
    nodeId: version.node_id,
    targetAccountId: version.target_account_id,
    accountId: version.target_account_id,
    subdirectory,
    provider: version.provider,
  }
  const task = { ...frozenTask, account: accountSnapshot }
  return {
    accountSnapshot,
    taskSnapshot: task,
    packageNaming,
    rootRef,
    config: {
      ...(accountSnapshot.profile !== undefined ? { profile: accountSnapshot.profile } : {}),
      ...(accountSnapshot.dedicatedRootRef !== undefined || rootRef ? { dedicatedRootRef: accountSnapshot.dedicatedRootRef || rootRef } : {}),
      ...(accountSnapshot.namePath !== undefined ? { namePath: accountSnapshot.namePath } : {}),
      authGeneration,
    },
    nodeName: packageNaming?.nodeName ?? frozenTask.nodeName,
    accountName: packageNaming?.accountName ?? frozenTask.accountName ?? accountSnapshot.accountName,
    taskName,
    subdirectory,
    versionSnapshot: {
      versionId: version.id,
      runId: version.run_id,
      taskId: version.task_id,
      nodeId: version.node_id,
      targetAccountId: version.target_account_id,
      provider: version.provider,
      createdAt: version.created_at,
      manifestDigest: version.manifest_digest,
    },
  }
}

export function assertCurrentAccountMatchesSnapshot(account, coordinates) {
  if (account.root !== coordinates.rootRef) {
    throw new ApiError(409, 'ACCOUNT_SNAPSHOT_MISMATCH', '当前账号根目录与版本执行时快照不一致，拒绝改写到其他位置')
  }
  if (account.provider !== 'local-fs') {
    const { generation } = assertCloudManualReady(db, account)
    if (generation !== coordinates.config.authGeneration) {
      throw new ApiError(409, 'ACCOUNT_GENERATION_MISMATCH', '当前授权代次与版本执行时快照不一致，请核查后重试')
    }
    if (coordinates.config.namePath !== undefined && accountConfig(account).namePath !== coordinates.config.namePath) {
      throw new ApiError(409, 'ACCOUNT_SNAPSHOT_MISMATCH', '当前账号目录绑定与版本执行时快照不一致')
    }
  }
}

export function parseCloudArtifactPath(value) {
  if (typeof value !== 'string' || !value || value.length > 1024 || value.includes('\0')
    || value.includes('\\') || path.posix.isAbsolute(value) || /[\r\n]/.test(value)) {
    throw new ApiError(400, 'UNSAFE_PATH', '下载路径必须是云盘备份命名空间内的安全相对文件路径')
  }
  const segments = value.split('/')
  if (segments.some(segment => !segment || segment === '.' || segment === '..')) {
    throw new ApiError(400, 'UNSAFE_PATH', '下载路径包含不安全路径段')
  }
  // Historical multi-object runs keep a generic runs/<id> layout. The
  // namespace itself comes from durable object snapshots, never a vendor prefix.
  const legacy = /(?:^|\/)runs\/([A-Za-z0-9][A-Za-z0-9._-]{0,127})\/(objects\/(?:manifest-)?[0-9a-f]{64}\.bin|descriptor\.json)$/.exec(value)
  if (legacy) return { path: value, format: 'legacy', runId: legacy[1], versionId: legacy[1], entryPath: legacy[2] }

  if (segments.length < 4 || segments.length > 6) {
    throw new ApiError(403, 'CLOUD_ARTIFACT_REQUIRED', '只允许下载备份 ZIP、内嵌描述符或已登记对象')
  }
  const packagePath = segments.slice(0, 4).join('/')
  const match = PACKAGE_FILE.exec(segments[3])
  if (!match || !validPackageTimestamp(match[1])) {
    throw new ApiError(403, 'CLOUD_ARTIFACT_REQUIRED', 'ZIP 文件名必须是规范 UTC 毫秒时间戳')
  }
  const naming = {
    nodeName: packageSegment(segments[0], 'nodeName'),
    accountName: packageSegment(segments[1], 'accountName'),
    taskName: packageSegment(segments[2], 'taskName'),
  }
  const entryPath = segments.length === 4 ? null : segments.slice(4).join('/')
  if (entryPath !== null && entryPath !== 'descriptor.json'
    && !/^objects\/(?:manifest-)?[0-9a-f]{64}\.bin$/.test(entryPath)) {
    throw new ApiError(403, 'CLOUD_ARTIFACT_REQUIRED', 'ZIP 仅允许下载整包、descriptor.json 或白名单密文对象')
  }
  return { path: value, format: 'zip', packagePath, entryPath, packageNaming: naming, timestamp: match[1] }
}

export function normalizeCloudArtifactPath(value) {
  return parseCloudArtifactPath(value).path
}

export function safeDownloadName(value) {
  if (typeof value !== 'string' || !value || value === '.' || value === '..' || value.length > 255
    || value.includes('/') || value.includes('\\') || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '下载文件名不安全')
  }
  return value
}

export function safeOperationError(error, fallbackCode) {
  const code = typeof error?.code === 'string' && /^[A-Z][A-Z0-9_]{0,99}$/.test(error.code) ? error.code : fallbackCode
  const message = typeof error?.message === 'string' ? error.message.replace(/https?:\/\/\S+/gi, '[REDACTED_URL]').slice(0, 1000) : ''
  return { code, message }
}
