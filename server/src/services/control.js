import { createHash, randomUUID } from 'node:crypto'
import path from 'node:path'
import { ApiError } from '../lib/errors.js'
import { nextScheduledRun, validateSchedule, validateTimezone } from '../lib/time.js'
import { nowIso, transaction } from '../db.js'
import { queueRecoveryAlertDeliveries } from './user-alerts.js'
import { validateTaskFilters } from '../lib/task-filters.js'
import { audit, scopedAccount, scopedNode, scopedRestore, scopedRun, scopedTask, scopedVersion } from '../policy.js'
import { requirePermission } from './access-control.js'
import {
  assertCloudManualReady, assertCurrentAccountMatchesSnapshot, requireEnabledAccountProvider,
  accountConfig, cloudPackagePath, parseCloudArtifactPath, safeDownloadName, safeOperationError, selectOnlineNode, selectSystemOnlineNode, snapshotForRunCoordinates, versionOperationCoordinates,
} from './storage-common.js'
import { assertUniquePackageName, packageName } from './resource-names.js'
import { historicalPackageTarget, snapshotEncryptionDto } from './package-targets.js'
import { getProviderDefinition } from './provider-registry.js'
import { accountDefaultBackupDirectory } from './organization-settings.js'
import { activeDeletion } from './backup-delete.js'
import { activeGatewayGrants, effectiveSourceRoots, isGatewayLocalNode, taskCoveredByGrants } from './gateway-access.js'

const TERMINAL_RUNS = new Set(['SUCCEEDED', 'FAILED', 'CANCELLED'])

export function taskDto(row) {
  return {
    id: row.id, name: row.name, nodeId: row.node_id, ownerUserId: row.owner_user_id || null,
    taskType: row.task_type,
    sourcePaths: JSON.parse(row.source_paths), targetAccountId: row.target_account_id,
    subdirectory: row.subdirectory, schedule: JSON.parse(row.schedule_json),
    verification: row.verification, package: row.package, retention: JSON.parse(row.retention_json),
    encrypted: Boolean(row.encrypted),
    ...(row.encryption_legacy === 1 ? { encryptionLegacy: true } : {}),
    filters: validateTaskFilters(JSON.parse(row.filters_json || '{}')),
    timezone: row.timezone, revision: row.revision, configStatus: row.config_status,
    desiredVersion: row.desired_version, appliedVersion: row.applied_version,
    enabled: Boolean(row.enabled), manualOnly: Boolean(row.manual_only), nextRun: row.next_run, plannedNextRun: row.planned_next_run,
    createdAt: row.created_at, updatedAt: row.updated_at,
  }
}

export function runDto(row) {
  const accountSnapshot = JSON.parse(row.account_snapshot_json || '{}')
  const packageTarget = accountSnapshot.packageNaming ? historicalPackageTarget(row, accountSnapshot) : null
  return {
    id: row.id, taskId: row.task_id, nodeId: row.node_id, occurrenceKey: row.occurrence_key,
    trigger: row.trigger_type, status: row.status, stage: row.stage, configVersion: row.config_version,
    verification: row.verification, sizeBytes: row.size_bytes, fileCount: row.file_count,
    message: row.message, cancelRequested: Boolean(row.cancel_requested),
    targetAccountId: row.target_account_id, provider: row.provider,
    accountSnapshot,
    ...snapshotEncryptionDto(accountSnapshot),
    ...(packageTarget || {}),
    initiatorUserId: row.initiator_user_id || null, manualOnly: Boolean(row.manual_only),
    createdAt: row.created_at, startedAt: row.started_at, finishedAt: row.finished_at,
  }
}

export function validateRelativePath(value, name = 'targetPath') {
  if (typeof value !== 'string' || !value || value.length > 1024 || value.includes('\0') || value.includes('\\')
    || path.posix.isAbsolute(value) || path.win32.isAbsolute(value)) {
    throw new ApiError(400, 'UNSAFE_PATH', `${name} 必须是非空相对路径`)
  }
  const segments = value.split('/')
  if (segments.some(segment => !segment || segment === '.' || segment === '..' || segment.includes('\0'))) {
    throw new ApiError(400, 'UNSAFE_PATH', `${name} 包含不安全路径段`)
  }
  return path.posix.normalize(value)
}

export function validateTaskBody(db, auth, body, { existingTaskId = null } = {}) {
  const name = packageName(body.name, '任务名称')
  assertUniquePackageName(db, { table: 'backup_tasks', organizationId: auth.user.organizationId, name, excludeId: existingTaskId })
  const taskType = body.taskType ?? '普通目录完整快照'
  if (taskType !== '普通目录完整快照') throw new ApiError(400, 'TASK_TYPE_INVALID', '首版仅支持普通目录完整快照任务')
  if (!Array.isArray(body.sourcePaths) || !body.sourcePaths.length || body.sourcePaths.length > 50) throw new ApiError(400, 'VALIDATION_ERROR', 'sourcePaths 必须包含 1 到 50 个路径')
  const node = scopedNode(db, auth, body.nodeId)
  if (node.deleted_at) throw new ApiError(409, 'NODE_DELETED', '节点已删除，不能创建新任务')
  if (!node.enabled) throw new ApiError(409, 'NODE_DISABLED', '节点已禁用')
  const roots = effectiveSourceRoots(db, node, auth)
  const sourcePaths = body.sourcePaths.map(source => {
    if (typeof source !== 'string' || !path.posix.isAbsolute(source) || source.includes('\0') || source.includes('\\')) {
      throw new ApiError(400, 'UNSAFE_SOURCE_PATH', '来源必须是 POSIX 绝对路径')
    }
    const normalized = path.posix.normalize(source)
    const allowed = roots.some(root => {
      const relative = path.posix.relative(path.posix.normalize(root), normalized)
      return relative === '' || (!relative.startsWith('../') && relative !== '..' && !path.posix.isAbsolute(relative))
    })
    if (!allowed) throw new ApiError(403, 'SOURCE_OUTSIDE_GRANT', '来源路径不在节点本机白名单内')
    return normalized
  })
  const account = scopedAccount(db, auth, body.targetAccountId)
  requireEnabledAccountProvider(db, account)
  if (body.manualOnly !== undefined && typeof body.manualOnly !== 'boolean') throw new ApiError(400, 'MANUAL_ONLY_INVALID', 'manualOnly 必须是布尔值')
  const manualOnly = body.manualOnly === true
  if (body.encrypted !== undefined && typeof body.encrypted !== 'boolean') {
    throw new ApiError(400, 'ENCRYPTED_INVALID', 'encrypted 必须是布尔值')
  }
  const existing = existingTaskId
    ? db.prepare('SELECT encrypted,encryption_legacy FROM backup_tasks WHERE id=?').get(existingTaskId)
    : null
  // New cloud UI tasks default to plaintext. local-fs remains on its legacy
  // AES implementation and must never emit an executable plaintext choice.
  const encrypted = body.encrypted ?? (account.provider === 'local-fs' ? true : Boolean(existing?.encrypted))
  if (account.provider === 'local-fs' && !encrypted) {
    throw new ApiError(409, 'LOCAL_ENCRYPTION_REQUIRED', 'local-fs 当前仅支持 AES-256-GCM，不能设置 encrypted=false')
  }
  const encryptionLegacy = account.provider !== 'local-fs' && existing?.encryption_legacy === 1 ? true : undefined
  if (account.provider !== 'local-fs') assertCloudManualReady(db, account)
  const subdirectory = body.subdirectory ? validateRelativePath(body.subdirectory, 'subdirectory') : ''
  const schedule = validateSchedule(body.schedule)
  const timezone = body.timezone || 'Asia/Shanghai'
  validateTimezone(timezone)
  const filters = validateTaskFilters(body.filters)
  if (account.provider !== 'local-fs' && filters.watchEnabled
    && getProviderDefinition(db, account.provider).capabilities?.unattendedWrite !== true) {
    throw new ApiError(409, 'WATCH_CAPABILITY_REQUIRED', '该存储插件未声明无人值守写入能力，不能使用目录监听自动写入')
  }
  const retention = body.retention || {}
  if (!Number.isInteger(retention.keepLast) || retention.keepLast < 1 || retention.keepLast > 10000
    || !Number.isInteger(retention.minDays) || retention.minDays < 0 || retention.minDays > 36500
    || typeof retention.protectLatest !== 'boolean') throw new ApiError(400, 'INVALID_RETENTION', '保留策略无效')
  const backupDirectory = account.provider !== 'local-fs'
    ? accountDefaultBackupDirectory(accountConfig(account)) : null
  return {
    node, account, sourcePaths, subdirectory, schedule, timezone, filters, manualOnly, taskType, encrypted, encryptionLegacy,
    ...(backupDirectory ? { defaultBackupDirectory: backupDirectory } : {}),
    retention: { keepLast: retention.keepLast, minDays: retention.minDays, protectLatest: retention.protectLatest },
    name, verification: String(body.verification || '强核验').slice(0, 100),
    package: String(body.package || (encrypted ? '目录打包 · AES-256-GCM' : '目录打包 · 未加密')).slice(0, 200),
  }
}

export function createTask(db, auth, body, requestId) {
  const valid = validateTaskBody(db, auth, body)
  const id = randomUUID()
  const timestamp = nowIso()
  const planned = valid.manualOnly ? null : nextScheduledRun(valid.schedule, valid.timezone)
  db.prepare(`INSERT INTO backup_tasks(id,organization_id,node_id,name,source_paths,target_account_id,subdirectory,schedule_json,
    verification,package,encrypted,encryption_legacy,retention_json,filters_json,timezone,task_type,manual_only,owner_user_id,planned_next_run,created_at,updated_at)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(id, auth.user.organizationId, valid.node.id, valid.name, JSON.stringify(valid.sourcePaths), valid.account.id,
      valid.subdirectory, JSON.stringify(valid.schedule), valid.verification, valid.package, valid.encrypted ? 1 : 0, valid.encryptionLegacy ? 1 : 0,
      JSON.stringify(valid.retention), JSON.stringify(valid.filters), valid.timezone,
      valid.taskType, valid.manualOnly ? 1 : 0, auth.user.id, planned, timestamp, timestamp)
  db.prepare('INSERT INTO backup_task_revisions(task_id,revision,config_json,created_at) VALUES(?,1,?,?)')
    .run(id, JSON.stringify({ ...valid, node: undefined, account: undefined }), timestamp)
  audit(db, auth, '创建备份任务', id, requestId)
  // 保存即自动应用配置，不再要求用户寻找第二个“启用”按钮。
  // 周期任务直接进入启用状态，Agent ACK 后按计划执行；手动测试任务只应用配置、
  // 不启用定时调度。重复创建仍由 Idempotency-Key 保证不会产生重复配置版本。
  applyTaskInTransaction(db, auth, id, requestId)
  if (!valid.manualOnly) {
    db.prepare("UPDATE backup_tasks SET enabled=1,next_run=?,planned_next_run=?,last_result='已启用',last_tone='info',updated_at=? WHERE id=?")
      .run(planned, planned, timestamp, id)
  }
  return { task: taskDto(db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(id)) }
}

function applyTaskInTransaction(db, auth, taskId, requestId) {
    const task = scopedTask(db, auth, taskId)
    if (task.deleted_at) throw new ApiError(409, 'TASK_DELETED', '任务已删除，不能应用配置')
    const account = scopedAccount(db, auth, task.target_account_id)
    requireEnabledAccountProvider(db, account)
    requirePermission(db, auth, 'task.manage', { nodeId: task.node_id })
    requirePermission(db, auth, 'task.manage', { accountId: account.id })
    assertCloudManualReady(db, account)
    if (task.apply_requested && task.desired_version === task.applied_version && task.config_status === '已应用') return { task: taskDto(task) }
    if (task.apply_requested && task.config_status === '待应用') {
      return { taskId: task.id, configVersion: `v${task.desired_version}`, status: '待应用', idempotent: true }
    }
    const node = scopedNode(db, auth, task.node_id)
    if (!node.enabled) throw new ApiError(409, 'NODE_DISABLED', '节点已禁用')
    const version = node.config_version + 1
    db.prepare('UPDATE nodes SET config_version=?,updated_at=? WHERE id=?').run(version, nowIso(), node.id)
    db.prepare(`UPDATE backup_tasks SET apply_requested=1,desired_version=?,config_status='待应用',next_run=NULL,updated_at=? WHERE id=?`)
      .run(version, nowIso(), task.id)
    audit(db, auth, '请求应用任务配置', task.id, requestId, '已受理')
    return { taskId, configVersion: `v${version}`, status: '待应用' }
}

export function applyTask(db, auth, taskId, requestId) {
  return transaction(db, () => applyTaskInTransaction(db, auth, taskId, requestId))
}

export function repairLegacyTaskActivation(db) {
  // 兼容升级前创建、仍停在 v0 且未请求应用的任务。只迁移明确的旧待应用
  // 任务；已停用节点不自动启用。手动测试任务只应用配置，不启用定时调度。
  return transaction(db, () => {
    const tasks = db.prepare(`SELECT t.*,n.config_version AS node_config_version
      FROM backup_tasks t JOIN nodes n ON n.id=t.node_id
      WHERE t.deleted_at IS NULL AND t.apply_requested=0 AND t.desired_version=0 AND n.enabled=1`).all()
    for (const task of tasks) {
      const version = task.node_config_version + 1
      const enabled = task.manual_only ? 0 : 1
      const nextRun = enabled ? nextScheduledRun(JSON.parse(task.schedule_json), task.timezone) : null
      db.prepare('UPDATE nodes SET config_version=?,updated_at=? WHERE id=?').run(version, nowIso(), task.node_id)
      db.prepare(`UPDATE backup_tasks SET apply_requested=1,desired_version=?,config_status='待应用',enabled=?,next_run=?,updated_at=? WHERE id=?`)
        .run(version, enabled, nextRun, nowIso(), task.id)
    }
    return { repaired: tasks.length }
  })
}

export function setTaskEnabled(db, auth, taskId, enabled, requestId) {
  return transaction(db, () => {
    const task = scopedTask(db, auth, taskId)
    if (task.deleted_at) throw new ApiError(409, 'TASK_DELETED', '任务已删除，不能修改调度状态')
    const account = scopedAccount(db, auth, task.target_account_id)
    if (enabled) requireEnabledAccountProvider(db, account)
    if (enabled && task.manual_only) throw new ApiError(409, 'MANUAL_ONLY_CANNOT_ENABLE', '手动测试任务不能启用调度')
    if (enabled) {
      assertCloudManualReady(db, account)
      if (!task.apply_requested || task.config_status !== '已应用' || !task.desired_version || task.desired_version !== task.applied_version) {
        throw new ApiError(409, 'CONFIG_NOT_APPLIED', 'Agent 确认应用配置后才能启用任务')
      }
      const nextRun = nextScheduledRun(JSON.parse(task.schedule_json), task.timezone)
      db.prepare("UPDATE backup_tasks SET enabled=1,next_run=?,planned_next_run=?,last_result='已启用',last_tone='info',updated_at=? WHERE id=?")
        .run(nextRun, nextRun, nowIso(), task.id)
    } else {
      db.prepare("UPDATE backup_tasks SET enabled=0,next_run=NULL,last_result='已暂停',last_tone='neutral',updated_at=? WHERE id=?").run(nowIso(), task.id)
    }
    audit(db, auth, enabled ? '启用备份任务' : '停用备份任务', task.id, requestId)
    return { task: taskDto(db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(task.id)) }
  })
}

function unattendedWriteAllowed(db, account) {
  return getProviderDefinition(db, account.provider).capabilities?.unattendedWrite === true
}

export function createRun(db, auth, taskId, requestId, options = {}) {
  const task = scopedTask(db, auth, taskId)
  if (task.deleted_at) throw new ApiError(409, 'TASK_DELETED', '任务已删除，不能创建新运行')
  const runNode = db.prepare('SELECT * FROM nodes WHERE id=?').get(task.node_id)
  if (runNode && isGatewayLocalNode(db, runNode.id)) {
    const grants = activeGatewayGrants(db, task.owner_user_id || '').map(row => row.path)
    let sourcePaths = []
    try { sourcePaths = JSON.parse(task.source_paths || '[]') } catch { /* malformed task stays denied */ }
    if (!taskCoveredByGrants(sourcePaths, grants)) {
      throw new ApiError(403, 'SOURCE_GRANT_REVOKED', '目录授权已撤销，任务不能继续执行')
    }
  }
  const account = scopedAccount(db, auth, task.target_account_id)
  requireEnabledAccountProvider(db, account)
  const manualTest = options.manualTest === true
  const trigger = options.trigger || (manualTest ? 'manual-test' : 'manual')
  const conflict = manualOnlyConflict(task, account, manualTest, trigger)
  if (conflict) throw conflict
  if (!task.apply_requested || task.config_status !== '已应用' || task.applied_version !== task.desired_version) {
    throw new ApiError(409, 'CONFIG_NOT_APPLIED', '任务配置尚未由 Agent 应用')
  }
  if (!manualTest && !task.enabled && trigger !== 'scheduled') throw new ApiError(409, 'TASK_DISABLED', '任务启用后才允许手动执行')
  if (trigger !== 'scheduled') {
    requirePermission(db, auth, 'run.now', { nodeId: task.node_id })
    requirePermission(db, auth, 'run.now', { accountId: account.id })
  }
  if (account.provider !== 'local-fs' && !unattendedWriteAllowed(db, account)) {
    assertCloudManualReady(db, account)
    if (trigger === 'scheduled') selectSystemOnlineNode(db, task.organization_id, task.node_id)
    else selectOnlineNode(db, auth, { permission: 'run.now', nodeId: task.node_id, accountId: account.id })
  }
  const runId = options.runId || randomUUID()
  const commandId = options.commandId || randomUUID()
  const timestamp = nowIso()
  const occurrenceKey = options.occurrenceKey || `${manualTest ? 'manual-test' : 'manual'}:${randomUUID()}`
  const node = db.prepare('SELECT * FROM nodes WHERE id=?').get(task.node_id)
  if (!node) throw new ApiError(409, 'NODE_NOT_FOUND', '任务执行节点不存在')
  const { accountSnapshot, taskSnapshot, packageNaming } = snapshotForRunCoordinates(task, node, account, auth.user.id || null)
  const manualOnly = Boolean(task.manual_only)
  db.prepare(`INSERT INTO backup_runs(
    id,organization_id,task_id,node_id,occurrence_key,trigger_type,status,stage,config_version,message,created_at,
    target_account_id,provider,account_snapshot_json,initiator_user_id,manual_only
  ) VALUES(?,?,?,?,?,?,'QUEUED','等待节点受理',?,?,?,?,?,?,?,?)`)
    .run(runId, task.organization_id, task.id, task.node_id, occurrenceKey, trigger, task.applied_version,
      '等待 Agent 领取；中心未伪造执行结果', timestamp, account.id, account.provider,
      JSON.stringify(accountSnapshot), auth.user.id || null, manualOnly ? 1 : 0)
  const basePayload = options.payload || { runId, task: taskDto(task), configVersion: task.applied_version }
  const frozenTaskSnapshot = { ...taskSnapshot, account: accountSnapshot }
  const payload = {
    ...basePayload,
    runId,
    taskId: task.id,
    taskSnapshot: frozenTaskSnapshot,
    task: { ...(basePayload.task || taskDto(task)), ...taskSnapshot, provider: account.provider, account: accountSnapshot },
    encrypted: taskSnapshot.encrypted,
    ...(taskSnapshot.encryptionLegacy === true ? { encryptionLegacy: true } : {}),
    provider: account.provider,
    targetAccountId: account.id,
    accountId: account.id,
    accountSnapshot,
    packageNaming,
    nodeName: packageNaming.nodeName,
    accountName: packageNaming.accountName,
    taskName: packageNaming.taskName,
    rootRef: accountSnapshot.rootRef,
    config: {
      ...(accountSnapshot.profile !== undefined ? { profile: accountSnapshot.profile } : {}),
      ...(accountSnapshot.rootRef ? { dedicatedRootRef: accountSnapshot.rootRef } : {}),
      ...(accountSnapshot.namePath !== undefined ? { namePath: accountSnapshot.namePath } : {}),
      authGeneration: accountSnapshot.authGeneration,
    },
    credentialVersion: account.credential_version,
    manualOnly,
    trigger,
    ...(manualTest ? { manualTest: true } : {}),
    ...(trigger === 'scheduled' && account.provider !== 'local-fs' && !unattendedWriteAllowed(db, account) ? { scheduled: true, offline: false, trigger: 'scheduled' } : {}),
  }
  db.prepare(`INSERT INTO commands(id,node_id,run_id,type,payload_json,created_at) VALUES(?,?,?,'BACKUP_RUN',?,?)`)
    .run(commandId, task.node_id, runId, JSON.stringify(payload), timestamp)
  db.prepare("UPDATE backup_tasks SET last_result='排队中',last_tone='info',updated_at=? WHERE id=?").run(timestamp, task.id)
  audit(db, auth, trigger === 'scheduled' ? '计划执行备份' : manualTest ? '手动测试备份' : '手动执行备份', runId, requestId, '已受理')
  return { run: runDto(db.prepare('SELECT * FROM backup_runs WHERE id=?').get(runId)), commandId }
}

function manualOnlyConflict(task, account, manualTest, trigger) {
  if (task.manual_only && !manualTest) return new ApiError(409, trigger === 'scheduled' ? 'MANUAL_ONLY_CANNOT_SCHEDULE' : 'MANUAL_TEST_REQUIRED', '纯手动任务只能使用 test-runs 执行')
  if (manualTest && trigger !== 'manual-test') return new ApiError(400, 'MANUAL_TEST_TRIGGER_INVALID', '手动测试 trigger 必须为 manual-test')
  if (!task.manual_only && manualTest) return new ApiError(409, 'MANUAL_TEST_NOT_ALLOWED', '该任务不是手动测试任务')
  return null
}

export function cancelRun(db, auth, runId, requestId) {
  return transaction(db, () => {
    const run = scopedRun(db, auth, runId)
    if (TERMINAL_RUNS.has(run.status)) throw new ApiError(409, 'RUN_TERMINAL', '终态运行不能取消或改写')
    const command = db.prepare('SELECT * FROM commands WHERE run_id=?').get(run.id)
    if (run.status === 'UNKNOWN') {
      db.prepare('UPDATE backup_runs SET cancel_requested=1,message=? WHERE id=?').run('已记录取消意图；实际结果未知，等待节点对账', run.id)
    } else if (run.status === 'QUEUED' && command?.status === 'PENDING') {
      db.prepare("UPDATE backup_runs SET status='CANCELLED',stage='中心取消排队',finished_at=?,message=?,cancel_requested=1 WHERE id=?")
        .run(nowIso(), '命令尚未交付 Agent，中心已取消排队', run.id)
      db.prepare("UPDATE commands SET status='CANCELLED',completed_at=? WHERE run_id=? AND status='PENDING'").run(nowIso(), run.id)
    } else {
      db.prepare('UPDATE backup_runs SET cancel_requested=1,message=? WHERE id=?').run('已记录取消意图；等待 Agent 终态，不宣称远端副作用消失', run.id)
    }
    audit(db, auth, '请求取消运行', run.id, requestId, '已受理')
    return { run: runDto(db.prepare('SELECT * FROM backup_runs WHERE id=?').get(run.id)) }
  })
}

export function setVersionLock(db, auth, versionId, locked, requestId) {
  return transaction(db, () => {
    const version = scopedVersion(db, auth, versionId)
    if (version.deleted_at) throw new ApiError(409, 'VERSION_DELETED', '备份版本已删除，不能修改锁定状态')
    // 删除命令仍在途（排队/送达/受理）时不得新增锁定：完成回执仍会删除
    // 版本，事后加锁只会给出虚假保护。解除锁定不受影响。
    if (locked && activeDeletion(db, version.id)) {
      throw new ApiError(409, 'DELETE_IN_PROGRESS', '版本已有进行中的删除命令，不能锁定；请等待删除结果或人工核查')
    }
    db.prepare('UPDATE backup_sets SET locked=? WHERE id=?').run(locked ? 1 : 0, version.id)
    audit(db, auth, locked ? '锁定备份版本' : '解锁备份版本', version.id, requestId)
    return { id: version.id, locked }
  })
}

function downloadPath(value, label = '下载文件路径') {
  const normalized = validateRelativePath(value, label)
  if (normalized.length > 1024) throw new ApiError(400, 'UNSAFE_PATH', `${label} 过长`)
  return normalized
}

function rawObjects(version) {
  try {
    const value = JSON.parse(version.objects_json || '[]')
    return Array.isArray(value) ? value : []
  } catch { return [] }
}

const VERSION_SUCCESS_EVENT_TYPES = ['RUN_SUCCEEDED', 'RUN_COMPLETED', 'TARGET_COMMITTED', 'SUCCEEDED']

/**
 * 与 agent/src/backup.js objectsEvidenceDigest 相同的规范化对象证据
 * 投影：非 descriptor 对象按稳定顺序投影为 [path, sizeBytes, sha256]
 * （缺失值记 null），取 `backup-objects-evidence/v1` 域 JSON 的 SHA-256。
 * 两侧实现以固定测试向量锁死，禁止单独演化。
 */
function canonicalObjectsDigest(records) {
  return `sha256:${createHash('sha256').update(`backup-objects-evidence/v1\0${JSON.stringify(records)}`).digest('hex')}`
}

function snapshotObjectsEvidence(raw) {
  let bytes = 0
  let bytesComplete = true
  const records = raw
    .filter(object => object.kind !== 'descriptor')
    .map(object => {
      if (Number.isSafeInteger(object.sizeBytes)) bytes += object.sizeBytes
      else bytesComplete = false
      return [
        object.path,
        Number.isSafeInteger(object.sizeBytes) ? object.sizeBytes : null,
        /^sha256:[a-f0-9]{64}$/.test(object.sha256 || '') ? object.sha256 : null,
      ]
    })
  return { total: raw.length, digest: canonicalObjectsDigest(records), bytes: bytesComplete ? bytes : null }
}

function receiptObjectsDigest(files) {
  const records = files
    .filter(file => file.name !== 'descriptor.json')
    .map(file => [
      typeof file.repositoryPath === 'string' && file.repositoryPath ? file.repositoryPath : file.name,
      Number.isSafeInteger(file.sizeBytes) ? file.sizeBytes : null,
      /^sha256:[a-f0-9]{64}$/.test(file.sha256 || '') ? file.sha256 : null,
    ])
  return canonicalObjectsDigest(records)
}

/**
 * 备份登记时持久化的全量对象证据（总数、规范化摘要、非 descriptor 字节
 * 合计），不改 DB：新版本证据随终态事件 payload_json 原样落库且内容
 * 不可变；旧版本事件没有证据时，完整（未截断）对象快照可按同一投影
 * 计算。仅剩 file_count+2 结构数量时不足以判定截断回执完成（无摘要），
 * 截断回执如实拒绝；证据互相矛盾时同样返回 null。
 */
function versionObjectsEvidence(db, version) {
  const structural = version.provider === 'local-fs' && Number.isSafeInteger(version.file_count)
    ? version.file_count + 2 : null
  const event = db.prepare(`SELECT payload_json FROM run_events WHERE run_id=? AND event_type IN (${VERSION_SUCCESS_EVENT_TYPES.map(() => '?').join(',')}) ORDER BY sequence LIMIT 1`)
    .get(version.run_id, ...VERSION_SUCCESS_EVENT_TYPES)
  let objectsTotal = null
  let objectsDigest = null
  let objectsBytes = null
  if (event) {
    try {
      const payload = JSON.parse(event.payload_json)
      if (Number.isSafeInteger(payload?.objectsTotal) && payload.objectsTotal >= 0) objectsTotal = payload.objectsTotal
      if (/^sha256:[a-f0-9]{64}$/.test(String(payload?.objectsDigest || ''))) objectsDigest = payload.objectsDigest
      if (Number.isSafeInteger(payload?.objectsBytes) && payload.objectsBytes >= 0) objectsBytes = payload.objectsBytes
    } catch { /* 证据不可读按缺失处理，截断回执将被拒绝 */ }
  }
  // 旧版本没有事件证据时，完整未截断快照按同一投影补齐证据（保留原
  // 完整历史快照兼容）。事件与快照的 total/digest/bytes 任一冲突都判为
  // 证据矛盾：一律拒绝，绝不能因矛盾退回 null 而让未截断回执绕过核对。
  let contradiction = false
  if (!version.objects_truncated) {
    const raw = rawObjects(version)
    if (raw.length > 0) {
      const snapshot = snapshotObjectsEvidence(raw)
      if (objectsTotal !== null && objectsTotal !== snapshot.total) contradiction = true
      if (objectsDigest !== null && snapshot.digest !== null && objectsDigest !== snapshot.digest) contradiction = true
      if (objectsBytes !== null && snapshot.bytes !== null && objectsBytes !== snapshot.bytes) contradiction = true
      objectsTotal = objectsTotal ?? snapshot.total
      objectsDigest = objectsDigest ?? snapshot.digest
      objectsBytes = objectsBytes ?? snapshot.bytes
    }
  }
  if (objectsTotal !== null && structural !== null && objectsTotal !== structural) contradiction = true
  if (contradiction) return { contradiction: true }
  return { total: objectsTotal ?? structural, digest: objectsDigest, bytes: objectsBytes }
}

function mappedObject(raw, version, coordinates) {
  if (!raw || typeof raw !== 'object' || typeof raw.id !== 'string') return null
  let filePath = raw.path
  if (version.provider !== 'local-fs') {
    // A relative descriptor/object entry belongs to the immutable package.
    // Any other stored path is already an opaque plugin coordinate and is
    // preserved exactly; without packageNaming there is no provable path.
    if (coordinates.packageNaming && /^(?:descriptor\.json|objects\/(?:manifest-)?[a-f0-9]{64}\.bin)$/.test(raw.path || '')) {
      const packagePath = cloudPackagePath(coordinates.packageNaming, version.run_id, version.created_at)
      filePath = `${packagePath}/${raw.path}`
    } else if (!coordinates.packageNaming && !/^(?:descriptor\.json|objects\/(?:manifest-)?[a-f0-9]{64}\.bin)$/.test(raw.path || '')) {
      filePath = raw.path
    } else if (coordinates.packageNaming) {
      return null
    } else {
      return null
    }
  }
  try {
    return {
      id: raw.id, name: downloadPath(raw.name || path.posix.basename(filePath), '对象名称'), path: downloadPath(filePath),
      ...(Number.isSafeInteger(raw.sizeBytes) && raw.sizeBytes >= 0 ? { sizeBytes: raw.sizeBytes } : {}),
      ...(/^sha256:[a-f0-9]{64}$/.test(raw.sha256 || '') ? { sha256: raw.sha256 } : {}),
      ...(raw.kind ? { kind: raw.kind } : {}),
    }
  } catch { return null }
}

function trustedObjects(version, coordinates) {
  const objects = []
  const raw = rawObjects(version)
  let mappedRaw = 0
  for (const item of raw) {
    const mapped = mappedObject(item, version, coordinates)
    if (mapped) { objects.push(mapped); mappedRaw += 1 }
  }
  if (coordinates.packageNaming && version.provider !== 'local-fs') {
    const packagePath = cloudPackagePath(coordinates.packageNaming, version.run_id, version.created_at)
    objects.unshift({ id: `package:${version.id}`, kind: 'zip', name: path.posix.basename(packagePath), path: packagePath })
  }
  const descriptorPath = version.provider === 'local-fs' ? `versions/${version.run_id}/descriptor.json`
    : coordinates.packageNaming ? `${cloudPackagePath(coordinates.packageNaming, version.run_id, version.created_at)}/descriptor.json` : null
  if (descriptorPath && !objects.some(item => item.path === descriptorPath)) {
    objects.push({ id: `descriptor:${version.id}`, kind: 'descriptor', name: 'descriptor.json', path: descriptorPath })
  }
  return { objects, objectsComplete: (version.provider !== 'local-fs' && Boolean(coordinates.packageNaming)) || (raw.length > 0 && mappedRaw === raw.length && !version.objects_truncated) }
}

export function downloadObjectsForVersion(db, version) {
  try {
    const coordinates = versionOperationCoordinates(db, version)
    const result = trustedObjects(version, coordinates)
    // 本地批次索引不完整（清单过大截断或历史快照缺失）时返回空白名单：
    // 前端据此只提供整批下载；中心同时在创建恢复时拒绝显式 files。
    // 整批 includeObjects 下载在内部仍使用可信 descriptor 入口并逐对象核验。
    if (version.provider === 'local-fs' && !result.objectsComplete) {
      return {
        objects: [], objectPaths: [], objectsComplete: false,
        objectLocationReason: '批次对象索引不完整（清单过大已截断或缺少完整定位快照）；只能整批下载，不支持按对象选择',
      }
    }
    return { ...result, objectPaths: result.objects.map(item => item.path), ...(result.objectsComplete ? {} : { objectLocationReason: '旧批次缺少完整对象定位快照；只能选择已明确登记的对象' }) }
  } catch {
    return { objects: [], objectPaths: [], objectsComplete: false, objectLocationReason: '历史对象坐标缺失或不可解析，不能推断下载位置' }
  }
}

function normalizeRestoreDownloadFiles(db, version, coordinates, input) {
  const trust = trustedObjects(version, coordinates)
  const trusted = trust.objects
  let includeObjects = false
  let values = input
  // 中心只对“用户显式选择对象”执行索引完整性门槛；默认整批入口
  // （local-fs descriptor.json + includeObjects）不依赖对象快照完整性。
  const explicitFiles = values !== undefined && values !== null
  if (values === undefined || values === null) {
    if (version.provider === 'local-fs') {
      const descriptor = trusted.find(item => item.path === `versions/${version.run_id}/descriptor.json`)
      values = [{ objectId: descriptor.id }]
      includeObjects = true
    } else if (coordinates.packageNaming) values = [{ objectId: `package:${version.id}` }]
    else throw new ApiError(409, 'FILES_REQUIRED', '旧版多对象云批次必须明确选择已登记的对象，中心不会猜造全部对象清单')
  }
  // 索引不完整的本地批次拒绝单选：截断/缺失的对象快照不是权威白名单，
  // 按 client 请求路径放行会绕开可信定位；只保留整批 includeObjects 下载。
  if (explicitFiles && version.provider === 'local-fs' && !trust.objectsComplete) {
    throw new ApiError(409, 'OBJECT_INDEX_INCOMPLETE', '批次对象索引不完整（清单过大已截断或缺少完整定位快照），仅支持整批下载')
  }
  if (!Array.isArray(values) || values.length < 1 || values.length > 500) throw new ApiError(400, 'DOWNLOAD_FILES_INVALID', 'files 必须包含 1 到 500 个对象')
  const files = values.map(item => {
    const object = typeof item === 'string' ? { objectId: item } : item
    if (!object || typeof object !== 'object' || Array.isArray(object)) throw new ApiError(400, 'DOWNLOAD_FILES_INVALID', '下载对象条目无效')
    const objectId = object.objectId || object.id
    const selected = objectId ? trusted.find(candidate => candidate.id === objectId)
      : object.path ? trusted.find(candidate => candidate.path === object.path) : null
    if (!selected) throw new ApiError(409, 'OBJECT_LOCATION_REQUIRED', '对象不在该批次的可信定位快照中，不能按客户端路径下载')
    for (const key of ['name', 'path', 'sizeBytes', 'sha256']) {
      if (object[key] !== undefined && selected[key] !== undefined && object[key] !== selected[key]) {
        throw new ApiError(409, 'OBJECT_SNAPSHOT_MISMATCH', `对象 ${selected.id} 的 ${key} 与中心快照不一致`)
      }
    }
    if (version.provider !== 'local-fs' && selected.path) {
      const artifact = parseCloudArtifactPath(selected.path)
      if (artifact.runId && artifact.runId !== version.run_id) throw new ApiError(409, 'RUN_IDENTITY_MISMATCH', '下载对象不属于所选批次')
      if (artifact.format === 'zip') {
        const expected = cloudPackagePath(coordinates.packageNaming, version.run_id, version.created_at)
        if (artifact.packagePath !== expected) throw new ApiError(409, 'RUN_IDENTITY_MISMATCH', 'ZIP 路径与批次不可变命名快照不一致')
      }
    }
    return { name: selected.name, path: selected.path, ...(selected.sizeBytes !== undefined ? { sizeBytes: selected.sizeBytes } : {}), ...(selected.sha256 !== undefined ? { sha256: selected.sha256 } : {}) }
  })
  if (new Set(files.map(file => file.name)).size !== files.length) throw new ApiError(409, 'OBJECT_NAME_CONFLICT', '下载对象落盘名称不能重复')
  if (includeObjects && (files.length !== 1 || files[0].name !== 'descriptor.json')) throw new ApiError(400, 'DOWNLOAD_FILES_INVALID', '完整本地批次展开必须以 descriptor.json 为入口')
  const expectedFiles = includeObjects
    ? trusted.map(item => ({ name: item.kind === 'descriptor' ? 'descriptor.json' : item.path, path: item.path, ...(item.sizeBytes !== undefined ? { sizeBytes: item.sizeBytes } : {}), ...(item.sha256 !== undefined ? { sha256: item.sha256 } : {}) }))
    : files
  return { files, includeObjects, expectedFiles, expectedComplete: includeObjects ? trust.objectsComplete : true }
}

export function createDownloadRestore(db, auth, versionId, body, requestId) {
  const version = scopedVersion(db, auth, versionId)
  if (version.deleted_at) throw new ApiError(409, 'VERSION_DELETED', '备份批次已删除，不能下载')
  const account = scopedAccount(db, auth, version.target_account_id)
  requireEnabledAccountProvider(db, account)
  if (account.provider !== version.provider) throw new ApiError(409, 'ACCOUNT_SNAPSHOT_MISMATCH', '批次 Provider 与当前账号不一致')
  requirePermission(db, auth, 'restore.create', { nodeId: version.node_id, accountId: account.id, taskId: version.task_id })
  const coordinates = versionOperationCoordinates(db, version)
  assertCurrentAccountMatchesSnapshot(account, coordinates)
  const original = db.prepare('SELECT * FROM nodes WHERE id=?').get(version.node_id)
  let node
  if (body.targetNodeId !== undefined) {
    node = scopedNode(db, auth, body.targetNodeId)
  } else if (original && !original.deleted_at && original.enabled && original.download_root) node = original
  else throw new ApiError(409, 'TARGET_NODE_REQUIRED', '原节点不可用或未上报下载目录，请明确选择目标节点')
  if (!node.enabled || node.deleted_at) throw new ApiError(409, 'NODE_DISABLED', '目标节点不可用于新下载')
  requirePermission(db, auth, 'restore.create', { nodeId: node.id })
  if (!node.download_root) throw new ApiError(409, 'DOWNLOAD_ROOT_REQUIRED', '目标节点尚未上报可写备份下载目录；请配置 AGENT_DOWNLOAD_ROOT 并重启 Agent')
  const targetPath = body.targetPath === undefined
    ? `batch-${version.id.replace(/[^A-Za-z0-9._-]/g, '_')}` : validateRelativePath(body.targetPath)
  if (targetPath.length > 256 || targetPath.split('/').length > 8) throw new ApiError(400, 'UNSAFE_PATH', '下载批次目录最长 256 字符且最多 8 层')
  const { files, includeObjects, expectedFiles, expectedComplete } = normalizeRestoreDownloadFiles(db, version, coordinates, body.files)
  const id = randomUUID()
  const commandId = randomUUID()
  const timestamp = nowIso()
  const persist = () => {
  // 事务内复核批次仍在且未进入删除中：删除在途时不得新发起下载恢复，
  // 避免下载一个可能随即被删除回执置删的批次（幂等事务与直接入口共用）。
  const current = db.prepare('SELECT * FROM backup_sets WHERE id=?').get(version.id)
  if (!current || current.deleted_at) throw new ApiError(409, 'VERSION_DELETED', '备份批次已删除，不能下载')
  if (activeDeletion(db, version.id)) {
    throw new ApiError(409, 'DELETE_IN_PROGRESS', '版本已有进行中的删除命令，不能发起下载恢复')
  }
  db.prepare(`INSERT INTO restore_jobs(
      id,organization_id,version_id,task_id,node_id,target_path,operation,target_root,files_json,status,operator_user_id,created_at,updated_at
    ) VALUES(?,?,?,?,?,?,?,?,?,'排队中',?,?,?)`).run(id, node.organization_id, version.id, version.task_id, node.id,
      targetPath, 'download', node.download_root, JSON.stringify(files), auth.user.id, timestamp, timestamp)
    db.prepare(`INSERT INTO commands(id,node_id,run_id,restore_job_id,type,payload_json,created_at) VALUES(?,?,NULL,?,'RESTORE_DOWNLOAD',?,?)`)
      .run(commandId, node.id, id, JSON.stringify({
        restoreJobId: id, versionId: version.id, runId: version.run_id, taskId: version.task_id,
        targetPath, targetRoot: node.download_root, downloadOnly: true, files, expectedFiles, expectedComplete, ...(includeObjects ? { includeObjects: true } : {}),
        subdirectory: coordinates.subdirectory, provider: version.provider, accountId: version.target_account_id,
        targetAccountId: version.target_account_id,
        rootRef: version.provider === 'local-fs' && coordinates.subdirectory ? path.posix.join(coordinates.rootRef, coordinates.subdirectory) : coordinates.rootRef,
        repositoryRoot: version.provider === 'local-fs' && coordinates.subdirectory ? path.posix.join(coordinates.rootRef, coordinates.subdirectory) : coordinates.rootRef,
        config: coordinates.config,
        authGeneration: coordinates.config.authGeneration, namePath: coordinates.config.namePath,
        accountSnapshot: coordinates.accountSnapshot, task: coordinates.taskSnapshot, taskSnapshot: coordinates.taskSnapshot,
        versionSnapshot: coordinates.versionSnapshot,
        ...(coordinates.packageNaming ? { packageNaming: coordinates.packageNaming } : {}),
        ...(coordinates.nodeName ? { nodeName: coordinates.nodeName } : {}), ...(coordinates.accountName ? { accountName: coordinates.accountName } : {}),
        taskName: coordinates.taskName, credentialVersion: account.credential_version,
      }), timestamp)
    audit(db, auth, '发起批次只下载恢复', id, requestId, '已受理', { versionId: version.id, targetNodeId: node.id, targetRoot: node.download_root, targetPath, files })
    return { restoreJob: restoreDto(db.prepare('SELECT * FROM restore_jobs WHERE id=?').get(id)), commandId }
  }
  return db.isTransaction === true ? persist() : transaction(db, persist)
}

export function listRestoreJobs(db, auth, query = {}) {
  const parameters = [auth.user.organizationId]
  const owner = auth.user.role === 'admin' ? '' : ' AND t.owner_user_id=?'
  if (owner) parameters.push(auth.user.id)
  let taskFilter = ''
  if (query.taskId) { taskFilter = ' AND r.task_id=?'; parameters.push(query.taskId) }
  const rows = db.prepare(`SELECT r.* FROM restore_jobs r JOIN backup_tasks t ON t.id=r.task_id
    WHERE r.organization_id=?${owner}${taskFilter} ORDER BY r.created_at DESC,r.id DESC LIMIT 500`).all(...parameters)
  return { items: rows.map(restoreDto), nextCursor: null, hasMore: false }
}

function validDownloadTargetDir(row, payload) {
  if (typeof payload.targetDir !== 'string' || !path.posix.isAbsolute(payload.targetDir)
    || path.posix.normalize(payload.targetDir) !== payload.targetDir) {
    throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '下载目录必须是规范化绝对路径')
  }
  const relative = path.posix.relative(row.target_root, payload.targetDir)
  const suffix = relative.startsWith(`${row.target_path}-`) ? relative.slice(row.target_path.length + 1) : ''
  if (relative !== row.target_path && !/^[2-9]\d*$/.test(suffix)) {
    throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '下载目录不在确认的独立批次目录范围')
  }
  return payload.targetDir
}

function validDownloadedFiles(row, commandPayload, payload, { partial = false, evidence = null } = {}) {
  if (!Array.isArray(payload.files) || payload.files.length < 1 || payload.files.length > 10000) throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '下载回执必须包含非空文件清单')
  const targetDir = validDownloadTargetDir(row, payload)
  const expected = new Map((commandPayload.expectedFiles || commandPayload.files || []).map(file => [file.name, file]))
  const expanded = commandPayload.includeObjects === true
  const truncated = payload.filesTruncated === true
  if (truncated && !expanded) {
    throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '只有整批展开下载的完成回执允许携带截断标记')
  }
  const hasExpansionSnapshot = expanded && expected.size > 1 && commandPayload.expectedComplete === true
  const names = new Set()
  const files = payload.files.map(file => {
    const name = downloadPath(file?.name, '下载回执文件名')
    if (names.has(name)) throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '下载回执包含重复文件')
    names.add(name)
    const expectedFile = expected.get(name)
    if (!expectedFile && (hasExpansionSnapshot || !expanded || !(name === 'manifest.json' || name.startsWith('objects/')))) {
      throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', `下载回执包含请求范围外文件：${name}`)
    }
    if (typeof file?.path !== 'string' || file.path !== path.posix.join(targetDir, name)) {
      throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '下载回执路径必须位于实际批次目录且与文件名一致')
    }
    if (!Number.isSafeInteger(file.sizeBytes) || file.sizeBytes < 0 || !/^sha256:[a-f0-9]{64}$/.test(file.sha256 || '')) {
      throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '下载回执大小或摘要无效')
    }
    // 本地整批展开回执的 repositoryPath 必须与已校验的 name 一致
    //（descriptor 除外），防止用仓库路径字段伪造证据投影键。
    if (expanded && commandPayload.provider === 'local-fs' && name !== 'descriptor.json'
      && file.repositoryPath !== undefined && file.repositoryPath !== name) {
      throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', `下载回执仓库路径与对象名不一致：${name}`)
    }
    if (expectedFile?.sizeBytes !== undefined && expectedFile.sizeBytes !== file.sizeBytes
      || expectedFile?.sha256 !== undefined && expectedFile.sha256 !== file.sha256) {
      throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '下载回执与请求文件的大小或摘要不一致')
    }
    return {
      name, path: file.path, sizeBytes: file.sizeBytes, sha256: file.sha256,
      ...(typeof file.repositoryPath === 'string' && file.repositoryPath ? { repositoryPath: file.repositoryPath } : {}),
    }
  })
  // 失败回执只做诊断性部分校验（见调用方），完成回执在下方分类校验。
  if (!partial) {
    if (expanded) {
      // 事件与快照/结构证据矛盾时一律拒绝，未截断回执也不得绕过核对。
      if (evidence?.contradiction) {
        throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '批次的整批对象证据互相矛盾，拒绝判定下载完成')
      }
      // 描述符必达：整批展开的入口对象必须首先回报，前缀从 descriptor 开始。
      if (files[0]?.name !== 'descriptor.json') {
        throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '整批展开回执必须首先回报 descriptor.json')
      }
      // 已知前缀的顺序与范围：已回报的登记对象必须是期望顺序的前缀，
      // 且在回执中的相对顺序与期望一致。
      const expectedOrder = [...expected.keys()]
      let cutSeen = false
      for (const name of expectedOrder) {
        if (names.has(name)) {
          if (cutSeen) throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', `下载回执对象超出已知前缀范围：${name}`)
        } else {
          cutSeen = true
        }
      }
      const reportedExpected = files.filter(file => expected.has(file.name)).map(file => file.name)
      if (reportedExpected.join('\n') !== expectedOrder.filter(name => names.has(name)).join('\n')) {
        throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '下载回执的已知对象顺序与登记顺序不一致')
      }
      // 展开顺序 = 登记前缀 + 未登记尾部：已登记对象一旦让位于未登记
      // 对象，其后不得再出现已登记对象。
      let seenUnregistered = false
      for (const file of files) {
        if (expected.has(file.name)) {
          if (seenUnregistered) {
            throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', `已登记对象出现在未登记对象之后：${file.name}`)
          }
        } else {
          seenUnregistered = true
        }
      }
      if (truncated) {
        // 整批截断回执：完成与否必须核对备份登记时持久化的全量对象证据
        // （总数+摘要），不采信下载期自报总数；仅剩结构数量（file_count+2）
        // 不足以判定完成，证据缺失或不可核对时如实拒绝。
        if (!evidence || !Number.isSafeInteger(evidence.total) || !evidence.digest) {
          throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '截断回执缺少可核验的整批对象证据摘要，拒绝判定完成')
        }
        if (!Number.isSafeInteger(payload.filesTotal) || payload.filesTotal !== evidence.total) {
          throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', `截断回执文件总数与整批对象证据（${evidence.total}）不一致`)
        }
        if (!Number.isSafeInteger(payload.filesOmitted) || payload.filesOmitted < 1
          || files.length + payload.filesOmitted !== payload.filesTotal
          || files.length >= payload.filesTotal) {
          throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '截断回执必须携带正数省略数量且与文件总数一致')
        }
        if (payload.filesDigest !== evidence.digest) {
          throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '截断回执对象证据摘要与备份登记时不一致')
        }
        if (files.length < 2) throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '完整旧格式批次不能只回报 descriptor.json')
      } else {
        for (const name of expected.keys()) if (!names.has(name)) throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', `下载回执缺少请求文件：${name}`)
        if (files.length < 2) throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '完整旧格式批次不能只回报 descriptor.json')
        // 备份索引截断而回执未截断时，同样核对完整数量与从回执重算的
        // 证据摘要：只收前缀不得判定成功。
        if (evidence) {
          if (Number.isSafeInteger(evidence.total) && files.length !== evidence.total) {
            throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', `回执文件数（${files.length}）与整批对象证据（${evidence.total}）不一致`)
          }
          if (evidence.digest && receiptObjectsDigest(files) !== evidence.digest) {
            throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '回执重算对象证据摘要与备份登记时不一致')
          }
        }
      }
    } else {
      for (const name of expected.keys()) if (!names.has(name)) throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', `下载回执缺少请求文件：${name}`)
    }
  }
  return files
}

export function updateDownloadRestoreForAck(db, command, body) {
  const row = db.prepare("SELECT * FROM restore_jobs WHERE id=? AND operation='download'").get(command.restore_job_id)
  const commandPayload = JSON.parse(command.payload_json || '{}')
  if (!row || commandPayload.restoreJobId !== row.id || command.node_id !== row.node_id) throw new ApiError(409, 'DOWNLOAD_ACK_ORPHAN', '只下载 ACK 没有对应恢复作业')
  const payload = body.payload || {}
  const timestamp = nowIso()
  if (body.status === 'ACCEPTED') {
    db.prepare("UPDATE restore_jobs SET status='下载中',started_at=COALESCE(started_at,?),progress_json=?,updated_at=? WHERE id=?")
      .run(timestamp, JSON.stringify(payload.progress || {}), timestamp, row.id)
    return
  }
  if (payload.restoreJobId !== undefined && payload.restoreJobId !== row.id || payload.versionId !== undefined && payload.versionId !== row.version_id) {
    throw new ApiError(409, 'DOWNLOAD_ACK_MISMATCH', '下载 ACK 作业或批次身份不匹配')
  }
  if (body.status === 'UNKNOWN') {
    db.prepare("UPDATE restore_jobs SET status='结果未知',error_json=?,updated_at=? WHERE id=?")
      .run(JSON.stringify(safeOperationError(payload.error, 'DOWNLOAD_UNKNOWN')), timestamp, row.id)
    return
  }
  if (body.status === 'FAILED') {
    // 失败回执单独校验：只做诊断性的部分文件校验，不判定完成，
    // 成功截断回执不再先经过 partial 路径而被误拒。
    const partial = Array.isArray(payload.files) && payload.files.length
      ? validDownloadedFiles(row, commandPayload, payload, { partial: true }) : []
    db.prepare("UPDATE restore_jobs SET status='失败',result_json=?,error_json=?,finished_at=?,updated_at=? WHERE id=?")
      .run(JSON.stringify({ files: partial, targetDir: partial.length ? payload.targetDir : null }), JSON.stringify(safeOperationError(payload.error, 'DOWNLOAD_FAILED')), timestamp, timestamp, row.id)
    return
  }
  if (body.status !== 'COMPLETED') throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '只下载 ACK 状态无效')
  if (payload.restoreJobId !== row.id || payload.versionId !== row.version_id) throw new ApiError(409, 'DOWNLOAD_ACK_MISMATCH', '下载完成必须明确绑定作业与批次')
  const expanded = commandPayload.includeObjects === true
  const truncated = payload.filesTruncated === true
  // 证据在判定完成时读取：备份登记事件或完整快照持久化的全量对象总数、
  // 规范化摘要与非 descriptor 字节合计（无 DB 变更）。截断与未截断回执
  // 都需要核对，前缀不得冒充全量。
  const evidence = expanded
    ? versionObjectsEvidence(db, db.prepare('SELECT * FROM backup_sets WHERE id=?').get(row.version_id)) : null
  const files = validDownloadedFiles(row, commandPayload, payload, { evidence })
  const prefixBytes = files.reduce((total, file) => total + file.sizeBytes, 0)
  if (truncated) {
    // 截断回执的总字节是全量字节数，不得小于已回报前缀合计。
    if (!Number.isSafeInteger(payload.bytesTotal) || payload.bytesTotal < prefixBytes) {
      throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '截断回执的总字节数必须是不少于已回报文件合计的整数')
    }
  } else if (payload.bytesTotal !== prefixBytes) {
    throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '下载完成必须返回一致的总字节数')
  }
  // 备份期证据带非 descriptor 字节合计时，总字节必须等于证据合计加上
  // 回执中 descriptor 的实际大小；不允许把前缀字节误存为总字节。
  const descriptorBytes = files.find(file => file.name === 'descriptor.json')?.sizeBytes ?? null
  if (Number.isSafeInteger(evidence?.bytes) && descriptorBytes !== null
    && payload.bytesTotal !== evidence.bytes + descriptorBytes) {
    throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '回执总字节数与整批对象证据的字节合计不一致')
  }
  const bytesTotal = truncated ? payload.bytesTotal : prefixBytes
  db.prepare("UPDATE restore_jobs SET status='已完成',result_json=?,progress_json='{}',error_json=NULL,finished_at=?,updated_at=? WHERE id=?")
    .run(JSON.stringify({
      files, targetDir: payload.targetDir, bytesTotal,
      ...(truncated ? {
        filesTruncated: true,
        filesTotal: payload.filesTotal,
        filesOmitted: Number.isSafeInteger(payload.filesOmitted) ? payload.filesOmitted : null,
        ...(payload.filesDigest ? { filesDigest: payload.filesDigest } : {}),
      } : {}),
    }), timestamp, timestamp, row.id)
}

export function createRestore(db, auth, versionId, body, requestId) {
  // §11.7 旧恢复入口（暂存/只下载）拒绝原文件选择参数混入：mode=original、
  // paths、manifestDigest、selectionDigest 只属于专用 restore-originals 入口。
  if (body?.mode === 'original' || body?.operation === 'original'
    || body?.paths !== undefined || body?.manifestDigest !== undefined || body?.selectionDigest !== undefined) {
    throw new ApiError(400, 'RESTORE_OPERATION_INVALID', '原文件恢复参数不能混入旧恢复入口，请使用 POST /api/v1/backup-sets/:id/restore-originals')
  }
  if (body?.mode === 'download' || body?.operation === 'download') return createDownloadRestore(db, auth, versionId, body, requestId)
  if (body?.mode !== undefined || body?.operation !== undefined) throw new ApiError(400, 'RESTORE_OPERATION_INVALID', '恢复操作仅支持旧暂存恢复或 mode=download')
  const version = scopedVersion(db, auth, versionId)
  if (version.deleted_at) throw new ApiError(409, 'VERSION_DELETED', '备份版本已删除，不能发起恢复')
  const account = scopedAccount(db, auth, version.target_account_id)
  requireEnabledAccountProvider(db, account)
  requirePermission(db, auth, 'restore.create', { nodeId: version.node_id })
  requirePermission(db, auth, 'restore.create', { accountId: account.id })
  // 删除命令在途（排队/送达/受理）时拒绝新恢复，避免恢复一个可能随即
  // 被删除回执置删的版本；结果未知（UNKNOWN）无在途命令，抢救下载保留。
  if (activeDeletion(db, version.id)) {
    throw new ApiError(409, 'DELETE_IN_PROGRESS', '版本已有进行中的删除命令，不能发起恢复')
  }
  if (account.provider !== version.provider) throw new ApiError(409, 'ACCOUNT_SNAPSHOT_MISMATCH', '版本 Provider 与当前账号不一致')
  if (version.verification !== '强核验') throw new ApiError(409, 'VERIFICATION_REQUIRED', '仅允许恢复强核验版本')
  const coordinates = versionOperationCoordinates(db, version)
  assertCurrentAccountMatchesSnapshot(account, coordinates)
  const node = account.provider === 'local-fs'
    ? scopedNode(db, auth, version.node_id)
    : selectOnlineNode(db, auth, { permission: 'restore.create', accountId: account.id })
  // 控制面只验证协议路径；Agent 必须在自己的 staging root 再次拒绝非空目录、
  // 符号链接逃逸与生产覆盖，中心不能假装能检查远端文件系统。
  const targetPath = validateRelativePath(body.targetPath)
  const id = randomUUID()
  const commandId = randomUUID()
  const timestamp = nowIso()
  db.prepare(`INSERT INTO restore_jobs(id,organization_id,version_id,task_id,node_id,target_path,operation,status,operator_user_id,created_at,updated_at)
    VALUES(?,?,?,?,?,?, 'staging','等待节点受理',?,?,?)`).run(id, node.organization_id, version.id, version.task_id, node.id, targetPath, auth.user.id, timestamp, timestamp)
  db.prepare(`INSERT INTO commands(id,node_id,restore_job_id,type,payload_json,created_at) VALUES(?,?,?,'RESTORE',?,?)`)
    .run(commandId, node.id, id, JSON.stringify({
      restoreJobId: id,
      versionId: version.id,
      runId: version.run_id,
      taskId: version.task_id,
      targetPath,
      subdirectory: coordinates.subdirectory,
      provider: version.provider,
      accountId: version.target_account_id,
      targetAccountId: version.target_account_id,
      rootRef: coordinates.rootRef,
      config: coordinates.config,
      authGeneration: coordinates.config.authGeneration,
      namePath: coordinates.config.namePath,
      accountSnapshot: coordinates.accountSnapshot,
      task: coordinates.taskSnapshot,
      taskSnapshot: coordinates.taskSnapshot,
      versionSnapshot: coordinates.versionSnapshot,
      ...(coordinates.packageNaming ? { packageNaming: coordinates.packageNaming } : {}),
      ...(coordinates.nodeName ? { nodeName: coordinates.nodeName } : {}),
      ...(coordinates.accountName ? { accountName: coordinates.accountName } : {}),
      taskName: coordinates.taskName,
      credentialVersion: account.credential_version,
    }), timestamp)
  audit(db, auth, '发起暂存恢复', id, requestId, '待复核')
  return { restoreJob: restoreDto(db.prepare('SELECT * FROM restore_jobs WHERE id=?').get(id)), commandId }
}

export function restoreDto(row) {
  const parse = (value, fallback) => { try { return value ? JSON.parse(value) : fallback } catch { return fallback } }
  return {
    id: row.id, versionId: row.version_id, taskId: row.task_id, targetNodeId: row.node_id,
    operation: row.operation || 'legacy', downloadOnly: row.operation === 'download',
    targetPath: row.target_path, targetRoot: row.target_root || null, status: row.status, reviewed: Boolean(row.reviewed),
    files: parse(row.files_json, []), result: parse(row.result_json, null), progress: parse(row.progress_json, {}), error: parse(row.error_json, null),
    conclusion: row.conclusion, note: row.note, createdAt: row.created_at, startedAt: row.started_at, finishedAt: row.finished_at, updatedAt: row.updated_at || row.created_at,
  }
}

export function reviewRestore(db, auth, restoreId, body, requestId) {
  return transaction(db, () => {
    const restore = scopedRestore(db, auth, restoreId)
    if (restore.operation === 'download') throw new ApiError(409, 'REVIEW_NOT_APPLICABLE', '只下载恢复无需人工复核')
    if (restore.status !== '待人工复核' || restore.reviewed) throw new ApiError(409, 'REVIEW_NOT_READY', '恢复任务尚未进入待人工复核状态')
    if (typeof body.conclusion !== 'string' || body.conclusion.length > 100) throw new ApiError(400, 'VALIDATION_ERROR', 'conclusion 必须是 PASS 或 FAIL')
    const conclusion = body.conclusion.trim()
    if (!['PASS', 'FAIL'].includes(conclusion)) throw new ApiError(400, 'INVALID_REVIEW_CONCLUSION', 'conclusion 仅支持 PASS 或 FAIL')
    const passed = conclusion === 'PASS'
    db.prepare('UPDATE restore_jobs SET reviewed=1,conclusion=?,note=?,status=?,finished_at=? WHERE id=?')
      .run(conclusion, String(body.note || '').slice(0, 4000), passed ? '已完成' : '复核未通过', nowIso(), restore.id)
    audit(db, auth, '人工复核恢复', restore.id, requestId)
    queueRecoveryAlertDeliveries(db, restore.id)
    return { restoreJob: restoreDto(db.prepare('SELECT * FROM restore_jobs WHERE id=?').get(restore.id)) }
  })
}

export function updateRetention(db, auth, taskId, body, requestId) {
  return transaction(db, () => {
    const task = scopedTask(db, auth, taskId)
    const retention = { keepLast: body.keepLast, minDays: body.minDays, protectLatest: body.protectLatest }
    if (!Number.isInteger(retention.keepLast) || retention.keepLast < 1 || retention.keepLast > 10000
      || !Number.isInteger(retention.minDays) || retention.minDays < 0 || retention.minDays > 36500
      || typeof retention.protectLatest !== 'boolean') throw new ApiError(400, 'INVALID_RETENTION', '保留策略无效')
    db.prepare('UPDATE backup_tasks SET retention_json=?,updated_at=? WHERE id=?').run(JSON.stringify(retention), nowIso(), task.id)
    audit(db, auth, '修改保留策略', task.id, requestId)
    return { taskId: task.id, ...retention, updatedAt: nowIso() }
  })
}
