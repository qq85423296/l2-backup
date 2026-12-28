import { parseJson } from '../lib/json.js'
import { scheduleText } from '../lib/time.js'
import { buildUserAlerts, getNotificationSubscriptions, listNotificationChannels } from './user-alerts.js'
import { FIXED_BACKUP_DIRECTORY, getProviderDefinition } from './provider-registry.js'
import { historicalPackageTarget, snapshotEncryptionDto, templatePackageTarget } from './package-targets.js'
import { accountDefaultBackupDirectory, defaultBackupDirectory } from './organization-settings.js'
import { nodeDto as coreNodeDto } from './admin.js'
import { downloadObjectsForVersion } from './control.js'
import { activeGatewayGrants, gatewayLocalNodeId, hasActiveGatewayGrant } from './gateway-access.js'

function placeholders(rows) { return rows.map(() => '?').join(',') }
function scoped(rows, ids) { return ids.length ? rows : [] }

function nodeIds(db, auth) {
  const rows = auth.user.role === 'admin'
    ? db.prepare(`SELECT id FROM nodes WHERE organization_id=? AND deleted_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM meta WHERE key='internal_node_id' AND value=nodes.id) ORDER BY name`).all(auth.user.organizationId)
    : db.prepare(`SELECT id FROM nodes n WHERE n.organization_id=? AND n.owner_user_id=? AND n.deleted_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM meta WHERE key='internal_node_id' AND value=n.id) ORDER BY n.name`)
      .all(auth.user.organizationId, auth.user.id)
  const ids = rows.map(row => row.id)
  const gatewayNodeId = gatewayLocalNodeId(db)
  if (gatewayNodeId && hasActiveGatewayGrant(db, auth.user.id) && !ids.includes(gatewayNodeId)) {
    const node = db.prepare('SELECT id FROM nodes WHERE id=? AND organization_id=? AND deleted_at IS NULL')
      .get(gatewayNodeId, auth.user.organizationId)
    if (node) ids.push(node.id)
  }
  return ids
}

function bytes(value) {
  if (value === null || value === undefined) return '未知'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let number = Number(value)
  let index = 0
  while (number >= 1024 && index < units.length - 1) { number /= 1024; index += 1 }
  return `${index ? number.toFixed(1) : number} ${units[index]}`
}

function duration(run) {
  if (!run.started_at) return '等待回执'
  if (!run.finished_at) return run.status === 'UNKNOWN' ? '未知' : '进行中'
  const seconds = Math.max(0, Math.round((Date.parse(run.finished_at) - Date.parse(run.started_at)) / 1000))
  return `${Math.floor(seconds / 60)} 分 ${seconds % 60} 秒`
}

const runStatus = {
  QUEUED: ['排队中', 'info'], RUNNING: ['运行中', 'primary'], SUCCEEDED: ['成功', 'success'],
  FAILED: ['失败', 'danger'], CANCELLED: ['已取消', 'neutral'], UNKNOWN: ['结果未知', 'danger'],
}

function historicalNodeName(db, nodes, id) {
  return nodes.get(id)?.name || db.prepare('SELECT name FROM nodes WHERE id=?').get(id)?.name || '已删除节点'
}

function availableProviderDefinition(db, pluginId) {
  try { return getProviderDefinition(db, pluginId) } catch { return null }
}

export function buildWorkspace(db, auth) {
  const ids = nodeIds(db, auth)
  const marks = placeholders(ids)
  const gatewayNodeId = gatewayLocalNodeId(db)
  const gatewayRoots = gatewayNodeId ? activeGatewayGrants(db, auth.user.id).map(row => row.path) : []
  const nodes = ids.length ? db.prepare(`SELECT * FROM nodes WHERE id IN (${marks}) ORDER BY name`).all(...ids).map(node => {
    const dto = coreNodeDto(db, node)
    if (gatewayNodeId && node.id === gatewayNodeId) {
      const taskNames = auth.user.role === 'admin'
        ? db.prepare('SELECT name FROM backup_tasks WHERE node_id=? AND deleted_at IS NULL ORDER BY name').all(node.id)
        : db.prepare('SELECT name FROM backup_tasks WHERE node_id=? AND owner_user_id=? AND deleted_at IS NULL ORDER BY name').all(node.id, auth.user.id)
      dto.sourceRoots = gatewayRoots.slice()
      dto.roots = gatewayRoots.slice()
      dto.associatedTaskNames = taskNames.map(row => row.name)
      dto.associatedTaskCount = taskNames.length
    }
    return dto
  }) : []
  const accountRows = auth.user.role === 'admin'
    ? db.prepare('SELECT * FROM storage_accounts WHERE organization_id=? AND deleted_at IS NULL ORDER BY name').all(auth.user.organizationId)
    : db.prepare('SELECT * FROM storage_accounts WHERE organization_id=? AND owner_user_id=? AND deleted_at IS NULL ORDER BY name')
      .all(auth.user.organizationId, auth.user.id)
  const nodeMapForAccounts = new Map(nodes.map(node => [node.id, db.prepare('SELECT * FROM nodes WHERE id=?').get(node.id)]))
  const accounts = accountRows.map(account => {
    const external = account.provider !== 'local-fs'
    const definition = availableProviderDefinition(db, account.provider)
    const independentPlugin = external && (definition?.capabilities?.nodeBinding ?? 'none') === 'none'
    const accountNodeIds = independentPlugin || !ids.length ? []
      : db.prepare(`SELECT node_id FROM storage_account_nodes WHERE account_id=? AND node_id IN (${marks})`).all(account.id, ...ids).map(row => row.node_id)
    const boundNodes = accountNodeIds.map(id => nodeMapForAccounts.get(id)).filter(Boolean)
    const healthy = external
      ? ['active', 'manual-test-ready'].includes(account.status) && Boolean(account.credential_ciphertext) && Boolean(definition?.runtimeEnabled)
      : boundNodes.length > 0 && boundNodes.every(node => node.enabled && node.last_heartbeat
        && Date.now() - Date.parse(node.last_heartbeat) < 120000 && node.provider_status === '可用')
    const config = parseJson(account.config_json, {})
    const provider = db.prepare('SELECT enabled FROM provider_definitions WHERE driver=?').get(account.provider)
      || db.prepare('SELECT enabled FROM provider_plugin_configs WHERE id=?').get(account.provider)
    return {
      id: account.id, name: account.name, provider: account.provider, status: account.provider_disabled_at ? '类型已停用' : account.status === 'revoked' ? '授权已失效' : healthy ? '可用' : '授权待核查', tone: healthy && !account.provider_disabled_at ? 'success' : 'warning',
      accountStatus: account.status, providerEnabled: Boolean(provider?.enabled), authGeneration: Number(config.authGeneration || 0),
      manualOnly: false, ownerUserId: account.owner_user_id || null, profile: config.profile || null,
      authorizationId: config.currentAuthId || null,
      ...(external ? { fixedBackupDirectory: accountDefaultBackupDirectory(config) } : {}),
      root: account.root, rootRef: account.root, namePath: config.namePath || null,
      quota: '未上报', used: '未统计', lastCheck: boundNodes.map(node => node.last_heartbeat).filter(Boolean).sort().at(-1) || (external ? '按插件授权状态核查' : '待节点检查'),
      refresh: external ? '凭据由中心加密保管，按插件授权状态核查' : '本地路径无需凭据刷新',
      sharedWith: independentPlugin ? '独立存储空间' : auth.user.role === 'admin' ? '按节点绑定' : '当前授权节点', nodeIds: accountNodeIds,
    }
  })
  const nodeMap = new Map(nodes.map(node => [node.id, node]))
  const accountMap = new Map(accounts.map(account => [account.id, account]))
  const allTaskRows = (auth.user.role === 'admin'
    ? db.prepare('SELECT * FROM backup_tasks WHERE organization_id=? ORDER BY created_at DESC').all(auth.user.organizationId)
    : db.prepare('SELECT * FROM backup_tasks WHERE organization_id=? AND owner_user_id=? ORDER BY created_at DESC').all(auth.user.organizationId, auth.user.id))
  const taskRows = allTaskRows.filter(task => !task.deleted_at)
  const tasks = taskRows.map(task => {
    const sourcePaths = parseJson(task.source_paths, [])
    const retention = parseJson(task.retention_json, {})
    const account = accountMap.get(task.target_account_id)
    const nodeName = nodeMap.get(task.node_id)?.name || '未知节点'
    const packageTarget = account && account.provider !== 'local-fs'
      ? templatePackageTarget({
        nodeName,
        accountName: account.name,
        taskName: task.name,
        encrypted: Boolean(task.encrypted),
        ...(task.encryption_legacy === 1 ? { encryptionLegacy: true } : {}),
      }, account.namePath || FIXED_BACKUP_DIRECTORY)
      : null
    const revisionDefault = account && account.provider !== 'local-fs'
      ? parseJson(db.prepare('SELECT config_json FROM backup_task_revisions WHERE task_id=? ORDER BY revision ASC LIMIT 1').get(task.id)?.config_json || '{}', {}).defaultBackupDirectory
      : null
    const targetRoot = revisionDefault || account?.root
    return {
      id: task.id, name: task.name, nodeId: task.node_id, nodeName: historicalNodeName(db, nodeMap, task.node_id), ownerUserId: task.owner_user_id || null,
      taskType: task.task_type,
      source: sourcePaths.join(' · '), sourcePaths, targetAccountId: task.target_account_id,
      target: packageTarget ? packageTarget.target : (account ? `${account.provider} ${targetRoot}${task.subdirectory ? `/${task.subdirectory}` : ''}` : '未知账号'),
      ...(packageTarget || {}),
      encrypted: Boolean(task.encrypted),
      ...(task.encryption_legacy === 1 ? { encryptionLegacy: true } : {}),
      schedule: scheduleText(parseJson(task.schedule_json, {})), configStatus: task.config_status,
      nextRun: task.enabled ? (task.next_run || '等待调度计算') : (task.config_status === '待应用' ? '配置应用后计算' : '已暂停，不自动调度'),
      plannedNextRun: task.planned_next_run || '无计划', lastResult: task.last_result, lastTone: task.last_tone,
      lastSuccess: task.last_success || '尚无成功版本', enabled: Boolean(task.enabled), manualOnly: Boolean(task.manual_only), verification: task.verification,
      retention: `最近 ${retention.keepLast} 份，至少 ${retention.minDays} 天`, package: task.package, timezone: task.timezone,
      desiredVersion: task.desired_version, appliedVersion: task.applied_version,
      retentionPolicy: retention, scheduleConfig: parseJson(task.schedule_json, {}), subdirectory: task.subdirectory,
      filters: parseJson(task.filters_json || '{}', {}),
    }
  })
  const taskMap = new Map(allTaskRows.map(task => [task.id, task]))
  const runRows = (auth.user.role === 'admin'
    ? db.prepare('SELECT r.* FROM backup_runs r JOIN backup_tasks t ON t.id=r.task_id WHERE r.organization_id=? ORDER BY r.created_at DESC LIMIT 200').all(auth.user.organizationId)
    : db.prepare('SELECT r.* FROM backup_runs r JOIN backup_tasks t ON t.id=r.task_id WHERE r.organization_id=? AND t.owner_user_id=? ORDER BY r.created_at DESC LIMIT 200').all(auth.user.organizationId, auth.user.id))
  const runs = runRows.map(run => {
    const [status, tone] = runStatus[run.status] || ['结果未知', 'danger']
    const logs = db.prepare('SELECT event_type,occurred_at FROM run_events WHERE run_id=? ORDER BY sequence DESC LIMIT 20').all(run.id)
      .reverse().map(event => `${event.occurred_at} ${event.event_type}`)
    const accountSnapshot = parseJson(run.account_snapshot_json, {})
    const packageTarget = accountSnapshot.packageNaming ? historicalPackageTarget(run, accountSnapshot) : null
    return {
      id: run.id, taskId: run.task_id, taskName: taskMap.get(run.task_id)?.name || '未知任务', nodeId: run.node_id,
      nodeName: historicalNodeName(db, nodeMap, run.node_id), startedAt: run.started_at || run.created_at,
      targetAccountId: run.target_account_id, provider: run.provider, accountSnapshot,
      ...snapshotEncryptionDto(accountSnapshot),
      ...(packageTarget || {}),
      initiatorUserId: run.initiator_user_id || null, manualOnly: Boolean(run.manual_only),
      duration: duration(run), stage: run.stage, status, tone, verification: run.verification,
      size: bytes(run.size_bytes), files: run.file_count === null ? '未知' : String(run.file_count),
      trigger: run.trigger_type === 'manual-test' ? '手动测试' : run.trigger_type === 'manual' ? '手动执行' : '计划执行', message: run.message, logs,
    }
  })
  const versionRows = (auth.user.role === 'admin'
    ? db.prepare('SELECT v.* FROM backup_sets v JOIN backup_tasks t ON t.id=v.task_id WHERE t.organization_id=? AND v.deleted_at IS NULL ORDER BY v.created_at DESC,v.id DESC').all(auth.user.organizationId)
    : db.prepare('SELECT v.* FROM backup_sets v JOIN backup_tasks t ON t.id=v.task_id WHERE t.organization_id=? AND t.owner_user_id=? AND v.deleted_at IS NULL ORDER BY v.created_at DESC,v.id DESC').all(auth.user.organizationId, auth.user.id))
  const versions = versionRows.map(version => {
    const accountSnapshot = parseJson(version.account_snapshot_json, {})
    const packageTarget = accountSnapshot.packageNaming ? historicalPackageTarget(version, accountSnapshot) : null
    const historicalTask = taskMap.get(version.task_id)
    const taskDeleted = Boolean(historicalTask?.deleted_at)
    const objectDto = downloadObjectsForVersion(db, version)
    const { objects, objectPaths, objectsComplete } = objectDto
    return {
      id: version.id, taskId: version.task_id, taskName: historicalTask?.name || '未知任务', nodeId: version.node_id,
      nodeName: historicalNodeName(db, nodeMap, version.node_id), createdAt: version.created_at, size: bytes(version.size_bytes),
      files: String(version.file_count), verification: version.verification, tone: 'success', locked: Boolean(version.locked),
      taskDeleted, expires: version.locked ? '锁定保护' : taskDeleted ? '任务已删除，版本保留至手动删除' : '按保留策略评估', summary: version.summary, runId: version.run_id,
      targetAccountId: version.target_account_id, provider: version.provider, accountSnapshot,
      objects, objectPaths, objectsComplete,
      ...(objectDto.objectLocationReason ? { objectLocationReason: objectDto.objectLocationReason } : {}),
      ...snapshotEncryptionDto(accountSnapshot),
      ...(packageTarget || {}),
      manifest: parseJson(version.manifest_json, []).map(item => ({ path: String(item.path || ''), files: String(item.files ?? item.fileCount ?? ''), size: typeof item.size === 'string' ? item.size : bytes(item.sizeBytes) })),
    }
  })
  const recoveryRows = (auth.user.role === 'admin'
    ? db.prepare('SELECT r.* FROM restore_jobs r JOIN backup_tasks t ON t.id=r.task_id WHERE r.organization_id=? ORDER BY r.created_at DESC').all(auth.user.organizationId)
    : db.prepare('SELECT r.* FROM restore_jobs r JOIN backup_tasks t ON t.id=r.task_id WHERE r.organization_id=? AND t.owner_user_id=? ORDER BY r.created_at DESC').all(auth.user.organizationId, auth.user.id))
  const recovery = recoveryRows.map(item => {
    const operator = db.prepare('SELECT name FROM users WHERE id=?').get(item.operator_user_id)?.name || '未知用户'
    const version = versionRows.find(row => row.id === item.version_id)
    const tone = item.status === '已完成' ? 'success' : ['失败', '恢复失败', '复核未通过', '结果未知'].includes(item.status) ? 'danger' : 'warning'
    return {
      id: item.id, versionId: item.version_id, versionLabel: version ? `${version.created_at} · ${version.verification}` : item.version_id,
      operation: item.operation || 'legacy', downloadOnly: item.operation === 'download',
      taskName: taskMap.get(item.task_id)?.name || '已删除任务', targetNodeId: item.node_id, targetNode: historicalNodeName(db, nodeMap, item.node_id),
      path: item.target_path, targetRoot: item.target_root || null, status: item.status, tone, startedAt: item.started_at || item.created_at, finishedAt: item.finished_at || '',
      files: parseJson(item.files_json, []), result: parseJson(item.result_json, null), error: parseJson(item.error_json, null),
      operator, reviewed: Boolean(item.reviewed),
      checks: [
        { label: '强核验版本门槛', result: '通过', detail: '仅 Agent 提交的强核验版本可创建恢复' },
        { label: '独立暂存目录', result: item.status === '等待节点受理' ? '待执行' : '已请求', detail: '禁止绝对路径、路径穿越和非空目录覆盖' },
        { label: '业务可用性', result: item.reviewed ? '人工确认' : '待确认', detail: item.note || 'Agent 完成不等于业务恢复成功' },
      ],
      timeline: [{ time: item.created_at, title: '创建恢复意图', detail: '中心已持久化命令，等待真实 Agent 回执', tone: 'info' }],
    }
  })
  const retention = taskRows.map(task => {
    const policy = parseJson(task.retention_json, {})
    const versionsForTask = versionRows.filter(version => version.task_id === task.id)
    const cutoff = Date.now() - policy.minDays * 86400000
    const candidateCount = versionsForTask.filter((version, index) => !version.locked && index >= policy.keepLast
      && Date.parse(version.created_at) < cutoff && !(policy.protectLatest && index === 0)).length
    return {
      taskId: task.id, taskName: task.name, keepLast: policy.keepLast, minDays: policy.minDays,
      protectLatest: Boolean(policy.protectLatest), lockedCount: versionsForTask.filter(version => version.locked).length,
      candidateCount, updatedAt: task.updated_at,
      desiredVersion: task.desired_version, appliedVersion: task.applied_version,
      enabled: Boolean(task.enabled), configStatus: task.config_status,
    }
  })
  const alerts = buildUserAlerts(db, auth, { limit: 100 })
  const sessions = db.prepare('SELECT * FROM sessions WHERE user_id=? AND revoked_at IS NULL AND expires_at>? ORDER BY last_active DESC')
    .all(auth.user.id, new Date().toISOString()).map(session => ({
      id: session.id, device: session.device || '未知浏览器', ip: session.ip, lastActive: session.id === auth.session.id ? '当前会话' : session.last_active,
      current: session.id === auth.session.id,
    }))
  const activityRows = auth.user.role === 'admin'
    ? db.prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 200').all()
    : db.prepare('SELECT * FROM audit_logs WHERE actor_id=? ORDER BY created_at DESC LIMIT 200').all(auth.user.id)
  const activities = activityRows.map(item => ({ id: item.id, time: item.created_at, action: item.action, resource: item.resource, result: item.result, requestId: item.request_id }))
  return {
    defaultBackupDirectory: defaultBackupDirectory(db, auth.user.organizationId),
    gateway: gatewayNodeId ? {
      enabled: true,
      localNodeId: gatewayRoots.length ? gatewayNodeId : null,
      authorizedPaths: gatewayRoots.slice(),
      storageAccountId: db.prepare('SELECT account_id FROM gateway_local_storage WHERE user_id=?').get(auth.user.id)?.account_id || null,
    } : null,
    profile: {
      name: auth.user.name, email: auth.user.email, organization: '默认组织', role: auth.user.role,
      scope: auth.user.role === 'admin' ? `全部资源 · ${ids.length} 个节点` : `我的资源 · ${ids.length} 个节点`,
    },
    nodes: scoped(nodes, ids), accounts, tasks, runs, versions, recovery, retention, alerts, sessions, activities,
    channels: listNotificationChannels(db, auth).items,
    subscriptions: getNotificationSubscriptions(db, auth),
  }
}
