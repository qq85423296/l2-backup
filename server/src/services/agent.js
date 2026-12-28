import { createHash, randomUUID } from 'node:crypto'
import { ApiError } from '../lib/errors.js'
import { canonicalize } from '../lib/json.js'
import { randomToken, sha256 } from '../lib/crypto.js'
import { nowIso, transaction } from '../db.js'
import { nextScheduledRun } from '../lib/time.js'
import { runDto, updateDownloadRestoreForAck } from './control.js'
import { ensureRecoveryEvidenceSchema } from './recovery-evidence.js'
import { updateScanPreviewForAck } from './scan-previews.js'
import { queueRunAlertDeliveries, queueRecoveryAlertDeliveries } from './user-alerts.js'
import { updateStorageBrowseForAck } from './storage-browser.js'
import { updateStorageAuthorizationForAck } from './storage-auth.js'
import { updateStorageDownloadForAck } from './storage-download.js'
import { accountAuthGeneration, snapshotForAccount } from './storage-common.js'
import { getProviderDefinition } from './provider-registry.js'
import { credentialForAccount, importAccountCredential } from './storage-vault.js'
import { enqueueTaskRetentionCleanup, updateBackupDeleteForAck } from './backup-delete.js'
import { finalizeResourceDeletionForVersionAck, resumeNodeDeletions, updateNodeUninstallForAck } from './resource-deletions.js'
import { updateStoragePreviewForAck } from './storage-preview.js'
import { updateSourceBrowseForAck } from './source-directories.js'
import { updateStorageFolderForAck } from './storage-folders.js'
import { updateCloudWorkspaceForAck } from './cloud-workspace.js'
import { updateStorageUploadForAck } from './storage-upload.js'
import { updateOriginalRestoreForAck } from './original-restore.js'

const COMMAND_TERMINAL = new Set(['COMPLETED', 'FAILED', 'UNKNOWN', 'CANCELLED'])
const RUN_TERMINAL = new Set(['SUCCEEDED', 'FAILED', 'CANCELLED'])
const SUCCESS_EVENTS = new Set(['RUN_SUCCEEDED', 'RUN_COMPLETED', 'TARGET_COMMITTED', 'SUCCEEDED'])

export function enroll(db, body) {
  if (body.protocolVersion !== '1.0') throw new ApiError(400, 'PROTOCOL_UNSUPPORTED', '仅支持 protocolVersion 1.0')
  const token = String(body.enrollmentToken || '')
  if (!token) throw new ApiError(401, 'ENROLLMENT_INVALID', '注册令牌无效或已使用')
  const nonce = body.enrollmentNonce
  if (nonce !== undefined && (typeof nonce !== 'string' || !/^[a-f0-9]{64}$/.test(nonce))) {
    throw new ApiError(400, 'ENROLLMENT_NONCE_INVALID', '注册恢复凭据必须是 32 字节随机十六进制字符串')
  }
  return transaction(db, () => {
    const enrollment = db.prepare('SELECT * FROM enrollment_tokens WHERE token_hash=?').get(sha256(token))
    if (!enrollment || enrollment.node_id !== body.nodeId || (!enrollment.used_at && enrollment.expires_at <= nowIso())) {
      throw new ApiError(401, 'ENROLLMENT_INVALID', '注册令牌无效或已使用')
    }
    const node = db.prepare('SELECT * FROM nodes WHERE id=?').get(body.nodeId)
    if (!node || !node.enabled || node.deleted_at) throw new ApiError(403, 'NODE_DISABLED', '节点不可注册')
    if (node.approval === 'manual' && node.status === '待审批') throw new ApiError(403, 'NODE_APPROVAL_REQUIRED', '节点尚未完成人工准入审批，不能注册')
    // A persisted client secret makes a lost response recoverable without storing
    // the bearer credential. The current hash also fences revoked/rotated attempts.
    const agentToken = nonce === undefined ? randomToken(48) : createHash('sha256')
      .update(JSON.stringify(['agent-enrollment/1', node.id, token, nonce])).digest('base64url')
    if (enrollment.used_at) {
      if (nonce === undefined || node.agent_token_hash !== sha256(agentToken)) {
        throw new ApiError(401, 'ENROLLMENT_INVALID', '注册令牌无效或已使用')
      }
    } else {
      const consumed = db.prepare('UPDATE enrollment_tokens SET used_at=? WHERE id=? AND used_at IS NULL').run(nowIso(), enrollment.id)
      if (consumed.changes !== 1) throw new ApiError(401, 'ENROLLMENT_INVALID', '注册令牌无效或已使用')
      db.prepare("UPDATE nodes SET agent_token_hash=?,status='待注册',last_heartbeat=NULL,updated_at=? WHERE id=?")
        .run(sha256(agentToken), nowIso(), node.id)
    }
    return {
      agentToken,
      node: { id: node.id, name: node.name, sourceRoots: JSON.parse(node.source_roots) },
      configVersion: node.config_version,
      protocolVersion: '1.0',
    }
  })
}

export function authenticateAgent(db, req, body) {
  const header = String(req.headers.authorization || '')
  const match = header.match(/^Bearer ([A-Za-z0-9_-]{20,})$/)
  if (!match) throw new ApiError(401, 'AGENT_AUTH_REQUIRED', '需要 Agent Bearer 凭据')
  const node = db.prepare('SELECT * FROM nodes WHERE agent_token_hash=?').get(sha256(match[1]))
  if (!node || !node.enabled || node.deleted_at) throw new ApiError(401, 'AGENT_AUTH_REQUIRED', 'Agent 凭据无效或已撤销')
  if (!body.nodeId || body.nodeId !== node.id) throw new ApiError(403, 'NODE_IDENTITY_MISMATCH', 'body.nodeId 与认证节点不一致')
  return node
}

function finiteMetric(value, { integer = false, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (value === null || value === undefined) return null
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > max || (integer && !Number.isSafeInteger(value))) return null
  return value
}

function normalizeMetrics(value, receivedAt) {
  if (value === null) return { value: null, sampledAt: null }
  if (!value || typeof value !== 'object' || Array.isArray(value)) return { value: null, sampledAt: null }
  const sampledAt = typeof value.sampledAt === 'string' && Number.isFinite(Date.parse(value.sampledAt)) ? new Date(value.sampledAt).toISOString() : receivedAt
  const result = { sampledAt }
  if (value.cpu && typeof value.cpu === 'object') {
    result.cpu = {
      usagePercent: finiteMetric(value.cpu.usagePercent, { max: 100 }),
      ...(typeof value.cpu.model === 'string' ? { model: value.cpu.model.slice(0, 300) } : {}),
      cores: finiteMetric(value.cpu.cores, { integer: true, max: 4096 }),
    }
  }
  if (value.memory && typeof value.memory === 'object') {
    result.memory = { usedBytes: finiteMetric(value.memory.usedBytes, { integer: true }), totalBytes: finiteMetric(value.memory.totalBytes, { integer: true }) }
  }
  if (value.system && typeof value.system === 'object') {
    result.system = {
      ...(typeof value.system.platform === 'string' ? { platform: value.system.platform.slice(0, 100) } : {}),
      ...(typeof value.system.arch === 'string' ? { arch: value.system.arch.slice(0, 100) } : {}),
      uptimeSeconds: finiteMetric(value.system.uptimeSeconds),
      ...(typeof value.system.container === 'boolean' ? { container: value.system.container } : {}),
    }
  }
  if (Array.isArray(value.disks)) {
    result.disks = value.disks.slice(0, 64).filter(item => item && typeof item.mount === 'string' && pathPosixAbsolute(item.mount))
      .map(item => ({ mount: item.mount.slice(0, 1024), usedBytes: finiteMetric(item.usedBytes, { integer: true }), totalBytes: finiteMetric(item.totalBytes, { integer: true }) }))
  }
  if (value.network && typeof value.network === 'object') {
    result.network = { rxBytesPerSecond: finiteMetric(value.network.rxBytesPerSecond), txBytesPerSecond: finiteMetric(value.network.txBytesPerSecond) }
  }
  return { value: result, sampledAt }
}

function pathPosixAbsolute(value) {
  return typeof value === 'string' && value.startsWith('/') && !value.includes('\0') && value.length <= 1024
}

function normalizeDownloadRoot(value) {
  return pathPosixAbsolute(value) ? value : null
}

// Signature unchanged versus the previous route wiring: heartbeat(db, node, body).
// The runtime plugin distribution declaration (pluginSync) is composed onto the
// response by the route in app.js, which owns the server config.
export function heartbeat(db, node, body) {
  if (body.protocolVersion !== '1.0') throw new ApiError(400, 'PROTOCOL_UNSUPPORTED', '仅支持 protocolVersion 1.0')
  if (typeof body.provider?.type !== 'string' || !/^[a-z][a-z0-9-]{0,63}$/.test(body.provider.type)
    || typeof body.provider.status !== 'string') {
    throw new ApiError(400, 'PROVIDER_INVALID', '心跳必须报告有效的 Provider ID 与状态')
  }
  const configVersion = parseVersion(body.configVersion)
  const appliedVersion = parseVersion(body.appliedVersion)
  const receivedAt = nowIso()
  const metrics = body.metrics === undefined ? undefined : normalizeMetrics(body.metrics, receivedAt)
  const downloadRoot = body.downloadRoot === undefined ? undefined : normalizeDownloadRoot(body.downloadRoot)
  const hostname = typeof body.hostname === 'string' ? body.hostname.slice(0, 300) : node.host
  db.prepare(`UPDATE nodes SET status=CASE WHEN EXISTS(
      SELECT 1 FROM resource_delete_requests r WHERE r.resource_type='node' AND r.resource_id=nodes.id AND r.status='PENDING'
    ) THEN '删除中' ELSE '在线' END,
    agent_version=?,host=?,provider_type=?,provider_status=?,last_heartbeat=?,applied_version=MAX(applied_version,?),
    metrics_json=?,metrics_sampled_at=?,metrics_received_at=?,download_root=?,updated_at=? WHERE id=?`)
    .run(String(body.agentVersion || '').slice(0, 100), hostname, body.provider.type, body.provider.status.slice(0, 100), receivedAt, appliedVersion ?? 0,
      metrics === undefined ? node.metrics_json : (metrics.value ? JSON.stringify(metrics.value) : null),
      metrics === undefined ? node.metrics_sampled_at : metrics.sampledAt,
      metrics === undefined ? node.metrics_received_at : receivedAt,
      downloadRoot === undefined ? node.download_root : downloadRoot, receivedAt, node.id)
  return {
    accepted: true, serverTime: receivedAt, configVersion, appliedVersion,
    cancelledRuns: db.prepare(`SELECT id AS runId, task_id AS taskId FROM backup_runs
      WHERE node_id=? AND cancel_requested=1 AND status IN ('QUEUED','RUNNING','UNKNOWN')
      ORDER BY created_at LIMIT 100`).all(node.id),
  }
}

function parseVersion(value) {
  if (value === undefined) return null
  if (!Number.isSafeInteger(value) || value < 0) throw new ApiError(400, 'VERSION_INVALID', '配置版本必须是非负安全整数')
  return value
}

export function pullConfig(db, node) {
  const tasks = db.prepare(`SELECT * FROM backup_tasks WHERE node_id=? AND deleted_at IS NULL AND (apply_requested=1 OR applied_version>0) ORDER BY created_at`).all(node.id)
  return {
    configVersion: node.config_version,
    validUntil: new Date(Date.now() + 72 * 60 * 60 * 1000).toISOString(),
    tasks: tasks.map(task => {
      const account = db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(task.target_account_id)
      if (!account || account.deleted_at) throw new ApiError(409, 'ACCOUNT_NOT_FOUND', '任务目标账号不存在或已删除')
      const snapshot = snapshotForAccount(account, null)
      return {
        id: task.id, name: task.name, taskType: task.task_type, sourcePaths: JSON.parse(task.source_paths), targetAccountId: task.target_account_id,
        provider: account.provider, account: snapshot, accountSnapshot: snapshot,
        manualOnly: Boolean(task.manual_only),
        subdirectory: task.subdirectory, schedule: JSON.parse(task.schedule_json), verification: task.verification,
        package: task.package, encrypted: Boolean(task.encrypted),
        ...(task.encryption_legacy === 1 ? { encryptionLegacy: true } : {}),
        retention: JSON.parse(task.retention_json), filters: JSON.parse(task.filters_json || '{}'), timezone: task.timezone,
        configVersion: task.desired_version, enabled: Boolean(task.enabled), applyRequested: Boolean(task.apply_requested),
        nextRun: task.next_run, plannedNextRun: task.planned_next_run,
      }
    }),
  }
}

export function ackConfig(db, node, body) {
  if (!['APPLIED', 'REJECTED'].includes(body.status)) throw new ApiError(400, 'ACK_STATUS_INVALID', '配置 ACK 状态无效')
  const configVersion = parseVersion(body.configVersion)
  return transaction(db, () => {
    const task = db.prepare('SELECT * FROM backup_tasks WHERE id=? AND node_id=?').get(body.taskId, node.id)
    if (!task) throw new ApiError(404, 'TASK_NOT_FOUND', '任务不存在或不属于认证节点')
    if (task.desired_version !== configVersion) throw new ApiError(409, 'CONFIG_VERSION_CONFLICT', 'ACK 配置版本不是当前期望版本')
    if (body.status === 'APPLIED') {
      // 配置应用保留用户原来的启用状态；ACK 后按最新计划恢复下次执行时间。
      const nextRun = task.enabled && !task.manual_only
        ? nextScheduledRun(JSON.parse(task.schedule_json), task.timezone)
        : null
      db.prepare("UPDATE backup_tasks SET applied_version=?,config_status='已应用',next_run=?,planned_next_run=?,last_result='配置已应用',last_tone='success',updated_at=? WHERE id=?")
        .run(configVersion, nextRun, nextRun, nowIso(), task.id)
      db.prepare('UPDATE nodes SET applied_version=MAX(applied_version,?),updated_at=? WHERE id=?').run(configVersion, nowIso(), node.id)
    } else {
      const reason = String(body.reason || '未提供具体原因').slice(0, 1000)
      db.prepare("UPDATE backup_tasks SET apply_requested=0,config_status='待应用',enabled=0,next_run=NULL,last_result=?,last_tone='danger',updated_at=? WHERE id=?")
        .run(`配置被拒绝：${reason}`, nowIso(), task.id)
    }
    return { accepted: true, taskId: task.id, status: body.status, reason: body.status === 'REJECTED' ? String(body.reason || '').slice(0, 1000) : undefined }
  })
}

function commandAccountId(payload) {
  return payload?.accountId || payload?.targetAccountId || null
}

function commandAuthGeneration(payload) {
  return payload?.config?.authGeneration ?? payload?.accountSnapshot?.authGeneration
    ?? payload?.task?.account?.authGeneration ?? payload?.authGeneration
}

function cloudCommandAccount(db, command, payload) {
  if (command.type === 'CLOUD_AUTH') return null
  const accountId = commandAccountId(payload)
  if (!accountId) return null
  const account = db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(accountId)
  if (!account || account.deleted_at || account.provider === 'local-fs') {
    const pluginId = payload.pluginId || payload.provider || null
    if (pluginId && pluginId !== 'local-fs') throw new ApiError(409, 'ACCOUNT_NOT_FOUND', '插件命令对应存储账号不可用')
    return null
  }
  // A verified definition is required before credentials leave the vault.
  getProviderDefinition(db, account.provider)
  if (payload.provider !== undefined && payload.provider !== account.provider) {
    throw new ApiError(409, 'ACCOUNT_PROVIDER_MISMATCH', '云命令 Provider 坐标不匹配')
  }
  const generation = commandAuthGeneration(payload)
  if (generation !== undefined && generation !== accountAuthGeneration(account)) {
    throw new ApiError(409, 'ACCOUNT_GENERATION_MISMATCH', '云命令授权代次已过期')
  }
  return account
}

function payloadForAgent(db, command) {
  const payload = JSON.parse(command.payload_json)
  const account = cloudCommandAccount(db, command, payload)
  if (!account) return payload
  const { credential, credentialVersion } = credentialForAccount(db, account.id)
  if (payload.credentialVersion !== credentialVersion) {
    payload.credentialVersion = credentialVersion
    db.prepare('UPDATE commands SET payload_json=? WHERE id=?').run(JSON.stringify(payload), command.id)
  }
  const preservePersistedNaming = command.type === 'RESTORE' || command.type === 'BACKUP_DELETE'
    || Boolean(payload.taskSnapshot || payload.packageNaming || payload.accountSnapshot?.packageNaming)
  if (preservePersistedNaming) return { ...payload, credential, credentialVersion }
  const nodeName = db.prepare('SELECT name FROM nodes WHERE id=?').get(command.node_id)?.name || null
  const taskId = payload.taskId || payload.task?.id || payload.task?.taskId || null
  const taskName = taskId ? db.prepare('SELECT name FROM backup_tasks WHERE id=?').get(taskId)?.name || null : null
  return {
    ...payload,
    accountSnapshot: payload.accountSnapshot || snapshotForAccount(account, null),
    ...(nodeName ? { nodeName } : {}),
    accountName: account.name,
    ...(taskName ? { taskName } : {}),
    credential,
    credentialVersion,
  }
}

function updateCredentialFromAck(db, command, payload) {
  const update = payload?.credentialUpdate
  if (!update) return
  const commandPayload = JSON.parse(command.payload_json || '{}')
  const accountId = commandAccountId(commandPayload)
  const account = accountId ? db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(accountId) : null
  const expectedGeneration = commandAuthGeneration(commandPayload)
  const initialCloudAuth = command.type === 'CLOUD_AUTH'
  if (initialCloudAuth && payload.authRequired !== false) {
    throw new ApiError(409, 'CREDENTIAL_UPDATE_MISMATCH', '授权尚未最终完成，拒绝提前写入凭据')
  }
  const currentGeneration = account ? accountAuthGeneration(account) : -1
  const baseCredentialVersion = account?.credential_version
  const generationMatches = initialCloudAuth
    ? update.authGeneration === expectedGeneration && update.authGeneration === currentGeneration + 1
    : update.authGeneration === expectedGeneration && update.authGeneration === currentGeneration
  const baseMatches = initialCloudAuth
    ? (update.baseCredentialVersion === null || update.baseCredentialVersion === baseCredentialVersion)
    : Number.isSafeInteger(update.baseCredentialVersion) && update.baseCredentialVersion === commandPayload.credentialVersion
  if (!account || account.deleted_at || account.provider === 'local-fs' || update.accountId !== accountId
    || !generationMatches || !baseMatches) {
    throw new ApiError(409, 'CREDENTIAL_UPDATE_MISMATCH', '凭据更新账号、命令、授权代次或基础版本不匹配')
  }
  importAccountCredential(db, accountId, update.credential, {
    baseCredentialVersion: initialCloudAuth ? baseCredentialVersion : update.baseCredentialVersion,
    ...(initialCloudAuth ? {} : { authGeneration: update.authGeneration }),
  })
}

export function pullCommands(db, node) {
  return transaction(db, () => {
    const threshold = new Date(Date.now() - 60000).toISOString()
    const commands = db.prepare(`SELECT * FROM commands WHERE node_id=? AND (status='PENDING' OR (status='DELIVERED' AND leased_at<?))
      AND (NOT EXISTS(SELECT 1 FROM resource_delete_requests r WHERE r.resource_type='node' AND r.resource_id=commands.node_id AND r.status='PENDING')
        OR type IN ('BACKUP_DELETE','UNINSTALL')) ORDER BY created_at LIMIT 100`)
      .all(node.id, threshold)
    for (const command of commands) db.prepare("UPDATE commands SET status='DELIVERED',leased_at=? WHERE id=?").run(nowIso(), command.id)
    return { commands: commands.map(command => ({ id: command.id, type: command.type, payload: payloadForAgent(db, command) })) }
  })
}

export function ackCommand(db, node, commandId, body) {
  if (!['ACCEPTED', 'COMPLETED', 'FAILED', 'UNKNOWN'].includes(body.status)) throw new ApiError(400, 'ACK_STATUS_INVALID', '命令 ACK 状态无效')
  const ackHash = createHash('sha256').update(canonicalize({ status: body.status, message: body.message || '', payload: body.payload || null })).digest('hex')
  return transaction(db, () => {
    const command = db.prepare('SELECT * FROM commands WHERE id=? AND node_id=?').get(commandId, node.id)
    if (!command) throw new ApiError(404, 'COMMAND_NOT_FOUND', '命令不存在或不属于认证节点')
    db.prepare("UPDATE nodes SET status='在线',last_heartbeat=?,updated_at=? WHERE id=?").run(nowIso(), nowIso(), node.id)
    if (command.ack_hash === ackHash && command.status === body.status) return { accepted: true, duplicate: true, commandId }
    if (COMMAND_TERMINAL.has(command.status)) throw new ApiError(409, 'COMMAND_TERMINAL', '命令终态不能被改写')
    db.prepare('UPDATE commands SET status=?,ack_hash=?,message=?,completed_at=? WHERE id=?')
      .run(body.status, ackHash, String(body.message || '').slice(0, 2000), COMMAND_TERMINAL.has(body.status) ? nowIso() : null, command.id)
    const credentialPayload = body.credentialUpdate
      ? { ...(body.payload || {}), credentialUpdate: body.credentialUpdate }
      : body.payload || {}
    updateCredentialFromAck(db, command, credentialPayload)
    if (command.type === 'BACKUP_RUN') {
      updateRunForCommand(db, command.run_id, body)
      queueRunAlertDeliveries(db, command.run_id)
      resumeNodeDeletions(db, node.id)
    }
    else if (command.type === 'UNINSTALL') updateNodeUninstallForAck(db, command, body)
    else if (command.type === 'RESTORE_DOWNLOAD') {
      // §11.7 原文件恢复复用 RESTORE_DOWNLOAD 命令类型，按持久化 payload
      // 的 mode 分流：original 走严格回执校验，旧节点可安全拒绝并结束作业。
      if (JSON.parse(command.payload_json || '{}').mode === 'original') updateOriginalRestoreForAck(db, command, body)
      else updateDownloadRestoreForAck(db, command, body)
      if (['COMPLETED', 'FAILED', 'UNKNOWN'].includes(body.status)) queueRecoveryAlertDeliveries(db, command.restore_job_id)
    }
    else if (command.type === 'RESTORE') updateRestoreForCommand(db, command.restore_job_id, body)
    else if (command.type === 'RECOVERY_EVIDENCE') updateRecoveryEvidenceForAck(db, command, body)
    else if (command.type === 'SCAN_PREVIEW') updateScanPreviewForAck(db, command, body)
    else if (command.type === 'STORAGE_BROWSE') updateStorageBrowseForAck(db, command, body)
    else if (command.type === 'CLOUD_AUTH') updateStorageAuthorizationForAck(db, command, body)
    else if (command.type === 'STORAGE_DOWNLOAD') updateStorageDownloadForAck(db, command, body)
    else if (command.type === 'STORAGE_PREVIEW') updateStoragePreviewForAck(db, command, body)
    else if (command.type === 'SOURCE_BROWSE') updateSourceBrowseForAck(db, command, body)
    else if (command.type === 'STORAGE_FOLDER_CREATE') updateStorageFolderForAck(db, command, body)
    else if (['STORAGE_QUOTA', 'STORAGE_RECYCLE_LIST', 'STORAGE_DOWNLOAD_URL'].includes(command.type)) {
      updateCloudWorkspaceForAck(db, command, body)
    }
    else if (['STORAGE_UPLOAD_PREPARE', 'STORAGE_UPLOAD_COMPLETE'].includes(command.type)) {
      updateStorageUploadForAck(db, command, body)
    }
    else if (command.type === 'BACKUP_DELETE') {
      updateBackupDeleteForAck(db, command, body)
      if (['COMPLETED', 'FAILED', 'UNKNOWN'].includes(body.status)) finalizeResourceDeletionForVersionAck(db, JSON.parse(command.payload_json).versionId)
    }
    // PROVIDER_OPERATION_CONFIRM changes only its own command state. The target
    // backup is advanced by its own ACK and immutable PROVIDER_WAITING events.
    return { accepted: true, duplicate: false, commandId }
  })
}

function updateRunForCommand(db, runId, body) {
  const run = db.prepare('SELECT * FROM backup_runs WHERE id=?').get(runId)
  if (!run || RUN_TERMINAL.has(run.status)) return
  if (body.status === 'ACCEPTED') {
    if (run.status !== 'UNKNOWN') db.prepare("UPDATE backup_runs SET status='RUNNING',stage='Agent 已受理',started_at=COALESCE(started_at,?),message=? WHERE id=?")
      .run(nowIso(), String(body.message || 'Agent 已受理'), run.id)
  } else if (body.status === 'FAILED') {
    if (run.cancel_requested && body.payload?.error?.code === 'CANCELLED') {
      db.prepare("UPDATE backup_runs SET status='CANCELLED',stage='已按取消请求中止',finished_at=?,message=? WHERE id=?")
        .run(nowIso(), String(body.message || 'Agent 已按取消请求中止执行'), run.id)
    } else {
      db.prepare("UPDATE backup_runs SET status='FAILED',stage='Agent 执行失败',finished_at=?,message=? WHERE id=?").run(nowIso(), String(body.message || 'Agent 执行失败'), run.id)
    }
  } else if (body.status === 'UNKNOWN') {
    db.prepare("UPDATE backup_runs SET status='UNKNOWN',stage='结果未知，等待对账',message=? WHERE id=?").run(String(body.message || '命令结果未知'), run.id)
  } else if (body.status === 'COMPLETED') {
    db.prepare("UPDATE backup_runs SET stage='等待终态事件证据',message=? WHERE id=? AND status!='UNKNOWN'")
      .run('命令执行返回完成；仍需连续终态事件和强核验元数据', run.id)
  }
}

function updateRestoreForCommand(db, restoreId, body) {
  const restore = db.prepare('SELECT * FROM restore_jobs WHERE id=?').get(restoreId)
  if (!restore || restore.reviewed || ['已完成', '复核未通过', '恢复失败'].includes(restore.status)) return
  if (body.status === 'ACCEPTED') db.prepare("UPDATE restore_jobs SET status='恢复执行中',started_at=COALESCE(started_at,?) WHERE id=?").run(nowIso(), restore.id)
  if (body.status === 'COMPLETED') db.prepare("UPDATE restore_jobs SET status='待人工复核',started_at=COALESCE(started_at,?),finished_at=? WHERE id=?").run(nowIso(), nowIso(), restore.id)
  if (body.status === 'FAILED') db.prepare("UPDATE restore_jobs SET status='恢复失败',finished_at=? WHERE id=?").run(nowIso(), restore.id)
  if (body.status === 'UNKNOWN') db.prepare("UPDATE restore_jobs SET status='结果未知' WHERE id=?").run(restore.id)
  if (['COMPLETED', 'FAILED', 'UNKNOWN'].includes(body.status)) queueRecoveryAlertDeliveries(db, restore.id)
}

function updateRecoveryEvidenceForAck(db, command, body) {
  ensureRecoveryEvidenceSchema(db)
  const evidence = db.prepare('SELECT * FROM recovery_evidence WHERE command_id=?').get(command.id)
  if (!evidence) throw new ApiError(409, 'EVIDENCE_ACK_ORPHAN', '恢复验证 ACK 没有对应记录')
  const timestamp = nowIso()
  if (body.status === 'ACCEPTED') {
    db.prepare('UPDATE recovery_evidence SET started_at=COALESCE(started_at,?),updated_at=? WHERE id=?').run(timestamp, timestamp, evidence.id)
    return
  }
  if (body.status === 'UNKNOWN') {
    db.prepare('UPDATE recovery_evidence SET updated_at=? WHERE id=?').run(timestamp, evidence.id)
    return
  }
  const payload = body.payload || {}
  if (payload.evidenceId !== evidence.id || payload.restoreJobId !== evidence.restore_job_id) {
    throw new ApiError(409, 'EVIDENCE_ACK_MISMATCH', '恢复验证 ACK 业务坐标不匹配')
  }
  const result = body.status === 'COMPLETED' ? payload.result : 'ERROR'
  if (!['PASS', 'FAIL', 'ERROR'].includes(result)) throw new ApiError(400, 'EVIDENCE_ACK_INVALID', '恢复验证结果无效')
  const report = {
    result,
    report: payload.report || null,
    error: payload.error || null,
    finishedAt: payload.finishedAt || timestamp,
  }
  const reportJson = JSON.stringify(report)
  if (Buffer.byteLength(reportJson) > 1024 * 1024) throw new ApiError(413, 'EVIDENCE_ACK_TOO_LARGE', '恢复验证报告过大')
  db.prepare('UPDATE recovery_evidence SET result=?,report_json=?,finished_at=?,updated_at=? WHERE id=?')
    .run(result, reportJson, timestamp, timestamp, evidence.id)
}

export function receiveEventBatch(db, node, body) {
  if (typeof body.batchId !== 'string' || !body.batchId || body.batchId.length > 128 || !Array.isArray(body.events) || body.events.length > 500) {
    throw new ApiError(400, 'BATCH_INVALID', 'batchId 必填且 events 最多 500 条')
  }
  const requestHash = createHash('sha256').update(canonicalize({ batchId: body.batchId, events: body.events })).digest('hex')
  return transaction(db, () => {
    db.prepare("UPDATE nodes SET status='在线',last_heartbeat=?,updated_at=? WHERE id=?").run(nowIso(), nowIso(), node.id)
    const previous = db.prepare('SELECT * FROM event_batches WHERE node_id=? AND batch_id=?').get(node.id, body.batchId)
    if (previous) {
      if (previous.request_hash !== requestHash) throw new ApiError(409, 'BATCH_ID_CONFLICT', 'batchId 已用于不同内容')
      return JSON.parse(previous.response_json)
    }
    const results = []
    for (const event of body.events) {
      try { results.push(persistEvent(db, node, event)) } catch (error) {
        if (!(error instanceof ApiError)) throw error
        // A conflicting durable event key is a protocol conflict, not a successful
        // per-item rejection. Roll back this batch and retain the original event.
        if (error.code === 'EVENT_SEQUENCE_CONFLICT') throw error
        results.push({ runId: String(event?.runId || ''), sequence: event?.sequence, status: 'REJECTED', reason: error.code })
      }
    }
    const highest = new Map()
    for (const runId of new Set(body.events.map(event => event?.runId).filter(Boolean))) {
      mergeContiguousEvents(db, runId)
      highest.set(runId, highestContiguousSequence(db, runId))
    }
    for (const runId of highest.keys()) {
      queueRunAlertDeliveries(db, runId)
      resumeNodeDeletions(db, node.id)
    }
    const response = {
      results,
      runs: [...highest].map(([runId, sequence]) => ({ runId, highestContiguousSequence: sequence })),
    }
    db.prepare('INSERT INTO event_batches(node_id,batch_id,request_hash,response_json,created_at) VALUES(?,?,?,?,?)')
      .run(node.id, body.batchId, requestHash, JSON.stringify(response), nowIso())
    return response
  })
}

const PROVIDER_WAIT_STATES = new Set(['WAITING_CONFIRMATION', 'WAITING_PROVIDER'])
const PROVIDER_WAIT_COMMANDS = new Set(['CONFIRM_PROVIDER_PLAN', 'REPLAN_PROVIDER_PLAN', 'QUERY_PROVIDER_OPERATION'])
const PROVIDER_SECRET_KEYS = /confirmToken|confirmationToken|masterKey|agentToken|authorizationUrl|localFile|destinationRef|parentRef|csrfToken|totpSecret|password/i

function assertNoProviderSecrets(value) {
  if (!value || typeof value !== 'object') return
  for (const [key, child] of Object.entries(value)) {
    if (PROVIDER_SECRET_KEYS.test(key)) throw new ApiError(400, 'PROVIDER_WAITING_SECRET', '等待事件包含禁止外发的秘密或本地路径字段')
    assertNoProviderSecrets(child)
  }
}

function providerStepName(step) {
  const value = step?.data?.name || step?.name
  if (typeof value !== 'string' || !value || /[/\\\0]/.test(value)) return null
  return value.slice(0, 255)
}

function providerWaitPayload(db, run, payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new ApiError(400, 'EVENT_INVALID', '云盘等待事件格式无效')
  assertNoProviderSecrets(payload)
  const command = db.prepare("SELECT * FROM commands WHERE id=? AND run_id=? AND type='BACKUP_RUN'").get(payload.commandId, run.id)
  const pending = payload.pendingProviderOperation
  if (!command || !pending || pending.runId !== run.id || !PROVIDER_WAIT_STATES.has(payload.waitState)
    || !PROVIDER_WAIT_COMMANDS.has(payload.waitCommand) || !['OBJECTS', 'COMMIT'].includes(pending.phase)
    || typeof pending.operationRef !== 'string' || !pending.operationRef || pending.operationRef.length > 512
    || typeof pending.planHash !== 'string' || !pending.planHash || pending.planHash.length > 512
    || typeof pending.sideEffectState !== 'string' || !pending.sideEffectState || pending.sideEffectState.length > 100
    || (pending.expiresAt !== null && pending.expiresAt !== undefined
      && (typeof pending.expiresAt !== 'string' || !Number.isFinite(Date.parse(pending.expiresAt))))
    || (pending.summary !== null && pending.summary !== undefined && (typeof pending.summary !== 'string' || pending.summary.length > 1000))) {
    throw new ApiError(400, 'PROVIDER_WAITING_INVALID', '云盘等待事件的身份、计划或状态绑定无效')
  }
  const error = payload.error && typeof payload.error === 'object' ? payload.error : {}
  const steps = Array.isArray(error.providerSteps) ? error.providerSteps.slice(0, 500).map((step, index) => ({
    index: Number.isSafeInteger(step?.index) ? step.index : index + 1,
    status: typeof step?.status === 'string' ? step.status.slice(0, 50) : 'UNKNOWN',
    errorCode: typeof step?.errorCode === 'string' ? step.errorCode.slice(0, 100) : null,
    ...(typeof step?.data?.name === 'string' || typeof step?.name === 'string'
      ? { name: String(step?.data?.name || step?.name).slice(0, 255) } : {}),
    ...(typeof step?.renamed === 'boolean' || typeof step?.data?.renamed === 'boolean'
      ? { renamed: Boolean(step?.renamed ?? step?.data?.renamed) } : {}),
  })) : []
  return {
    commandId: command.id,
    taskId: typeof payload.taskId === 'string' ? payload.taskId.slice(0, 200) : undefined,
    versionId: run.id,
    stage: typeof payload.stage === 'string' ? payload.stage.slice(0, 100) : payload.waitState,
    waitState: payload.waitState,
    waitCommand: payload.waitCommand,
    pendingProviderOperation: {
      phase: pending.phase,
      runId: run.id,
      operationRef: pending.operationRef,
      planHash: pending.planHash,
      expiresAt: pending.expiresAt || null,
      sideEffectState: pending.sideEffectState,
      summary: pending.summary || null,
    },
    error: {
      code: typeof error.code === 'string' ? error.code.slice(0, 100) : null,
      providerSteps: steps,
      providerStepsOmitted: Number.isSafeInteger(error.providerStepsOmitted) ? error.providerStepsOmitted : 0,
      providerCounts: error.providerCounts && typeof error.providerCounts === 'object'
        ? Object.fromEntries(['requested', 'completed', 'succeeded', 'failed']
          .filter(key => error.providerCounts[key] === null || Number.isSafeInteger(error.providerCounts[key]))
          .map(key => [key, error.providerCounts[key]]))
        : null,
    },
  }
}

function persistEvent(db, node, event) {
  if (!event || typeof event.runId !== 'string' || !Number.isSafeInteger(event.sequence) || event.sequence < 1
    || typeof event.type !== 'string' || !event.type || typeof event.occurredAt !== 'string' || !Number.isFinite(Date.parse(event.occurredAt))
    || !event.payload || typeof event.payload !== 'object' || Array.isArray(event.payload)) throw new ApiError(400, 'EVENT_INVALID', '事件字段无效')
  const run = db.prepare('SELECT * FROM backup_runs WHERE id=? AND node_id=?').get(event.runId, node.id)
  if (!run) throw new ApiError(404, 'RUN_NOT_FOUND', '运行不存在或不属于认证节点')
  if (SUCCESS_EVENTS.has(event.type)) validateVersionMetadata(event.payload, event.runId)
  const payload = event.type === 'PROVIDER_WAITING' ? providerWaitPayload(db, run, event.payload) : event.payload
  const normalized = { runId: event.runId, sequence: event.sequence, type: event.type, occurredAt: event.occurredAt, payload }
  const eventHash = createHash('sha256').update(canonicalize(normalized)).digest('hex')
  const existing = db.prepare('SELECT * FROM run_events WHERE node_id=? AND run_id=? AND sequence=?').get(node.id, event.runId, event.sequence)
  if (existing) {
    if (existing.event_hash !== eventHash) throw new ApiError(409, 'EVENT_SEQUENCE_CONFLICT', '相同 sequence 不能携带不同内容')
    return { runId: event.runId, sequence: event.sequence, status: 'DUPLICATE' }
  }
  db.prepare(`INSERT INTO run_events(id,node_id,run_id,sequence,event_type,occurred_at,payload_json,event_hash,received_at)
    VALUES(?,?,?,?,?,?,?,?,?)`).run(randomUUID(), node.id, event.runId, event.sequence, event.type, event.occurredAt, canonicalize(payload), eventHash, nowIso())
  return { runId: event.runId, sequence: event.sequence, status: 'ACCEPTED' }
}

export function highestContiguousSequence(db, runId) {
  const rows = db.prepare('SELECT sequence FROM run_events WHERE run_id=? ORDER BY sequence').all(runId)
  let expected = 1
  for (const row of rows) {
    if (row.sequence !== expected) break
    expected += 1
  }
  return expected - 1
}

function mergeContiguousEvents(db, runId) {
  const events = db.prepare('SELECT * FROM run_events WHERE run_id=? ORDER BY sequence').all(runId)
  let expected = 1
  for (const event of events) {
    if (event.sequence !== expected) break
    expected += 1
    applyRunEvent(db, runId, event)
  }
}

function applyRunEvent(db, runId, event) {
  const run = db.prepare('SELECT * FROM backup_runs WHERE id=?').get(runId)
  if (!run || RUN_TERMINAL.has(run.status)) return
  const payload = JSON.parse(event.payload_json)
  if (SUCCESS_EVENTS.has(event.event_type)) {
    const metadata = validateVersionMetadata(payload, runId)
    db.prepare(`INSERT INTO backup_sets(
      id,run_id,task_id,node_id,created_at,size_bytes,file_count,verification,manifest_digest,summary,manifest_json,objects_json,objects_truncated,manifest_truncated,
      target_account_id,provider,account_snapshot_json
    ) VALUES(?,?,?,?,?,?,?,'强核验',?,?,?,?,?,?,?,?,?)`).run(metadata.versionId, runId, run.task_id, run.node_id, metadata.createdAt,
      metadata.sizeBytes, metadata.fileCount, metadata.manifestDigest, metadata.summary, canonicalize(metadata.manifest), canonicalize(metadata.objects), metadata.objectsTruncated ? 1 : 0, metadata.manifestTruncated ? 1 : 0,
      run.target_account_id, run.provider, run.account_snapshot_json)
    db.prepare("UPDATE backup_runs SET status='SUCCEEDED',stage='已提交强核验备份集',verification='强核验',size_bytes=?,file_count=?,finished_at=?,message=? WHERE id=?")
      .run(metadata.sizeBytes, metadata.fileCount, nowIso(), metadata.summary, runId)
    db.prepare('UPDATE nodes SET last_success=?,updated_at=? WHERE id=?').run(nowIso(), nowIso(), run.node_id)
    db.prepare("UPDATE backup_tasks SET last_result='强核验',last_tone='success',last_success=?,updated_at=? WHERE id=?").run(nowIso(), nowIso(), run.task_id)
    if (run.task_id) {
      try {
        enqueueTaskRetentionCleanup(db, run.task_id, `backup-success:${runId}`, { protectVersionId: metadata.versionId })
      } catch (error) {
        if (error?.code !== 'NODE_ONLINE_REQUIRED') throw error
        db.prepare("UPDATE backup_runs SET message=? WHERE id=?").run(`${metadata.summary}；保留清理待节点在线后执行`, runId)
      }
    }
  } else if (['RUN_FAILED', 'FAILED'].includes(event.event_type)) {
    db.prepare("UPDATE backup_runs SET status='FAILED',stage='Agent 报告失败',finished_at=?,message=? WHERE id=?")
      .run(nowIso(), String(payload.message || payload.summary || 'Agent 报告失败').slice(0, 2000), runId)
  } else if (['RUN_UNKNOWN', 'UNKNOWN_OUTCOME'].includes(event.event_type)) {
    db.prepare("UPDATE backup_runs SET status='UNKNOWN',stage='结果未知，等待对账',message=? WHERE id=?")
      .run(String(payload.message || '结果未知').slice(0, 2000), runId)
  } else if (event.event_type === 'PROVIDER_WAITING' && run.status !== 'UNKNOWN') {
    const waitingConfirmation = payload.waitState === 'WAITING_CONFIRMATION'
    db.prepare("UPDATE backup_runs SET status='RUNNING',stage=?,message=? WHERE id=?")
      .run(waitingConfirmation ? '等待人工确认云盘计划' : '等待核查原云盘操作',
        String(payload.pendingProviderOperation?.summary || payload.message || (waitingConfirmation ? '需要人工确认后才能继续' : '只核查原操作，不重复提交')).slice(0, 2000), runId)
  } else if (run.status !== 'UNKNOWN') {
    const started = ['STARTED', 'RUN_STARTED'].includes(event.event_type)
    db.prepare("UPDATE backup_runs SET status='RUNNING',stage=?,started_at=CASE WHEN ? THEN COALESCE(started_at,?) ELSE started_at END,message=? WHERE id=?")
      .run(String(payload.stage || (started ? 'Agent 已开始' : event.event_type)).slice(0, 200), started ? 1 : 0, nowIso(), String(payload.message || '').slice(0, 2000), runId)
  }
}

function validateObjectSnapshot(value) {
  if (value === undefined) return []
  if (!Array.isArray(value) || value.length > 10000) throw new ApiError(422, 'VERSION_EVIDENCE_INVALID', '批次对象定位快照无效')
  const ids = new Set()
  return value.map((item, index) => {
    const safeRelative = input => typeof input === 'string' && input.length > 0 && input.length <= 1024
      && !input.startsWith('/') && !input.includes('\\') && !input.includes('\0')
      && input.split('/').every(segment => segment && segment !== '.' && segment !== '..')
    if (!item || typeof item !== 'object' || !safeRelative(item.name) || !safeRelative(item.path)
      || (item.id !== undefined && (typeof item.id !== 'string' || !item.id || item.id.length > 256))) {
      throw new ApiError(422, 'VERSION_EVIDENCE_INVALID', `批次对象 ${index + 1} 名称或路径无效`)
    }
    const id = item.id || item.path
    if (ids.has(id)) throw new ApiError(422, 'VERSION_EVIDENCE_INVALID', '批次对象 ID 重复')
    ids.add(id)
    if (item.sizeBytes !== undefined && (!Number.isSafeInteger(item.sizeBytes) || item.sizeBytes < 0)) throw new ApiError(422, 'VERSION_EVIDENCE_INVALID', '批次对象大小无效')
    if (item.sha256 !== undefined && !/^sha256:[a-f0-9]{64}$/.test(item.sha256)) throw new ApiError(422, 'VERSION_EVIDENCE_INVALID', '批次对象摘要无效')
    return { id, name: item.name, path: item.path, ...(item.sizeBytes !== undefined ? { sizeBytes: item.sizeBytes } : {}), ...(item.sha256 !== undefined ? { sha256: item.sha256 } : {}), ...(['descriptor', 'manifest', 'object', 'plaintext'].includes(item.kind) ? { kind: item.kind } : {}) }
  })
}

function validateVersionMetadata(payload, runId) {
  const verification = payload.verification || (payload.verificationLevel === 'FULL_READBACK_SHA256' ? '强核验' : '')
  if (verification !== '强核验' || payload.versionId !== runId || typeof payload.createdAt !== 'string' || !Number.isFinite(Date.parse(payload.createdAt))
    || !Number.isSafeInteger(payload.sizeBytes) || payload.sizeBytes < 0 || !Number.isSafeInteger(payload.fileCount) || payload.fileCount < 0
    || !/^sha256:[a-f0-9]{64}$/.test(payload.manifestDigest || '') || typeof payload.summary !== 'string' || !payload.summary) {
    throw new ApiError(422, 'VERSION_EVIDENCE_INVALID', '终态缺少有效的强核验版本元数据，runId 必须与 versionId 一致')
  }
  const manifest = payload.manifest === undefined ? [] : payload.manifest
  if (!Array.isArray(manifest) || manifest.length > 10000) throw new ApiError(422, 'VERSION_EVIDENCE_INVALID', 'manifest 摘要无效')
  return {
    versionId: payload.versionId,
    createdAt: payload.createdAt,
    sizeBytes: payload.sizeBytes,
    fileCount: payload.fileCount,
    manifestDigest: payload.manifestDigest,
    summary: payload.summary.slice(0, 4000),
    manifest,
    objects: validateObjectSnapshot(payload.objects),
    objectsTruncated: payload.objects === undefined || payload.objectsTruncated === true,
    manifestTruncated: payload.manifestTruncated === true || payload.manifest === undefined,
  }
}
