import { ApiError } from '../lib/errors.js'
import { canonicalize } from '../lib/json.js'
import { nowIso, transaction } from '../db.js'
import { audit } from '../policy.js'
import { runDto } from './control.js'
import { requireEnabledAccountProvider, snapshotForAccount } from './storage-common.js'
import { getProviderDefinition } from './provider-registry.js'

export function registerOfflineRun(db, node, body, requestId) {
  const { taskId, runId, commandId, occurrence, configVersion, payload } = body || {}
  if (typeof taskId !== 'string' || typeof occurrence !== 'string' || !Number.isFinite(Date.parse(occurrence))
    || !Number.isSafeInteger(configVersion) || configVersion < 1 || !payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new ApiError(400, 'OFFLINE_RUN_INVALID', '离线运行缺少任务、发生时间、配置版本或原始命令载荷')
  }
  const safeOccurrence = occurrence.replaceAll(':', '-')
  const expectedRunId = `scheduled-${taskId}-${safeOccurrence}`
  const expectedCommandId = `scheduled-command-${taskId}-${safeOccurrence}`
  if (runId !== expectedRunId || commandId !== expectedCommandId || payload.runId !== runId
    || payload.taskId !== taskId || payload.occurrenceKey !== `scheduled:${occurrence}`
    || payload.configVersion !== configVersion || payload.offline !== true) {
    throw new ApiError(409, 'OFFLINE_COORDINATE_MISMATCH', '离线 run/command/occurrence/configVersion 坐标不一致')
  }
  return transaction(db, () => {
    const task = db.prepare('SELECT * FROM backup_tasks WHERE id=? AND node_id=?').get(taskId, node.id)
    if (!task) throw new ApiError(404, 'TASK_NOT_FOUND', '离线任务不存在或不属于认证节点')
    if (task.manual_only) throw new ApiError(409, 'MANUAL_ONLY_CANNOT_SCHEDULE', '手动测试任务禁止离线或计划执行')
    const account = db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(task.target_account_id)
    if (!account) throw new ApiError(409, 'ACCOUNT_NOT_FOUND', '离线任务目标账号不存在')
    requireEnabledAccountProvider(db, account)
    if (account.provider !== 'local-fs'
      && getProviderDefinition(db, account.provider).capabilities?.unattendedWrite !== true) {
      throw new ApiError(409, 'OFFLINE_CAPABILITY_REQUIRED', '该存储插件未声明无人值守离线写入能力，已拒绝登记')
    }
    if ((payload.targetAccountId !== undefined && payload.targetAccountId !== account.id)
      || (payload.provider !== undefined && payload.provider !== account.provider)) {
      throw new ApiError(409, 'OFFLINE_COORDINATE_MISMATCH', '离线运行账号或 Provider 坐标不一致')
    }
    const accountSnapshot = payload.accountSnapshot || snapshotForAccount(account, null)
    const occurrenceKey = `scheduled:${occurrence}`
    const existing = db.prepare('SELECT * FROM backup_runs WHERE task_id=? AND occurrence_key=?').get(task.id, occurrenceKey)
    if (existing) {
      if (existing.id !== runId || existing.config_version !== configVersion) throw new ApiError(409, 'OFFLINE_RUN_CONFLICT', '同一计划已注册不同运行或配置版本')
      const command = db.prepare('SELECT * FROM commands WHERE run_id=?').get(existing.id)
      if (!command || command.id !== commandId || command.type !== 'BACKUP_RUN') throw new ApiError(409, 'OFFLINE_COMMAND_CONFLICT', '离线命令坐标与中心记录不一致')
      if (JSON.stringify(canonicalize(JSON.parse(command.payload_json))) !== JSON.stringify(canonicalize(payload))) {
        throw new ApiError(409, 'OFFLINE_COMMAND_CONFLICT', '离线命令载荷与中心记录不一致')
      }
      return { run: runDto(existing), commandId, duplicate: true }
    }
    const timestamp = nowIso()
    db.prepare(`INSERT INTO backup_runs(
      id,organization_id,task_id,node_id,occurrence_key,trigger_type,status,stage,config_version,message,created_at,
      target_account_id,provider,account_snapshot_json,initiator_user_id,manual_only
    ) VALUES(?,?,?,?,?,'scheduled','QUEUED','离线执行待补报',?,?,?,?,?,?,?,0)`)
      .run(runId, task.organization_id, task.id, node.id, occurrenceKey, configVersion,
        'Agent 离线执行；等待原事件和命令回执，不预设成功', timestamp,
        account.id, account.provider, JSON.stringify(accountSnapshot), null)
    db.prepare('INSERT INTO commands(id,node_id,run_id,type,payload_json,status,message,created_at) VALUES(?,?,?,\'BACKUP_RUN\',?,\'PENDING\',?,?)')
      .run(commandId, node.id, runId, JSON.stringify(payload), '离线运行已登记，等待 Agent 原命令 ACK', timestamp)
    db.prepare("UPDATE backup_tasks SET last_result='离线补报中',last_tone='warning',updated_at=? WHERE id=?").run(timestamp, task.id)
    audit(db, { user: { id: null, organizationId: task.organization_id } }, '登记离线运行', runId, requestId, '已受理', { commandId, occurrence, configVersion })
    return { run: runDto(db.prepare('SELECT * FROM backup_runs WHERE id=?').get(runId)), commandId, duplicate: false }
  })
}
