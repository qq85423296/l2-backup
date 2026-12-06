import { isDeepStrictEqual } from 'node:util'
import { nowIso, transaction } from '../db.js'
import { ApiError } from '../lib/errors.js'
import { nextScheduledRun } from '../lib/time.js'
import { audit, scopedRun, scopedTask } from '../policy.js'
import { requirePermission } from './access-control.js'
import { runDto, taskDto, validateTaskBody } from './control.js'
import { enqueueTaskRetentionCleanup } from './backup-delete.js'

const DEFAULT_EVENT_LIMIT = 50
const MAX_EVENT_LIMIT = 100
const MAX_EXPORT_LIMIT = 10000
const TERMINAL_RUNS = new Set(['SUCCEEDED', 'FAILED', 'CANCELLED'])
const SUCCESS_EVENTS = new Set(['RUN_SUCCEEDED', 'RUN_COMPLETED', 'TARGET_COMMITTED', 'SUCCEEDED'])
const FAILURE_EVENTS = new Set(['RUN_FAILED', 'FAILED'])
const CANCEL_EVENTS = new Set(['RUN_CANCELLED', 'CANCELLED'])
const UNKNOWN_EVENTS = new Set(['RUN_UNKNOWN', 'UNKNOWN_OUTCOME'])

function parseJson(value) {
  return JSON.parse(value)
}

function eventDto(row) {
  return {
    id: row.id,
    runId: row.run_id,
    sequence: row.sequence,
    type: row.event_type,
    occurredAt: row.occurred_at,
    payload: parseJson(row.payload_json),
    eventHash: row.event_hash,
    receivedAt: row.received_at,
  }
}

function commandDto(row) {
  if (!row) return null
  return {
    id: row.id,
    runId: row.run_id,
    type: row.type,
    status: row.status,
    message: row.message,
    createdAt: row.created_at,
    leasedAt: row.leased_at,
    completedAt: row.completed_at,
  }
}

function integerOption(value, fallback, maximum, code, label) {
  if (value === undefined || value === null || value === '') return fallback
  const normalized = typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : value
  if (!Number.isSafeInteger(normalized) || normalized < 1 || normalized > maximum) {
    throw new ApiError(400, code, `${label} 必须是 1 到 ${maximum} 的整数`)
  }
  return normalized
}

function encodeCursor(runId, sequence) {
  return Buffer.from(JSON.stringify({ v: 1, runId, sequence }), 'utf8').toString('base64url')
}

function decodeCursor(cursor, runId) {
  if (cursor === undefined || cursor === null || cursor === '') return 0
  if (typeof cursor !== 'string' || cursor.length > 2048) throw new ApiError(400, 'CURSOR_INVALID', '事件游标无效')
  try {
    const value = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'))
    if (!value || value.v !== 1 || value.runId !== runId || !Number.isSafeInteger(value.sequence) || value.sequence < 1) {
      throw new Error('cursor mismatch')
    }
    return value.sequence
  } catch {
    throw new ApiError(400, 'CURSOR_INVALID', '事件游标无效、已损坏或不属于当前运行')
  }
}

function scopedReadableRun(db, auth, runId) {
  const run = scopedRun(db, auth, runId)
  requirePermission(db, auth, 'run.read', { nodeId: run.node_id })
  requirePermission(db, auth, 'run.read', { accountId: run.target_account_id })
  return run
}

export function listRunEvents(db, auth, runId, options = {}) {
  const run = scopedReadableRun(db, auth, runId)
  const limit = integerOption(options.limit, DEFAULT_EVENT_LIMIT, MAX_EVENT_LIMIT, 'LIMIT_INVALID', 'limit')
  const after = decodeCursor(options.cursor, run.id)
  const rows = db.prepare(`SELECT * FROM run_events WHERE run_id=? AND node_id=? AND sequence>?
    ORDER BY sequence ASC LIMIT ?`).all(run.id, run.node_id, after, limit + 1)
  const hasMore = rows.length > limit
  const items = rows.slice(0, limit).map(eventDto)
  return {
    items,
    nextCursor: hasMore && items.length ? encodeCursor(run.id, items.at(-1).sequence) : null,
    hasMore,
  }
}

function csvCell(value) {
  let text = typeof value === 'string' ? value : JSON.stringify(value) ?? String(value ?? '')
  // Keep exported operational data from becoming a spreadsheet formula.
  if (/^[\s]*[=+\-@]/.test(text) || /^[\t\r]/.test(text)) text = `'${text}`
  return `"${text.replaceAll('"', '""')}"`
}

export function exportRunEvents(db, auth, runId, options = {}) {
  const run = scopedReadableRun(db, auth, runId)
  const limit = integerOption(options.limit, MAX_EXPORT_LIMIT, MAX_EXPORT_LIMIT, 'EXPORT_LIMIT_INVALID', '导出 limit')
  const rows = db.prepare('SELECT * FROM run_events WHERE run_id=? AND node_id=? ORDER BY sequence ASC LIMIT ?')
    .all(run.id, run.node_id, limit + 1)
  const truncated = rows.length > limit
  const items = rows.slice(0, limit).map(eventDto)
  const header = ['runId', 'sequence', 'type', 'occurredAt', 'receivedAt', 'eventHash', 'payload']
  const lines = items.map(item => [item.runId, item.sequence, item.type, item.occurredAt, item.receivedAt, item.eventHash, item.payload]
    .map(csvCell).join(','))
  return {
    items,
    count: items.length,
    limit,
    truncated,
    hasMore: truncated,
    nextCursor: truncated && items.length ? encodeCursor(run.id, items.at(-1).sequence) : null,
    filename: `${run.id}-events.csv`,
    csv: `\uFEFF${[header.map(csvCell).join(','), ...lines].join('\n')}`,
  }
}

function expectedVersion(body) {
  const value = body?.ifMatch ?? body?.expectedDesiredVersion ?? body?.desiredVersion
  if (value === undefined || value === null || value === '') {
    throw new ApiError(428, 'IF_MATCH_REQUIRED', '修订任务必须携带 If-Match desiredVersion')
  }
  if (Number.isSafeInteger(value) && value >= 0) return value
  if (typeof value !== 'string') throw new ApiError(400, 'IF_MATCH_INVALID', 'If-Match 必须是非负整数 desiredVersion')
  const normalized = value.trim().replace(/^W\//i, '').replace(/^"|"$/g, '')
  const match = normalized.match(/^(?:desiredVersion-|v)?(\d+)$/i)
  if (!match) throw new ApiError(400, 'IF_MATCH_INVALID', 'If-Match 必须是非负整数 desiredVersion')
  const parsed = Number(match[1])
  if (!Number.isSafeInteger(parsed)) throw new ApiError(400, 'IF_MATCH_INVALID', 'If-Match desiredVersion 超出安全整数范围')
  return parsed
}

function currentConfig(task) {
  return {
    name: task.name,
    taskType: task.task_type,
    nodeId: task.node_id,
    sourcePaths: parseJson(task.source_paths),
    targetAccountId: task.target_account_id,
    manualOnly: Boolean(task.manual_only),
    subdirectory: task.subdirectory,
    schedule: parseJson(task.schedule_json),
    verification: task.verification,
    package: task.package,
    encrypted: Boolean(task.encrypted),
    ...(task.encryption_legacy === 1 ? { encryptionLegacy: true } : {}),
    retention: parseJson(task.retention_json),
    filters: parseJson(task.filters_json || '{}'),
    timezone: task.timezone,
  }
}

function revisedConfig(valid) {
  return {
    name: valid.name,
    taskType: valid.taskType,
    nodeId: valid.node.id,
    sourcePaths: valid.sourcePaths,
    targetAccountId: valid.account.id,
    manualOnly: valid.manualOnly,
    subdirectory: valid.subdirectory,
    schedule: valid.schedule,
    verification: valid.verification,
    package: valid.package,
    encrypted: valid.encrypted,
    ...(valid.encryptionLegacy === true ? { encryptionLegacy: true } : {}),
    retention: valid.retention,
    filters: valid.filters,
    timezone: valid.timezone,
  }
}

function configChanges(before, after) {
  const changes = {}
  for (const field of Object.keys(after)) {
    if (!isDeepStrictEqual(before[field], after[field])) changes[field] = { before: before[field], after: after[field] }
  }
  return changes
}

function actualVersions(task, node) {
  return {
    nodeConfigVersion: node.config_version,
    desiredVersion: task.desired_version,
    appliedVersion: task.applied_version,
  }
}

function incrementNodeVersion(db, node, timestamp) {
  if (!Number.isSafeInteger(node.config_version) || node.config_version >= Number.MAX_SAFE_INTEGER) {
    throw new ApiError(409, 'CONFIG_VERSION_EXHAUSTED', '节点配置版本已超出可用范围')
  }
  const version = node.config_version + 1
  const result = db.prepare('UPDATE nodes SET config_version=?,updated_at=? WHERE id=? AND config_version=?')
    .run(version, timestamp, node.id, node.config_version)
  if (result.changes !== 1) throw new ApiError(409, 'CONFIG_VERSION_CONFLICT', '节点配置版本已变化，请刷新后重试')
  return version
}

export function updateTask(db, auth, id, body, requestId) {
  const expected = expectedVersion(body)
  return transaction(db, () => {
    const task = scopedTask(db, auth, id)
    if (task.deleted_at) throw new ApiError(409, 'TASK_DELETED', '任务已删除，不能修订')
    requirePermission(db, auth, 'task.manage', { nodeId: task.node_id })
    requirePermission(db, auth, 'task.manage', { accountId: task.target_account_id })
    const currentNode = db.prepare('SELECT * FROM nodes WHERE id=?').get(task.node_id)
    if (task.desired_version !== expected) {
      throw new ApiError(409, 'DESIRED_VERSION_CONFLICT', '任务期望配置版本已变化，请刷新后重新修订', {
        expectedDesiredVersion: expected,
        actual: actualVersions(task, currentNode),
      })
    }
    if (task.enabled) throw new ApiError(409, 'TASK_NOT_PAUSED', '只有已暂停任务可以修订')

    // Keep creation and revision on exactly the same authorization, path,
    // schedule, retention and account/node binding validation path.
    const valid = validateTaskBody(db, auth, body, { existingTaskId: id })
    const before = currentConfig(task)
    const after = revisedConfig(valid)
    const changes = configChanges(before, after)
    if (body.revisionScope === 'runtime') {
      const allowed = new Set(['filters', 'retention'])
      const immutable = Object.keys(changes).filter(field => !allowed.has(field))
      if (immutable.length) {
        throw new ApiError(400, 'TASK_FIELD_IMMUTABLE', '运行配置修订不能修改任务名称、节点、来源目录、存储账号、备份目录或打包方式', { fields: immutable })
      }
    }
    if (valid.node.id !== task.node_id) {
      // Config ACK is per task/node. Moving a task would leave the old node
      // unable to ACK its removal, so keep assignment changes out of revision.
      throw new ApiError(409, 'TASK_NODE_IMMUTABLE', '任务修订不支持更换执行节点')
    }
    const timestamp = nowIso()
    const nodeConfigVersion = incrementNodeVersion(db, valid.node, timestamp)
    const appliedVersion = task.applied_version
    const revision = task.revision + 1
    const plannedNextRun = valid.manualOnly ? null : nextScheduledRun(valid.schedule, valid.timezone)

    db.prepare(`UPDATE backup_tasks SET node_id=?,name=?,source_paths=?,target_account_id=?,subdirectory=?,schedule_json=?,
      verification=?,package=?,encrypted=?,encryption_legacy=?,retention_json=?,filters_json=?,timezone=?,manual_only=?,revision=?,config_status='待应用',apply_requested=1,
      desired_version=?,applied_version=?,enabled=0,next_run=NULL,planned_next_run=?,last_result='配置待应用',
      last_tone='warning',updated_at=? WHERE id=? AND desired_version=?`)
      .run(valid.node.id, valid.name, JSON.stringify(valid.sourcePaths), valid.account.id, valid.subdirectory,
        JSON.stringify(valid.schedule), valid.verification, valid.package, valid.encrypted ? 1 : 0, valid.encryptionLegacy ? 1 : 0,
        JSON.stringify(valid.retention), JSON.stringify(valid.filters), valid.timezone,
        valid.manualOnly ? 1 : 0, revision, nodeConfigVersion, appliedVersion, plannedNextRun, timestamp, task.id, expected)
    const updated = db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(task.id)
    if (!updated || updated.revision !== revision || updated.desired_version !== nodeConfigVersion) {
      throw new ApiError(409, 'DESIRED_VERSION_CONFLICT', '任务已被并发修改，请刷新后重试')
    }
    db.prepare('INSERT INTO backup_task_revisions(task_id,revision,config_json,created_at) VALUES(?,?,?,?)')
      .run(task.id, revision, JSON.stringify(after), timestamp)
    const versions = actualVersions(updated, db.prepare('SELECT * FROM nodes WHERE id=?').get(updated.node_id))
    audit(db, auth, '修订备份任务', task.id, requestId, '成功', {
      expectedDesiredVersion: expected,
      before: actualVersions(task, currentNode),
      after: versions,
      changes,
    })
    const enqueued = changes.retention || (body.revisionScope === 'runtime' && body.retention) ? enqueueTaskRetentionCleanup(db, task.id, requestId) : 0
    return {
      task: taskDto(updated),
      enqueued,
      revision,
      ...versions,
      versions,
      changes,
      diff: changes,
      changedFields: Object.keys(changes),
    }
  })
}

function finalStatusForEvent(event) {
  if (SUCCESS_EVENTS.has(event.type)) return 'SUCCEEDED'
  if (FAILURE_EVENTS.has(event.type)) return 'FAILED'
  if (CANCEL_EVENTS.has(event.type)) return 'CANCELLED'
  return null
}

function sequenceGaps(events) {
  const gaps = []
  let expected = 1
  for (const event of events) {
    if (event.sequence > expected) gaps.push({ from: expected, to: event.sequence - 1 })
    expected = Math.max(expected, event.sequence + 1)
  }
  return gaps
}

/**
 * Build an offline evidence report only. In particular, this function never
 * merges deferred events, creates retries, ACKs commands or rewrites UNKNOWN
 * and terminal run states.
 */
export function reconcileRun(db, auth, runId) {
  const runRow = scopedReadableRun(db, auth, runId)
  const commandRow = db.prepare("SELECT * FROM commands WHERE run_id=? AND type='BACKUP_RUN'").get(runRow.id)
  const allEvents = db.prepare('SELECT * FROM run_events WHERE run_id=? AND node_id=? ORDER BY sequence ASC')
    .all(runRow.id, runRow.node_id).map(eventDto)
  const continuousEvents = []
  let expected = 1
  for (const event of allEvents) {
    if (event.sequence !== expected) break
    continuousEvents.push(event)
    expected += 1
  }
  const deferredEvents = allEvents.slice(continuousEvents.length)
  const gaps = sequenceGaps(allEvents)
  const terminalEvents = continuousEvents.filter(event => finalStatusForEvent(event))
  const terminalEvent = terminalEvents[0] || null
  const unknownEvents = continuousEvents.filter(event => UNKNOWN_EVENTS.has(event.type))
  const unknownEvent = terminalEvent
    ? unknownEvents.filter(event => event.sequence < terminalEvent.sequence).at(-1) || null
    : unknownEvents.at(-1) || null
  const expectedStatus = terminalEvent ? finalStatusForEvent(terminalEvent) : unknownEvent ? 'UNKNOWN' : null
  const run = runDto(runRow)
  const command = commandDto(commandRow)
  const differences = []
  const recommendations = []
  const addDifference = (code, message, evidence = {}) => differences.push({ code, message, ...evidence })

  if (gaps.length) {
    addDifference('EVENT_SEQUENCE_GAP', '事件序号存在缺口，缺口后的事件未被连续归并。', { gaps })
    recommendations.push('按节点与运行 ID 核查 Agent Outbox 的缺失序号；补齐前不要把缺口后的终态当作已归并证据。')
  }
  if (deferredEvents.some(event => finalStatusForEvent(event))) {
    addDifference('DEFERRED_TERMINAL_EVENT', '缺口后存在终态事件，但它尚不属于连续事件证据。')
  }
  const conflictingTerminal = terminalEvents.find(event => finalStatusForEvent(event) !== expectedStatus)
  if (conflictingTerminal) {
    addDifference('TERMINAL_EVENT_CONFLICT', '连续事件中存在互相冲突的终态，必须以协议归并顺序人工核查。', {
      first: terminalEvent,
      conflicting: conflictingTerminal,
    })
    recommendations.push('核对事件哈希、Agent 原始 Outbox 与备份集证据；不要由离线报告选择或覆盖终态。')
  }
  if (terminalEvent && run.status !== expectedStatus) {
    addDifference(run.status === 'UNKNOWN' ? 'UNKNOWN_WITH_TERMINAL_EVENT' : 'RUN_TERMINAL_MISMATCH',
      `连续事件指向 ${expectedStatus}，当前运行投影为 ${run.status}。`, { terminalEvent, expectedStatus, actualStatus: run.status })
    recommendations.push('人工核验连续终态事件、事件哈希与备份集，再由独立受控修复流程处理；本报告不会改写运行状态。')
  } else if (!terminalEvent && unknownEvent && run.status !== 'UNKNOWN') {
    addDifference('UNKNOWN_EVENT_MISMATCH', `连续事件包含 UNKNOWN，当前运行投影为 ${run.status}。`, {
      unknownEvent, actualStatus: run.status,
    })
    recommendations.push('核查 UNKNOWN 事件与运行投影的归并历史，保留现场，不自动重试。')
  }
  if (!terminalEvent && TERMINAL_RUNS.has(run.status) && run.status !== 'CANCELLED') {
    addDifference('TERMINAL_EVIDENCE_MISSING', `运行已投影为 ${run.status}，但连续事件中没有对应终态。`)
    recommendations.push('核查运行投影、事件归并记录与备份集元数据；不要直接改写或回滚终态。')
  }
  if (!terminalEvent && command?.status === 'COMPLETED' && run.status !== 'SUCCEEDED') {
    addDifference('COMPLETED_WITHOUT_TERMINAL_EVENT', '命令 ACK 为 COMPLETED，但连续事件尚不能证明运行成功。')
    recommendations.push('命令 COMPLETED 不等于备份成功；等待连续终态事件与强核验元数据，并核查原命令。')
  }
  if (run.status === 'UNKNOWN' && !terminalEvent) {
    recommendations.push('保留 UNKNOWN，续查原命令和 Provider 原操作；禁止自动重试、重新上传或伪造成功/失败。')
  }
  if (!recommendations.length) {
    recommendations.push(differences.length
      ? '只读报告发现证据差异，请人工核查原始事件和命令，不执行自动修复。'
      : '当前命令、运行投影与连续事件未发现状态差异；恢复可用性仍需独立演练验证。')
  }

  return {
    readOnly: true,
    assessment: differences.length ? 'ATTENTION' : run.status === 'UNKNOWN' ? 'UNKNOWN' : 'CONSISTENT',
    run,
    command,
    commands: command ? [command] : [],
    events: continuousEvents,
    continuousEvents,
    deferredEvents,
    eventSummary: {
      total: allEvents.length,
      continuous: continuousEvents.length,
      deferred: deferredEvents.length,
      highestContiguousSequence: continuousEvents.at(-1)?.sequence || 0,
      gaps,
    },
    highestContiguousSequence: continuousEvents.at(-1)?.sequence || 0,
    gaps,
    terminalEvent,
    unknownEvent,
    expectedStatus,
    differences,
    recommendations,
    suggestions: recommendations,
  }
}
