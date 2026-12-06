import { randomUUID } from 'node:crypto'
import { ApiError } from '../lib/errors.js'
import { nowIso } from '../db.js'
import { audit, scopedAccount, scopedRun } from '../policy.js'
import { highestContiguousSequence } from './agent.js'
import { requirePermission } from './access-control.js'
import { accountAuthGeneration, requireEnabledAccountProvider, snapshotFromRun } from './storage-common.js'

const ACTIVE_COMMANDS = new Set(['PENDING', 'DELIVERED', 'ACCEPTED'])
const TERMINAL_COMMANDS = new Set(['COMPLETED', 'FAILED', 'UNKNOWN', 'CANCELLED'])
const WAIT_STATES = new Set(['WAITING_CONFIRMATION', 'WAITING_PROVIDER'])
const PHASES = new Set(['OBJECTS', 'COMMIT'])

function safeText(value, maximum = 512) {
  return typeof value === 'string' && value.length > 0 && value.length <= maximum ? value : null
}

function safeOperation(event, command, run) {
  const payload = JSON.parse(event.payload_json)
  const pending = payload.pendingProviderOperation
  if (!WAIT_STATES.has(payload.waitState) || !pending || !PHASES.has(pending.phase) || pending.runId !== run.id) return null
  const operationRef = safeText(pending.operationRef)
  const planHash = safeText(pending.planHash)
  if (!operationRef || !planHash || payload.commandId !== command.id) return null
  const waitCommand = safeText(payload.waitCommand, 100)
  const error = payload.error && typeof payload.error === 'object' ? payload.error : {}
  const steps = Array.isArray(error.providerSteps) ? error.providerSteps.slice(0, 500).map((step, index) => ({
    index: Number.isSafeInteger(step?.index) ? step.index : index + 1,
    status: safeText(step?.status, 50) || 'UNKNOWN',
    errorCode: safeText(step?.errorCode, 100),
    ...(safeText(step?.name, 255) ? { name: step.name } : {}),
    ...(typeof step?.renamed === 'boolean' ? { renamed: step.renamed } : {}),
  })) : []
  const counts = error.providerCounts && typeof error.providerCounts === 'object'
    ? Object.fromEntries(['requested', 'completed', 'succeeded', 'failed']
      .filter(key => error.providerCounts[key] === null || Number.isSafeInteger(error.providerCounts[key]))
      .map(key => [key, error.providerCounts[key]]))
    : null
  const expired = waitCommand === 'REPLAN_PROVIDER_PLAN' && error.code === 'PROVIDER_PLAN_EXPIRED'
  return {
    runId: command.run_id,
    targetCommandId: command.id,
    waitState: payload.waitState,
    waitCommand,
    phase: pending.phase,
    operationRef,
    planHash,
    expiresAt: safeText(pending.expiresAt, 100),
    sideEffectState: safeText(pending.sideEffectState, 100) || 'UNKNOWN',
    summary: safeText(pending.summary, 1000) || (pending.phase === 'OBJECTS' ? '上传加密对象（同名拒绝）' : '发布备份描述符（同名拒绝）'),
    canConfirm: payload.waitState === 'WAITING_CONFIRMATION' && pending.sideEffectState === 'NOT_EXECUTED'
      && ACTIVE_COMMANDS.has(command.status) && run.status === 'RUNNING' && !run.cancel_requested
      && ((waitCommand === 'CONFIRM_PROVIDER_PLAN' && error.code === 'PROVIDER_CONFIRMATION_REQUIRED') || expired),
    expired,
    errorCode: safeText(error.code, 100),
    steps,
    stepsOmitted: Number.isSafeInteger(error.providerStepsOmitted) ? error.providerStepsOmitted : 0,
    counts,
    eventSequence: event.sequence,
    eventTime: event.occurred_at,
  }
}

export function providerOperationForRun(db, auth, runId) {
  const run = scopedRun(db, auth, runId)
  const account = scopedAccount(db, auth, run.target_account_id)
  requireEnabledAccountProvider(db, account)
  requirePermission(db, auth, 'run.read', { nodeId: run.node_id })
  requirePermission(db, auth, 'run.read', { accountId: account.id })
  const command = db.prepare("SELECT * FROM commands WHERE run_id=? AND type='BACKUP_RUN'").get(run.id)
  if (!command || TERMINAL_COMMANDS.has(command.status)) return { operation: null }
  const contiguous = highestContiguousSequence(db, run.id)
  const latest = db.prepare('SELECT MAX(sequence) AS sequence FROM run_events WHERE run_id=?').get(run.id).sequence || 0
  // Out-of-order future events are not the current state and must never issue a
  // confirmation. Fail closed until the sequence gap is repaired.
  if (latest > contiguous) return { operation: null }
  const event = db.prepare('SELECT * FROM run_events WHERE run_id=? AND sequence<=? ORDER BY sequence DESC LIMIT 1').get(run.id, contiguous)
  if (!event || event.event_type !== 'PROVIDER_WAITING') return { operation: null }
  const operation = safeOperation(event, command, run)
  if (!operation) throw new ApiError(409, 'PROVIDER_WAITING_INVALID', '节点等待事件缺少有效的计划绑定')
  return { operation }
}

export function createProviderConfirmation(db, auth, runId, body, requestId) {
  const run = scopedRun(db, auth, runId)
  const account = scopedAccount(db, auth, run.target_account_id)
  requireEnabledAccountProvider(db, account)
  requirePermission(db, auth, 'run.now', { nodeId: run.node_id })
  requirePermission(db, auth, 'run.now', { accountId: account.id })
  if (run.trigger_type === 'manual-test' && run.initiator_user_id !== auth.user.id) {
    throw new ApiError(403, 'RUN_INITIATOR_REQUIRED', '手动测试运行仅允许原发起人确认')
  }
  const snapshot = snapshotFromRun(run)
  if (run.provider !== account.provider || snapshot.authGeneration !== accountAuthGeneration(account)) {
    throw new ApiError(409, 'ACCOUNT_GENERATION_MISMATCH', '账号授权代次已变化，不能确认旧云盘计划')
  }
  const { operation } = providerOperationForRun(db, auth, run.id)
  if (!operation || !operation.canConfirm) throw new ApiError(409, 'PROVIDER_OPERATION_NOT_CONFIRMABLE', '当前运行没有可人工确认的云盘计划')
  if (body.confirmation !== 'CONFIRM') throw new ApiError(400, 'CONFIRMATION_INVALID', '确认值必须是 CONFIRM')
  if (body.replanExpired !== undefined && typeof body.replanExpired !== 'boolean') {
    throw new ApiError(400, 'REPLAN_FLAG_INVALID', 'replanExpired 必须是布尔值')
  }
  if (body.operationRef !== operation.operationRef || body.planHash !== operation.planHash) {
    throw new ApiError(409, 'PROVIDER_PLAN_CONFLICT', '计划已变化，请刷新后重新核对')
  }
  const replanExpired = body.replanExpired === true
  if (operation.expired && !replanExpired) throw new ApiError(409, 'PROVIDER_PLAN_EXPIRED', '旧计划已过期，必须显式发起重计划')
  if (!operation.expired && replanExpired) throw new ApiError(409, 'PROVIDER_PLAN_NOT_EXPIRED', '当前计划未过期，不能按过期计划重发')

  const existing = db.prepare(`SELECT * FROM commands WHERE node_id=? AND type='PROVIDER_OPERATION_CONFIRM'
    AND json_extract(payload_json,'$.targetCommandId')=? AND json_extract(payload_json,'$.operationRef')=?
    AND json_extract(payload_json,'$.planHash')=? AND json_extract(payload_json,'$.replanExpired')=?
    ORDER BY created_at DESC LIMIT 1`)
    .get(run.node_id, operation.targetCommandId, operation.operationRef, operation.planHash, replanExpired ? 1 : 0)
  if (existing) {
    if (TERMINAL_COMMANDS.has(existing.status)) {
      throw new ApiError(409, 'PROVIDER_CONFIRMATION_EXISTS', '同一云盘计划已签发过确认命令，禁止重复签发')
    }
    return { commandId: existing.id, status: existing.status, idempotent: true, replanExpired: Boolean(JSON.parse(existing.payload_json).replanExpired) }
  }

  const commandId = randomUUID()
  const payload = {
    targetCommandId: operation.targetCommandId,
    targetAccountId: run.target_account_id,
    rootRef: snapshot.rootRef,
    namePath: snapshot.namePath || null,
    authGeneration: snapshot.authGeneration,
    operationRef: operation.operationRef,
    planHash: operation.planHash,
    confirmation: 'CONFIRM',
    replanExpired,
  }
  db.prepare("INSERT INTO commands(id,node_id,run_id,type,payload_json,created_at) VALUES(?,?,NULL,'PROVIDER_OPERATION_CONFIRM',?,?)")
    .run(commandId, run.node_id, JSON.stringify(payload), nowIso())
  audit(db, auth, replanExpired ? '重计划过期云盘写入' : '确认云盘写入计划', run.id, requestId, '已受理')
  return { commandId, status: 'PENDING', idempotent: false, replanExpired }
}
