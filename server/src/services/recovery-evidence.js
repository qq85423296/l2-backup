import { createHash, randomUUID } from 'node:crypto'
import path from 'node:path'
import { nowIso, transaction } from '../db.js'
import { ApiError } from '../lib/errors.js'
import { audit, scopedRestore } from '../policy.js'
import { requirePermission } from './access-control.js'

const EVIDENCE_TYPES = new Set(['sqlite-integrity', 'website-structure'])
const STAGED_STATUSES = new Set(['待人工复核', '已完成', '复核未通过'])

/**
 * Evidence is executed by the Agent beside AGENT_RESTORE_ROOT.  The control
 * plane deliberately has no restoreRoot option and never opens restored files:
 * a same-named path on the center is not evidence about a remote node.
 */
export function ensureRecoveryEvidenceSchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS recovery_evidence (
      id TEXT PRIMARY KEY,
      command_id TEXT NOT NULL UNIQUE,
      restore_job_id TEXT NOT NULL REFERENCES restore_jobs(id) ON DELETE CASCADE,
      organization_id TEXT NOT NULL REFERENCES organizations(id),
      node_id TEXT NOT NULL REFERENCES nodes(id),
      type TEXT NOT NULL CHECK(type IN ('sqlite-integrity','website-structure')),
      input_json TEXT NOT NULL,
      input_digest TEXT NOT NULL,
      result TEXT NOT NULL DEFAULT 'PENDING' CHECK(result IN ('PENDING','PASS','FAIL','ERROR')),
      report_json TEXT,
      operator_user_id TEXT NOT NULL REFERENCES users(id),
      request_id TEXT NOT NULL,
      created_at TEXT NOT NULL,
      started_at TEXT,
      finished_at TEXT,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_recovery_evidence_restore
      ON recovery_evidence(restore_job_id, created_at DESC, id DESC);
    CREATE INDEX IF NOT EXISTS idx_recovery_evidence_command
      ON recovery_evidence(command_id);
  `)
}

function validateRelativePath(value, name) {
  if (typeof value !== 'string' || !value || value.length > 1024 || value.includes('\0') || value.includes('\\')
    || path.posix.isAbsolute(value) || path.win32.isAbsolute(value)) {
    throw new ApiError(400, 'UNSAFE_PATH', `${name} 必须是非空 POSIX 相对路径`)
  }
  const segments = value.split('/')
  if (segments.some(segment => !segment || segment === '.' || segment === '..')) {
    throw new ApiError(400, 'UNSAFE_PATH', `${name} 包含空段、当前目录或路径穿越`)
  }
  return path.posix.normalize(value)
}

function normalizeInput(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new ApiError(400, 'VALIDATION_ERROR', '业务技术验证请求必须是 JSON 对象')
  }
  if (!EVIDENCE_TYPES.has(body.type)) {
    throw new ApiError(400, 'INVALID_EVIDENCE_TYPE', 'type 仅支持 sqlite-integrity 或 website-structure')
  }
  if (body.type === 'sqlite-integrity') {
    return {
      type: body.type,
      input: { databasePath: validateRelativePath(body.databasePath, 'databasePath') },
    }
  }
  if (!Array.isArray(body.files) || body.files.length < 1 || body.files.length > 100) {
    throw new ApiError(400, 'INVALID_REQUIRED_FILES', 'files 必须包含 1 到 100 个相对必需文件路径')
  }
  const files = body.files.map((file, index) => validateRelativePath(file, `files[${index}]`))
  if (new Set(files).size !== files.length) {
    throw new ApiError(400, 'DUPLICATE_REQUIRED_FILE', '必需文件列表不能包含重复路径')
  }
  return { type: body.type, input: { files } }
}

function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`
  }
  return JSON.stringify(value)
}

function inputDigest(value) {
  return `sha256:${createHash('sha256').update(canonicalJson(value), 'utf8').digest('hex')}`
}

function evidenceDto(row) {
  return {
    id: row.id,
    restoreJobId: row.restore_job_id,
    commandId: row.command_id,
    type: row.type,
    input: JSON.parse(row.input_json),
    inputDigest: row.input_digest,
    result: row.result,
    report: row.report_json === null ? null : JSON.parse(row.report_json),
    operatorUserId: row.operator_user_id,
    operator: row.operator_name || row.operator_email || '未知用户',
    requestId: row.request_id,
    createdAt: row.created_at,
    startedAt: row.started_at,
    finishedAt: row.finished_at,
    updatedAt: row.updated_at,
  }
}

function selectEvidence(db, evidenceId) {
  return db.prepare(`SELECT e.*,u.name AS operator_name,u.email AS operator_email
    FROM recovery_evidence e LEFT JOIN users u ON u.id=e.operator_user_id WHERE e.id=?`).get(evidenceId)
}

/**
 * Create an authenticated, immutable validation request for an already staged
 * restore.  PENDING is the only center-side result; PASS/FAIL/ERROR and the
 * report can subsequently come only from the Agent command acknowledgement.
 * No restore_jobs column is updated, so human review remains independent.
 */
export function runRecoveryEvidence(db, auth, restoreId, body, requestId) {
  ensureRecoveryEvidenceSchema(db)
  const restore = scopedRestore(db, auth, restoreId)
  requirePermission(db, auth, 'restore.report', { nodeId: restore.node_id })
  requirePermission(db, auth, 'restore.report', { accountId: restore.target_account_id })
  if (!STAGED_STATUSES.has(restore.status) || !restore.finished_at) {
    throw new ApiError(409, 'RESTORE_NOT_STAGED', '只有已完成独立暂存的恢复记录可以执行业务技术验证')
  }
  const restoreScope = validateRelativePath(restore.target_path, '恢复记录 target_path')
  if (body?.targetPath !== restoreScope) {
    throw new ApiError(409, 'RESTORE_SCOPE_MISMATCH', 'targetPath 必须与所选暂存恢复记录完全一致')
  }
  const normalized = normalizeInput(body)
  const storedInput = { targetPath: restoreScope, ...normalized.input }
  const digest = inputDigest({ type: normalized.type, ...storedInput })
  const evidenceId = randomUUID()
  const commandId = randomUUID()
  const timestamp = nowIso()

  return transaction(db, () => {
    const payload = {
      evidenceId,
      restoreJobId: restore.id,
      restoreScope,
      targetPath: restoreScope,
      evidenceType: normalized.type,
      input: normalized.input,
      inputDigest: digest,
    }
    db.prepare(`INSERT INTO commands(id,node_id,run_id,restore_job_id,type,payload_json,status,message,created_at)
      VALUES(?,?,NULL,?,'RECOVERY_EVIDENCE',?,'PENDING',?,?)`)
      .run(commandId, restore.node_id, restore.id, JSON.stringify(payload), '等待 Agent 在真实暂存根执行；中心未读取恢复文件', timestamp)
    db.prepare(`INSERT INTO recovery_evidence(
      id,command_id,restore_job_id,organization_id,node_id,type,input_json,input_digest,result,
      report_json,operator_user_id,request_id,created_at,started_at,finished_at,updated_at
    ) VALUES(?,?,?,?,?,?,?,?,'PENDING',NULL,?,?,?,NULL,NULL,?)`)
      .run(evidenceId, commandId, restore.id, restore.organization_id, restore.node_id, normalized.type,
        JSON.stringify(storedInput), digest, auth.user.id, String(requestId || ''), timestamp, timestamp)
    audit(db, auth, '请求恢复业务技术验证', restore.id, requestId, '待 Agent 执行', {
      evidenceId, commandId, type: normalized.type, inputDigest: digest,
    })
    return { evidence: evidenceDto(selectEvidence(db, evidenceId)), commandId }
  })
}

export function listRecoveryEvidence(db, auth, restoreId) {
  ensureRecoveryEvidenceSchema(db)
  const restore = scopedRestore(db, auth, restoreId)
  requirePermission(db, auth, 'run.read', { nodeId: restore.node_id })
  requirePermission(db, auth, 'run.read', { accountId: restore.target_account_id })
  const items = db.prepare(`SELECT e.*,u.name AS operator_name,u.email AS operator_email
    FROM recovery_evidence e LEFT JOIN users u ON u.id=e.operator_user_id
    WHERE e.restore_job_id=? ORDER BY e.created_at DESC,e.id DESC LIMIT 200`).all(restore.id).map(evidenceDto)
  return { items, nextCursor: null, hasMore: false }
}
