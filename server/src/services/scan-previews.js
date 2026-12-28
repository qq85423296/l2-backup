import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { ApiError } from '../lib/errors.js'
import { nowIso, transaction } from '../db.js'
import { audit, scopedNode } from '../policy.js'
import { hasPermission, requirePermission } from './access-control.js'
import { effectiveSourceRoots } from './gateway-access.js'

export function ensureScanPreviewSchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS scan_previews (
      id TEXT PRIMARY KEY,
      command_id TEXT NOT NULL UNIQUE,
      organization_id TEXT NOT NULL REFERENCES organizations(id),
      node_id TEXT NOT NULL REFERENCES nodes(id),
      created_by TEXT NOT NULL REFERENCES users(id),
      source_paths_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING','RUNNING','SUCCEEDED','FAILED','UNKNOWN')),
      result_json TEXT,
      error_json TEXT,
      request_id TEXT NOT NULL,
      created_at TEXT NOT NULL,
      started_at TEXT,
      finished_at TEXT,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_scan_previews_node ON scan_previews(node_id,created_at DESC);
  `)
}

function normalizeSources(db, auth, node, values) {
  if (!Array.isArray(values) || values.length < 1 || values.length > 100) throw new ApiError(400, 'SOURCE_PATHS_INVALID', 'sourcePaths 必须包含 1–100 个路径')
  const roots = effectiveSourceRoots(db, node, auth)
  return values.map(value => {
    if (typeof value !== 'string' || !path.posix.isAbsolute(value) || value.includes('\0') || value.includes('\\')) {
      throw new ApiError(400, 'SOURCE_PATHS_INVALID', '扫描源必须是 POSIX 绝对路径')
    }
    const source = path.posix.normalize(value)
    const allowed = roots.some(root => {
      const relative = path.posix.relative(root, source)
      return relative === '' || (!relative.startsWith('../') && relative !== '..' && !path.posix.isAbsolute(relative))
    })
    if (!allowed) throw new ApiError(403, 'SOURCE_OUTSIDE_WHITELIST', '扫描源不在节点本机白名单内')
    return source
  })
}

function dto(row) {
  return {
    id: row.id, commandId: row.command_id, nodeId: row.node_id, sourcePaths: JSON.parse(row.source_paths_json),
    status: row.status, result: row.result_json ? JSON.parse(row.result_json) : null,
    error: row.error_json ? JSON.parse(row.error_json) : null, requestId: row.request_id,
    createdAt: row.created_at, startedAt: row.started_at, finishedAt: row.finished_at, updatedAt: row.updated_at,
  }
}

export function createScanPreview(db, auth, body, requestId) {
  ensureScanPreviewSchema(db)
  requirePermission(db, auth, 'task.manage', { nodeId: body?.nodeId })
  const node = scopedNode(db, auth, body?.nodeId)
  const sourcePaths = normalizeSources(db, auth, node, body?.sourcePaths)
  const maxFiles = body?.maxFiles ?? 10000
  const maxBytes = body?.maxBytes ?? 1024 * 1024 * 1024 * 1024
  if (!Number.isSafeInteger(maxFiles) || maxFiles < 1 || maxFiles > 100000
    || !Number.isSafeInteger(maxBytes) || maxBytes < 1) throw new ApiError(400, 'SCAN_BUDGET_INVALID', '扫描文件/字节预算无效')
  const id = randomUUID()
  const commandId = randomUUID()
  const timestamp = nowIso()
  return transaction(db, () => {
    const payload = { previewId: id, sourcePaths, maxFiles, maxBytes }
    db.prepare("INSERT INTO commands(id,node_id,run_id,type,payload_json,status,message,created_at) VALUES(?,?,NULL,'SCAN_PREVIEW',?,'PENDING',?,?)")
      .run(commandId, node.id, JSON.stringify(payload), '等待 Agent 执行只读扫描预览', timestamp)
    db.prepare(`INSERT INTO scan_previews(id,command_id,organization_id,node_id,created_by,source_paths_json,status,request_id,created_at,updated_at)
      VALUES(?,?,?,?,?,?, 'PENDING',?,?,?)`)
      .run(id, commandId, node.organization_id, node.id, auth.user.id, JSON.stringify(sourcePaths), String(requestId || ''), timestamp, timestamp)
    audit(db, auth, '请求源目录扫描预览', id, requestId, '待 Agent 执行', { commandId, fileBudget: maxFiles, byteBudget: maxBytes })
    return { preview: dto(db.prepare('SELECT * FROM scan_previews WHERE id=?').get(id)), commandId }
  })
}

export function listScanPreviews(db, auth, { nodeId, limit = 50 } = {}) {
  ensureScanPreviewSchema(db)
  const safeLimit = Math.min(200, Math.max(1, Number(limit) || 50))
  const rows = nodeId
    ? db.prepare('SELECT * FROM scan_previews WHERE organization_id=? AND node_id=? ORDER BY created_at DESC LIMIT ?').all(auth.user.organizationId, nodeId, safeLimit)
    : db.prepare('SELECT * FROM scan_previews WHERE organization_id=? ORDER BY created_at DESC LIMIT ?').all(auth.user.organizationId, safeLimit)
  return { items: rows.filter(row => auth.user.role === 'admin' || hasPermission(db, auth, 'run.read', { nodeId: row.node_id })).map(dto), nextCursor: null, hasMore: false }
}

export function getScanPreview(db, auth, previewId) {
  ensureScanPreviewSchema(db)
  const row = db.prepare('SELECT * FROM scan_previews WHERE id=? AND organization_id=?').get(previewId, auth.user.organizationId)
  if (!row) throw new ApiError(404, 'PREVIEW_NOT_FOUND', '扫描预览不存在')
  requirePermission(db, auth, 'run.read', { nodeId: row.node_id })
  return { preview: dto(row) }
}

export function updateScanPreviewForAck(db, command, body) {
  ensureScanPreviewSchema(db)
  const row = db.prepare('SELECT * FROM scan_previews WHERE command_id=?').get(command.id)
  if (!row) throw new ApiError(409, 'PREVIEW_ACK_ORPHAN', '扫描预览 ACK 没有对应记录')
  const payload = body.payload || {}
  const timestamp = nowIso()
  if (body.status === 'ACCEPTED') {
    db.prepare("UPDATE scan_previews SET status='RUNNING',started_at=COALESCE(started_at,?),updated_at=? WHERE id=?").run(timestamp, timestamp, row.id)
    return
  }
  if (body.status === 'UNKNOWN') {
    db.prepare("UPDATE scan_previews SET status='UNKNOWN',updated_at=? WHERE id=?").run(timestamp, row.id)
    return
  }
  if (payload.previewId !== row.id) throw new ApiError(409, 'PREVIEW_ACK_MISMATCH', '扫描预览 ACK 业务坐标不匹配')
  if (body.status === 'COMPLETED') {
    if (payload.type !== 'scan-preview/1' || !Number.isSafeInteger(payload.fileCount) || !Number.isSafeInteger(payload.totalBytes) || !Array.isArray(payload.entries)) {
      throw new ApiError(400, 'PREVIEW_ACK_INVALID', '扫描预览完成 ACK 缺少真实清单')
    }
    const resultJson = JSON.stringify(payload)
    if (Buffer.byteLength(resultJson) > 2 * 1024 * 1024) throw new ApiError(413, 'PREVIEW_ACK_TOO_LARGE', '扫描预览结果过大')
    db.prepare("UPDATE scan_previews SET status='SUCCEEDED',result_json=?,error_json=NULL,finished_at=?,updated_at=? WHERE id=?")
      .run(resultJson, timestamp, timestamp, row.id)
    return
  }
  if (body.status === 'FAILED') {
    db.prepare("UPDATE scan_previews SET status='FAILED',error_json=?,finished_at=?,updated_at=? WHERE id=?")
      .run(JSON.stringify(payload.error || { code: 'PREVIEW_FAILED', message: String(body.message || '') }), timestamp, timestamp, row.id)
  }
}
