import { randomUUID } from 'node:crypto'
import { ApiError } from '../lib/errors.js'
import { nowIso, transaction } from '../db.js'
import { audit, scopedRun } from '../policy.js'
import { hasPermission, requirePermission } from './access-control.js'

function noteDto(db, auth, row) {
  const author = db.prepare('SELECT name FROM users WHERE id=?').get(row.author_user_id)
  return {
    id: row.id,
    body: row.body,
    author: author?.name || '已删除用户',
    authorUserId: row.author_user_id,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    canEdit: row.author_user_id === auth.user.id && hasPermission(db, auth, 'task.manage', { nodeId: row.node_id })
      && hasPermission(db, auth, 'task.manage', { accountId: row.target_account_id }),
  }
}

function bodyText(body) {
  if (typeof body?.body !== 'string' || !body.body.trim() || body.body.length > 4000) {
    throw new ApiError(400, 'NOTE_INVALID', '备注必须为 1–4000 字符')
  }
  return body.body.trim()
}

export function listRunNotes(db, auth, runId) {
  const run = scopedRun(db, auth, runId)
  requirePermission(db, auth, 'run.read', { nodeId: run.node_id })
  requirePermission(db, auth, 'run.read', { accountId: run.target_account_id })
  const rows = db.prepare(`SELECT n.*,r.node_id,r.target_account_id FROM run_notes n JOIN backup_runs r ON r.id=n.run_id
    WHERE n.run_id=? AND n.organization_id=? ORDER BY n.created_at,n.id`).all(run.id, run.organization_id)
  return { items: rows.map(row => noteDto(db, auth, row)) }
}

export function createRunNote(db, auth, runId, body, requestId) {
  const text = bodyText(body)
  return transaction(db, () => {
    const run = scopedRun(db, auth, runId)
    requirePermission(db, auth, 'task.manage', { nodeId: run.node_id })
    requirePermission(db, auth, 'task.manage', { accountId: run.target_account_id })
    const id = randomUUID()
    const timestamp = nowIso()
    db.prepare('INSERT INTO run_notes(id,organization_id,run_id,author_user_id,body,created_at,updated_at) VALUES(?,?,?,?,?,?,?)')
      .run(id, run.organization_id, run.id, auth.user.id, text, timestamp, timestamp)
    audit(db, auth, '添加运行备注', run.id, requestId, '成功', { noteId: id })
    const row = db.prepare('SELECT n.*,r.node_id,r.target_account_id FROM run_notes n JOIN backup_runs r ON r.id=n.run_id WHERE n.id=?').get(id)
    return { note: noteDto(db, auth, row) }
  })
}

function scopedNote(db, auth, noteId) {
  const row = db.prepare(`SELECT n.*,r.node_id,r.target_account_id FROM run_notes n JOIN backup_runs r ON r.id=n.run_id
    WHERE n.id=? AND n.organization_id=?`).get(noteId, auth.user.organizationId)
  if (!row) throw new ApiError(404, 'NOTE_NOT_FOUND', '备注不存在或不在授权范围')
  requirePermission(db, auth, 'run.read', { nodeId: row.node_id })
  requirePermission(db, auth, 'run.read', { accountId: row.target_account_id })
  return row
}

export function updateRunNote(db, auth, noteId, body, requestId) {
  const text = bodyText(body)
  return transaction(db, () => {
    const existing = scopedNote(db, auth, noteId)
    requirePermission(db, auth, 'task.manage', { nodeId: existing.node_id })
    requirePermission(db, auth, 'task.manage', { accountId: existing.target_account_id })
    if (existing.author_user_id !== auth.user.id) throw new ApiError(403, 'NOTE_OWNER_REQUIRED', '只能修改自己的备注')
    db.prepare('UPDATE run_notes SET body=?,updated_at=? WHERE id=?').run(text, nowIso(), existing.id)
    audit(db, auth, '修改运行备注', existing.run_id, requestId, '成功', { noteId: existing.id })
    return { note: noteDto(db, auth, db.prepare('SELECT n.*,r.node_id,r.target_account_id FROM run_notes n JOIN backup_runs r ON r.id=n.run_id WHERE n.id=?').get(existing.id)) }
  })
}

export function deleteRunNote(db, auth, noteId, requestId) {
  return transaction(db, () => {
    const existing = scopedNote(db, auth, noteId)
    requirePermission(db, auth, 'task.manage', { nodeId: existing.node_id })
    requirePermission(db, auth, 'task.manage', { accountId: existing.target_account_id })
    if (existing.author_user_id !== auth.user.id) throw new ApiError(403, 'NOTE_OWNER_REQUIRED', '只能删除自己的备注')
    db.prepare('DELETE FROM run_notes WHERE id=?').run(existing.id)
    audit(db, auth, '删除运行备注', existing.run_id, requestId, '成功', { noteId: existing.id })
    return { deleted: true, id: existing.id }
  })
}
