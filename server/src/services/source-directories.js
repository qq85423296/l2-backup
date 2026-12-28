import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { ApiError } from '../lib/errors.js'
import { nowIso, transaction } from '../db.js'
import { audit, scopedNode } from '../policy.js'
import { requirePermission } from './access-control.js'
import { safeOperationError, selectOnlineNode } from './storage-common.js'
import { effectiveSourceRoots } from './gateway-access.js'

function normalizeRelativeDirectory(value = '') {
  if (value === '' || value === undefined || value === null) return ''
  if (typeof value !== 'string' || value.length > 1024 || value.includes('\0') || value.includes('\\')
    || path.posix.isAbsolute(value) || path.win32.isAbsolute(value) || /[\r\n]/.test(value)) {
    throw new ApiError(400, 'UNSAFE_PATH', '来源目录必须是安全相对路径')
  }
  const segments = value.split('/')
  if (segments.some(segment => !segment || segment === '.' || segment === '..')) throw new ApiError(400, 'UNSAFE_PATH', '来源目录包含不安全路径段')
  return path.posix.normalize(value)
}

function browseDto(row) {
  const result = row.result_json ? JSON.parse(row.result_json) : null
  return {
    browse: {
      browseId: row.id,
      root: row.root,
      path: row.path,
      status: row.status,
      entries: result?.entries || [],
      nextCursor: result?.nextCursor || null,
      truncated: Boolean(result?.truncated),
      error: row.error_json ? JSON.parse(row.error_json) : null,
      createdAt: row.created_at,
      startedAt: row.started_at || null,
      finishedAt: row.finished_at || null,
    },
  }
}

function authorizedRoot(db, auth, node, value) {
  if (typeof value !== 'string' || !path.posix.isAbsolute(value) || value.includes('\0') || value.includes('\\')) {
    throw new ApiError(400, 'SOURCE_ROOT_INVALID', 'root 必须是节点已授权的 POSIX 绝对路径')
  }
  const root = path.posix.normalize(value)
  const roots = effectiveSourceRoots(db, node, auth).map(item => path.posix.normalize(item))
  if (!roots.includes(root)) throw new ApiError(403, 'SOURCE_OUTSIDE_GRANT', 'root 不在节点授权根目录内')
  return root
}

export function browseSourceDirectories(db, auth, nodeId, query, requestId) {
  const node = scopedNode(db, auth, nodeId)
  requirePermission(db, auth, 'task.manage', { nodeId: node.id })
  if (query.browseId) {
    const row = db.prepare('SELECT * FROM source_browse_requests WHERE id=? AND node_id=? AND organization_id=?')
      .get(query.browseId, node.id, node.organization_id)
    if (!row) throw new ApiError(404, 'BROWSE_NOT_FOUND', '来源目录浏览请求不存在')
    return browseDto(row)
  }
  selectOnlineNode(db, auth, { permission: 'task.manage', nodeId: node.id })
  const root = authorizedRoot(db, auth, node, query.root)
  const pathValue = normalizeRelativeDirectory(query.path)
  const id = randomUUID()
  const commandId = randomUUID()
  const timestamp = nowIso()
  return transaction(db, () => {
    db.prepare(`INSERT INTO commands(id,node_id,run_id,restore_job_id,type,payload_json,status,created_at)
      VALUES(?,?,NULL,NULL,'SOURCE_BROWSE',?,'PENDING',?)`).run(commandId, node.id, JSON.stringify({
      browseId: id, nodeId: node.id, root, path: pathValue, cursor: query.cursor || null,
      includeFiles: query.includeFiles === '1',
    }), timestamp)
    db.prepare(`INSERT INTO source_browse_requests(id,organization_id,node_id,command_id,root,path,status,created_at)
      VALUES(?,?,?,?,?,?,'PENDING',?)`).run(id, node.organization_id, node.id, commandId, root, pathValue, timestamp)
    audit(db, auth, '浏览节点来源目录', node.id, requestId, '已受理', { browseId: id, commandId, root, path: pathValue })
    return { ...browseDto(db.prepare('SELECT * FROM source_browse_requests WHERE id=?').get(id)), commandId }
  })
}

function directoryEntries(payload, row) {
  if (!Array.isArray(payload.entries) || payload.entries.length > 1000) throw new ApiError(409, 'SOURCE_BROWSE_ACK_INVALID', '来源目录 entries 无效')
  return payload.entries.map(entry => {
    if (!entry || !['directory', 'file'].includes(entry.type) || typeof entry.name !== 'string' || !entry.name
      || entry.name === '.' || entry.name === '..' || entry.name.length > 255 || /[/\\\u0000-\u001f\u007f]/.test(entry.name)) {
      throw new ApiError(409, 'SOURCE_BROWSE_ACK_INVALID', '来源浏览仅允许安全目录和文件项')
    }
    const expectedPath = row.path ? `${row.path}/${entry.name}` : entry.name
    if (entry.path !== expectedPath) throw new ApiError(409, 'SOURCE_BROWSE_ACK_INVALID', '目录项路径逃逸或与父目录不一致')
    if (entry.modifiedAt !== undefined && entry.modifiedAt !== null
      && (typeof entry.modifiedAt !== 'string' || !Number.isFinite(Date.parse(entry.modifiedAt)))) {
      throw new ApiError(409, 'SOURCE_BROWSE_ACK_INVALID', '目录项修改时间无效')
    }
    let sizeBytes = null
    if (entry.type === 'file' && entry.sizeBytes !== undefined && entry.sizeBytes !== null) {
      if (!Number.isSafeInteger(entry.sizeBytes) || entry.sizeBytes < 0) {
        throw new ApiError(409, 'SOURCE_BROWSE_ACK_INVALID', '文件大小无效')
      }
      sizeBytes = entry.sizeBytes
    }
    return { name: entry.name, type: entry.type, path: entry.path, modifiedAt: entry.modifiedAt || null,
      ...(entry.type === 'file' ? { sizeBytes } : {}) }
  })
}

export function updateSourceBrowseForAck(db, command, body) {
  const row = db.prepare('SELECT * FROM source_browse_requests WHERE command_id=?').get(command.id)
  if (!row) throw new ApiError(409, 'SOURCE_BROWSE_ACK_ORPHAN', '来源目录 ACK 没有对应请求')
  const timestamp = nowIso()
  if (body.status === 'ACCEPTED') {
    db.prepare('UPDATE source_browse_requests SET started_at=COALESCE(started_at,?) WHERE id=?').run(timestamp, row.id)
    return
  }
  const payload = body.payload || {}
  const commandPayload = JSON.parse(command.payload_json || '{}')
  const payloadRoot = payload.root ?? payload.sourceRoot
  if (payload.browseId !== row.id || payload.nodeId !== row.node_id || payloadRoot !== row.root || payload.path !== row.path
    || (payload.cursor ?? null) !== (commandPayload.cursor ?? null) || commandPayload.browseId !== row.id
    || commandPayload.nodeId !== row.node_id || commandPayload.root !== row.root || commandPayload.path !== row.path) {
    throw new ApiError(409, 'SOURCE_BROWSE_ACK_MISMATCH', '来源目录 ACK 坐标不匹配')
  }
  if (body.status === 'UNKNOWN') {
    db.prepare("UPDATE source_browse_requests SET status='UNKNOWN',error_json=?,finished_at=? WHERE id=?")
      .run(JSON.stringify({ code: 'SOURCE_BROWSE_UNKNOWN', message: '来源目录结果未知' }), timestamp, row.id)
    return
  }
  if (body.status === 'FAILED') {
    db.prepare("UPDATE source_browse_requests SET status='FAILED',error_json=?,finished_at=? WHERE id=?")
      .run(JSON.stringify(safeOperationError(payload.error, 'SOURCE_BROWSE_FAILED')), timestamp, row.id)
    return
  }
  if (body.status !== 'COMPLETED') throw new ApiError(409, 'SOURCE_BROWSE_ACK_INVALID', '来源目录 ACK 状态无效')
  const result = {
    entries: directoryEntries(payload, row),
    nextCursor: typeof payload.nextCursor === 'string' ? payload.nextCursor.slice(0, 2048) : null,
    truncated: payload.truncated === true,
  }
  db.prepare("UPDATE source_browse_requests SET status='SUCCEEDED',result_json=?,error_json=NULL,finished_at=? WHERE id=?")
    .run(JSON.stringify(result), timestamp, row.id)
}
