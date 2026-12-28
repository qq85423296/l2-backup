import { createHash, randomUUID } from 'node:crypto'
import path from 'node:path'
import { ApiError } from '../lib/errors.js'
import { nowIso, transaction } from '../db.js'
import { audit, scopedAccount, scopedNode, scopedTask, scopedVersion } from '../policy.js'
import { requirePermission } from './access-control.js'
import {
  assertCurrentAccountMatchesSnapshot, requireEnabledAccountProvider, safeOperationError, versionOperationCoordinates,
} from './storage-common.js'
import { activeDeletion } from './backup-delete.js'
import { restoreDto } from './control.js'
import { idempotent } from './idempotency.js'

/**
 * 1.1.0 原文件恢复控制面（开发方案 §11.7 冻结契约）。
 *
 * 专用 POST /api/v1/backup-sets/:id/restore-originals 入口：沿用恢复权限、
 * 任务与账号归属、原始存储快照、删除互斥及目标节点已上报的下载根；
 * 默认目录 original-<作业ID>，指定目录必须是全新的安全相对目录。
 * paths 只接受批次清单内的 1 到 1000 个唯一规范相对路径；控制面与节点
 * 各自展开清单，按路径 JavaScript 字符串升序映射为
 * [path,"file",size,plaintextDigest] / [path,"directory",null,null] 元组，
 * 用 UTF-8 JSON.stringify(元组数组) 计算 selectionDigest（sha256:hex64）。
 * 完成回执按命令和作业逐字段严格核对，部分完成或字段错误一律拒绝；
 * 失败回执只保留脱敏错误与批次清单内的相对 failedPaths（至多 20 项）。
 */

const SELECTION_MAX_PATHS = 1000
const SELECTION_PATH_MAX_LENGTH = 1024
const TARGET_PATH_MAX_LENGTH = 256
const TARGET_PATH_MAX_DEPTH = 8
const FAILED_PATHS_LIMIT = 20
const FORBIDDEN_ORIGINAL_BODY_FIELDS = ['files', 'includeObjects', 'expectedFiles', 'expectedComplete', 'downloadOnly', 'operation']

function isCanonicalRelativePath(value) {
  if (typeof value !== 'string' || !value || value.length > SELECTION_PATH_MAX_LENGTH) return false
  if (value.includes('\0') || value.includes('\\')) return false
  if (path.posix.isAbsolute(value) || path.win32.isAbsolute(value)) return false
  const segments = value.split('/')
  if (segments.some(segment => !segment || segment === '.' || segment === '..')) return false
  return path.posix.normalize(value) === value
}

function invalidManifest(message) {
  return new ApiError(409, 'MANIFEST_INVALID', message)
}

/**
 * 只加载完整有效的清单：缺失或截断按 §11.7.1 提示改用下载备份包或离线
 * 取回；条目路径、类型、文件大小与明文摘要异常均视为无效清单并拒绝。
 */
export function loadOriginalManifest(version) {
  if (version.manifest_truncated) {
    throw new ApiError(409, 'MANIFEST_INCOMPLETE', '批次清单缺失或已截断，只能使用下载备份包或离线取回')
  }
  let manifest
  try { manifest = JSON.parse(version.manifest_json || '[]') } catch {
    throw invalidManifest('批次清单无法解析，只能使用下载备份包或离线取回')
  }
  if (!Array.isArray(manifest)) throw invalidManifest('批次清单格式无效，只能使用下载备份包或离线取回')
  if (manifest.length === 0) throw new ApiError(409, 'MANIFEST_INCOMPLETE', '批次清单为空，只能使用下载备份包或离线取回')
  const entries = new Map()
  for (const entry of manifest) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) throw invalidManifest('批次清单包含无效条目')
    if (!isCanonicalRelativePath(entry.path)) throw invalidManifest('批次清单包含非法路径')
    if (entries.has(entry.path)) throw invalidManifest(`批次清单路径重复：${entry.path}`)
    if (entry.type === 'file') {
      if (!Number.isSafeInteger(entry.size) || entry.size < 0) throw invalidManifest(`批次清单文件大小无效：${entry.path}`)
      if (typeof entry.plaintextDigest !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(entry.plaintextDigest)) {
        throw invalidManifest(`批次清单文件摘要无效：${entry.path}`)
      }
      entries.set(entry.path, { path: entry.path, type: 'file', size: entry.size, plaintextDigest: entry.plaintextDigest })
    } else if (entry.type === 'directory') {
      entries.set(entry.path, { path: entry.path, type: 'directory' })
    } else {
      throw invalidManifest(`批次清单条目类型无效：${entry.path}`)
    }
  }
  // 与 Agent 清单校验一致：任何条目路径的祖先都不能是文件；文件路径
  // 下面即使只有空目录也会产生目录/文件歧义，按无效清单失败闭合。
  for (const entryPath of entries.keys()) {
    const segments = entryPath.split('/')
    for (let index = 1; index < segments.length; index += 1) {
      const ancestor = segments.slice(0, index).join('/')
      if (entries.get(ancestor)?.type === 'file') {
        throw invalidManifest(`批次清单存在文件/目录路径冲突：${ancestor}`)
      }
    }
  }
  return entries
}

/**
 * 按冻结契约展开选择：目录包含按斜线分隔的全部后代，交叠选择只计一次，
 * 隐式父目录不参与统计。结果按路径 JavaScript 字符串升序排列并映射为
 * 固定元组，selectionDigest 即元组数组 UTF-8 JSON 的 sha256:hex64。
 */
export function expandOriginalSelection(entries, requestedPaths) {
  const requested = new Set()
  for (const value of requestedPaths) {
    if (!isCanonicalRelativePath(value)) {
      throw new ApiError(400, 'UNSAFE_PATH', '选择路径必须是安全的规范化相对路径')
    }
    if (requested.has(value)) throw new ApiError(400, 'SELECTION_PATH_DUPLICATE', `选择路径重复：${value}`)
    if (!entries.has(value)) throw new ApiError(409, 'SELECTION_PATH_UNKNOWN', `选择路径不在批次清单内：${value}`)
    requested.add(value)
  }
  const selected = []
  for (const [entryPath, entry] of entries) {
    let chosen = requested.has(entryPath)
    if (!chosen) {
      const segments = entryPath.split('/')
      for (let index = 1; index < segments.length && !chosen; index += 1) {
        chosen = requested.has(segments.slice(0, index).join('/'))
      }
    }
    if (chosen) selected.push(entry)
  }
  selected.sort((left, right) => (left.path < right.path ? -1 : left.path > right.path ? 1 : 0))
  let fileCount = 0
  let directoryCount = 0
  let sizeBytes = 0
  const tuples = selected.map(entry => {
    if (entry.type === 'file') {
      fileCount += 1
      sizeBytes += entry.size
      return [entry.path, 'file', entry.size, entry.plaintextDigest]
    }
    directoryCount += 1
    return [entry.path, 'directory', null, null]
  })
  if (!Number.isSafeInteger(sizeBytes)) throw invalidManifest('批次清单文件大小合计超出安全整数范围')
  const selectionDigest = `sha256:${createHash('sha256').update(JSON.stringify(tuples), 'utf8').digest('hex')}`
  return {
    selectedPaths: selected.map(entry => entry.path),
    tuples,
    selectionDigest,
    fileCount,
    directoryCount,
    sizeBytes,
  }
}

function validateTargetPath(value) {
  if (typeof value !== 'string' || !value || value.includes('\0') || value.includes('\\')
    || path.posix.isAbsolute(value) || path.win32.isAbsolute(value)) {
    throw new ApiError(400, 'UNSAFE_PATH', 'targetPath 必须是全新的安全相对目录')
  }
  const segments = value.split('/')
  if (segments.some(segment => !segment || segment === '.' || segment === '..')) {
    throw new ApiError(400, 'UNSAFE_PATH', 'targetPath 包含不安全路径段')
  }
  if (path.posix.normalize(value) !== value) throw new ApiError(400, 'UNSAFE_PATH', 'targetPath 必须是规范化相对路径')
  if (value.length > TARGET_PATH_MAX_LENGTH || segments.length > TARGET_PATH_MAX_DEPTH) {
    throw new ApiError(400, 'UNSAFE_PATH', `原文件恢复目录最长 ${TARGET_PATH_MAX_LENGTH} 字符且最多 ${TARGET_PATH_MAX_DEPTH} 层`)
  }
  return value
}

function progressObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {}
  return value
}

function receiptError(message) {
  return new ApiError(409, 'ORIGINAL_ACK_INVALID', message)
}

function manifestPathSet(db, versionId) {
  try {
    const version = db.prepare('SELECT * FROM backup_sets WHERE id=?').get(versionId)
    if (!version) return new Set()
    return new Set(loadOriginalManifest(version).keys())
  } catch {
    // 清单不可读时过滤失败信息为空；失败诊断不得因清单问题而拒收终态。
    return new Set()
  }
}

/**
 * 失败信息过滤：failedPaths 只保留批次清单内的相对路径，至多 20 项；
 * 绝对路径、越界路径与未知路径一律丢弃，错误对象沿用 safeOperationError 脱敏。
 */
function filterFailedPaths(db, versionId, value) {
  if (value === undefined || value === null) return []
  if (!Array.isArray(value)) throw receiptError('failedPaths 必须是字符串数组')
  const known = manifestPathSet(db, versionId)
  const filtered = []
  const seen = new Set()
  for (const item of value) {
    if (filtered.length >= FAILED_PATHS_LIMIT) break
    if (typeof item !== 'string' || !isCanonicalRelativePath(item)) continue
    if (!known.has(item)) continue
    if (seen.has(item)) continue
    seen.add(item)
    filtered.push(item)
  }
  return filtered
}

function requireOriginalRestoreAccess(db, auth, versionId, body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new ApiError(400, 'RESTORE_BODY_INVALID', '原文件恢复请求必须是 JSON 对象')
  }
  if (body.mode !== 'original') {
    throw new ApiError(400, 'RESTORE_OPERATION_INVALID', '原文件恢复必须声明 mode=original 并使用专用入口')
  }
  for (const field of FORBIDDEN_ORIGINAL_BODY_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(body, field)) {
      throw new ApiError(400, 'RESTORE_OPERATION_INVALID', `原文件恢复专用入口不接受原包字段：${field}`)
    }
  }
  const version = scopedVersion(db, auth, versionId)
  if (version.deleted_at) throw new ApiError(409, 'VERSION_DELETED', '备份批次已删除，不能恢复原文件')
  scopedTask(db, auth, version.task_id)
  const account = scopedAccount(db, auth, version.target_account_id)
  requireEnabledAccountProvider(db, account)
  if (account.provider !== version.provider) throw new ApiError(409, 'ACCOUNT_SNAPSHOT_MISMATCH', '批次 Provider 与当前账号不一致')
  requirePermission(db, auth, 'restore.create', { nodeId: version.node_id })
  requirePermission(db, auth, 'restore.create', { accountId: account.id })
  if (typeof body.targetNodeId !== 'string' || !body.targetNodeId) {
    throw new ApiError(400, 'TARGET_NODE_REQUIRED', '原文件恢复必须指定目标节点')
  }
  const node = scopedNode(db, auth, body.targetNodeId)
  if (node.deleted_at || !node.enabled) throw new ApiError(409, 'NODE_DISABLED', '目标节点不可用于原文件恢复')
  requirePermission(db, auth, 'restore.create', { nodeId: node.id })
  if (!node.download_root) {
    throw new ApiError(409, 'DOWNLOAD_ROOT_REQUIRED', '目标节点尚未上报可写备份下载目录；请配置 AGENT_DOWNLOAD_ROOT 并重启 Agent')
  }
  return { version, account, node }
}

export function createOriginalRestore(db, auth, versionId, body, requestId) {
  return persistOriginalRestore(db, auth, requireOriginalRestoreAccess(db, auth, versionId, body), body, requestId)
}

function persistOriginalRestore(db, auth, { version, account, node }, body, requestId) {
  if (typeof body.manifestDigest !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(body.manifestDigest)) {
    throw new ApiError(400, 'MANIFEST_DIGEST_INVALID', 'manifestDigest 必须是 sha256 加冒号及 64 位小写十六进制')
  }
  const entries = loadOriginalManifest(version)
  if (body.manifestDigest !== version.manifest_digest) {
    throw new ApiError(409, 'MANIFEST_DIGEST_MISMATCH', '清单摘要与批次不一致，请重新读取清单后再选择')
  }
  if (!Array.isArray(body.paths) || body.paths.length < 1 || body.paths.length > SELECTION_MAX_PATHS) {
    throw new ApiError(400, 'SELECTION_PATHS_INVALID', `paths 必须包含 1 到 ${SELECTION_MAX_PATHS} 个唯一规范相对路径`)
  }
  const expansion = expandOriginalSelection(entries, body.paths)
  const targetPath = body.targetPath === undefined || body.targetPath === null ? '' : validateTargetPath(body.targetPath)
  // 原始存储快照与不可变坐标：恢复永远使用备份创建时的 rootRef、
  // 授权代次与命名快照；local-fs 的 rootRef 已包含任务子目录，只拼接一次。
  const coordinates = versionOperationCoordinates(db, version)
  assertCurrentAccountMatchesSnapshot(account, coordinates)
  const repositoryRoot = version.provider === 'local-fs' && coordinates.subdirectory
    ? path.posix.join(coordinates.rootRef, coordinates.subdirectory) : coordinates.rootRef
  const id = randomUUID()
  const finalTargetPath = targetPath || `original-${id}`
  const commandId = randomUUID()
  const timestamp = nowIso()
  const persist = () => {
    // 事务内复核批次仍在且删除不在途：删除在途时不得新发起恢复。
    const current = db.prepare('SELECT * FROM backup_sets WHERE id=?').get(version.id)
    if (!current || current.deleted_at) throw new ApiError(409, 'VERSION_DELETED', '备份批次已删除，不能恢复原文件')
    if (activeDeletion(db, version.id)) {
      throw new ApiError(409, 'DELETE_IN_PROGRESS', '版本已有进行中的删除命令，不能发起原文件恢复')
    }
    db.prepare(`INSERT INTO restore_jobs(
        id,organization_id,version_id,task_id,node_id,target_path,operation,target_root,files_json,status,operator_user_id,created_at,updated_at
      ) VALUES(?,?,?,?,?,?, 'original',?,?,?,?,?,?)`).run(id, node.organization_id, version.id, version.task_id, node.id,
      finalTargetPath, node.download_root, JSON.stringify(body.paths), '排队中', auth.user.id, timestamp, timestamp)
    // 沿用 RESTORE_DOWNLOAD 的身份、下载根和存储快照字段；新增原文件
    // 恢复字段，不携带原包下载的 files、includeObjects 或 expectedFiles。
    db.prepare(`INSERT INTO commands(id,node_id,run_id,restore_job_id,type,payload_json,created_at) VALUES(?,?,NULL,?,'RESTORE_DOWNLOAD',?,?)`)
      .run(commandId, node.id, id, JSON.stringify({
        restoreJobId: id,
        versionId: version.id,
        runId: version.run_id,
        taskId: version.task_id,
        targetPath: finalTargetPath,
        targetRoot: node.download_root,
        downloadOnly: false,
        mode: 'original',
        paths: body.paths,
        manifestDigest: body.manifestDigest,
        selectionDigest: expansion.selectionDigest,
        fileCount: expansion.fileCount,
        directoryCount: expansion.directoryCount,
        sizeBytes: expansion.sizeBytes,
        subdirectory: coordinates.subdirectory,
        provider: version.provider,
        accountId: version.target_account_id,
        targetAccountId: version.target_account_id,
        rootRef: repositoryRoot,
        repositoryRoot,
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
    audit(db, auth, '发起原文件恢复', id, requestId, '已受理', {
      versionId: version.id,
      targetNodeId: node.id,
      targetRoot: node.download_root,
      targetPath: finalTargetPath,
      manifestDigest: body.manifestDigest,
      selectionDigest: expansion.selectionDigest,
      fileCount: expansion.fileCount,
      directoryCount: expansion.directoryCount,
      sizeBytes: expansion.sizeBytes,
      requestedPaths: body.paths.length,
    })
    return { restoreJob: restoreDto(db.prepare('SELECT * FROM restore_jobs WHERE id=?').get(id)), commandId }
  }
  return db.isTransaction === true ? persist() : transaction(db, persist)
}

/**
 * 原文件恢复专用幂等入口。幂等键校验、哈希、命中/冲突/过期判断与保存
 * 复用通用 idempotent；当前归属与恢复权限在事务内、查询幂等记录前复核，
 * 资源转移后旧账号不能取回历史响应。
 */
export function idempotentOriginalRestore(db, auth, route, versionId, key, body, requestId) {
  let access
  return idempotent(
    db, auth, route, key, body, 202,
    () => persistOriginalRestore(db, auth, access, body, requestId),
    () => { access = requireOriginalRestoreAccess(db, auth, versionId, body) },
  )
}

function assertOriginalCompletionHasNoFailure(payload) {
  if (payload.failedPaths !== undefined && payload.failedPaths !== null) {
    if (!Array.isArray(payload.failedPaths)) throw receiptError('完成回执 failedPaths 必须是数组')
    if (payload.failedPaths.length > 0) throw receiptError('完成回执不得同时包含非空 failedPaths')
  }
  if (payload.partial !== undefined && payload.partial !== false) {
    throw receiptError('完成回执不得声明 partial')
  }
  if (payload.error !== undefined && payload.error !== null) {
    throw receiptError('完成回执不得同时包含 error')
  }
  if (payload.errors !== undefined && payload.errors !== null
    && (!Array.isArray(payload.errors) || payload.errors.length > 0)) {
    throw receiptError('完成回执不得同时包含 errors')
  }
  if (payload.success === false || payload.succeeded === false || payload.ok === false
    || payload.complete === false || payload.completed === false || payload.failed === true
    || payload.incomplete === true || payload.status === 'PARTIAL' || payload.result === 'PARTIAL') {
    throw receiptError('完成回执不得包含失败或未完成信息')
  }
  if (Number.isSafeInteger(payload.failedCount) && payload.failedCount > 0) {
    throw receiptError('完成回执不得同时报告失败项')
  }
}

export function updateOriginalRestoreForAck(db, command, body) {
  const row = db.prepare("SELECT * FROM restore_jobs WHERE id=? AND operation='original'").get(command.restore_job_id)
  const commandPayload = JSON.parse(command.payload_json || '{}')
  if (!row || commandPayload.restoreJobId !== row.id || command.node_id !== row.node_id) {
    throw new ApiError(409, 'ORIGINAL_ACK_ORPHAN', '原文件恢复 ACK 没有对应恢复作业')
  }
  const payload = body.payload && typeof body.payload === 'object' && !Array.isArray(body.payload) ? body.payload : {}
  const timestamp = nowIso()
  if (body.status === 'ACCEPTED') {
    db.prepare("UPDATE restore_jobs SET status='恢复执行中',started_at=COALESCE(started_at,?),progress_json=?,updated_at=? WHERE id=?")
      .run(timestamp, JSON.stringify(progressObject(payload.progress)), timestamp, row.id)
    return
  }
  if ((payload.restoreJobId !== undefined && payload.restoreJobId !== row.id)
    || (payload.versionId !== undefined && payload.versionId !== row.version_id)) {
    throw new ApiError(409, 'ORIGINAL_ACK_MISMATCH', '原文件恢复 ACK 作业或批次身份不匹配')
  }
  if (body.status === 'UNKNOWN') {
    // 结果未知保留等待对账：不写 finished_at，删除互斥继续生效。
    db.prepare("UPDATE restore_jobs SET status='结果未知',error_json=?,updated_at=? WHERE id=?")
      .run(JSON.stringify(safeOperationError(payload.error, 'ORIGINAL_UNKNOWN')), timestamp, row.id)
    return
  }
  if (body.status === 'FAILED') {
    // 旧 Agent 对新命令的拒绝同样走失败终态：作业可以结束，不再悬挂。
    const error = safeOperationError(payload.error, 'ORIGINAL_FAILED')
    const failedPaths = filterFailedPaths(db, row.version_id, payload.failedPaths)
    db.prepare("UPDATE restore_jobs SET status='恢复失败',result_json=NULL,error_json=?,finished_at=?,updated_at=? WHERE id=?")
      .run(JSON.stringify(failedPaths.length ? { ...error, failedPaths } : error), timestamp, timestamp, row.id)
    return
  }
  if (body.status !== 'COMPLETED') throw receiptError('原文件恢复 ACK 状态无效')
  assertOriginalCompletionHasNoFailure(payload)
  // 严格成功回执：所有字段按命令与作业逐项核对；失败、结果未知和部分
  // 完成均不算成功，targetDir 必须与上报根及目标路径精确匹配。
  const targetDir = payload.targetDir
  if (typeof targetDir !== 'string' || !path.posix.isAbsolute(targetDir)
    || path.posix.normalize(targetDir) !== targetDir
    || targetDir !== path.posix.join(row.target_root, row.target_path)) {
    throw receiptError('完成回执 targetDir 必须与上报下载根及目标路径精确一致')
  }
  if (payload.mode !== 'original') throw receiptError('完成回执缺少 mode=original')
  if (payload.commandId !== command.id) throw receiptError('完成回执命令标识不一致')
  if (payload.restoreJobId !== row.id) throw receiptError('完成回执作业标识不一致')
  if (payload.versionId !== row.version_id) throw receiptError('完成回执批次标识不一致')
  if (payload.manifestDigest !== commandPayload.manifestDigest) throw receiptError('完成回执清单摘要与命令不一致')
  if (payload.selectionDigest !== commandPayload.selectionDigest) throw receiptError('完成回执选择摘要与命令不一致')
  if (!Number.isSafeInteger(payload.fileCount) || payload.fileCount !== commandPayload.fileCount) {
    throw receiptError('完成回执文件数与命令不一致')
  }
  if (!Number.isSafeInteger(payload.directoryCount) || payload.directoryCount !== commandPayload.directoryCount) {
    throw receiptError('完成回执目录数与命令不一致')
  }
  if (!Number.isSafeInteger(payload.sizeBytes) || payload.sizeBytes !== commandPayload.sizeBytes) {
    throw receiptError('完成回执字节数与命令不一致')
  }
  if (payload.verified !== true) throw receiptError('完成回执必须声明 verified=true')
  // 校验通过才标记已完成，并向恢复中心投影同一回执结果。
  db.prepare("UPDATE restore_jobs SET status='已完成',result_json=?,progress_json='{}',error_json=NULL,finished_at=?,updated_at=? WHERE id=?")
    .run(JSON.stringify({
      mode: 'original',
      commandId: command.id,
      restoreJobId: row.id,
      versionId: row.version_id,
      targetDir,
      manifestDigest: commandPayload.manifestDigest,
      selectionDigest: commandPayload.selectionDigest,
      fileCount: commandPayload.fileCount,
      directoryCount: commandPayload.directoryCount,
      sizeBytes: commandPayload.sizeBytes,
      verified: true,
    }), timestamp, timestamp, row.id)
}
