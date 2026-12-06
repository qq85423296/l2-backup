import { randomUUID } from 'node:crypto'
import { ApiError } from '../lib/errors.js'
import { nowIso, transaction } from '../db.js'
import { audit } from '../policy.js'
import { requirePermission } from './access-control.js'
import { scopedActiveAccount } from './user-resources.js'
import {
  assertCloudManualReady, assertCurrentAccountMatchesSnapshot, cloudPackagePath, parseCloudArtifactPath,
  requireEnabledAccountProvider, safeDownloadName, safeOperationError, selectOnlineNode, snapshotForAccount,
  versionOperationCoordinates,
} from './storage-common.js'

function downloadDto(row) {
  return {
    download: {
      downloadId: row.id,
      status: row.status,
      path: row.path,
      ...(row.target_path ? { targetPath: row.target_path } : {}),
      ...(row.name ? { name: row.name } : {}),
      ...(row.size_bytes !== null ? { sizeBytes: row.size_bytes } : {}),
      ...(row.sha256 ? { sha256: row.sha256 } : {}),
      ...(row.error_json ? { error: JSON.parse(row.error_json) } : {}),
    },
  }
}

function cloudDownloadAccount(db, auth, accountId) {
  const account = scopedActiveAccount(db, auth, accountId)
  requireEnabledAccountProvider(db, account)
  assertCloudManualReady(db, account)
  return account
}

export function createStorageDownload(db, auth, accountId, body, requestId) {
  const account = cloudDownloadAccount(db, auth, accountId)
  const node = selectOnlineNode(db, auth, { permission: 'version.read', accountId: account.id })
  requirePermission(db, auth, 'version.read', { nodeId: node.id })
  requirePermission(db, auth, 'version.read', { accountId: account.id })
  const artifact = parseCloudArtifactPath(body?.path)
  const requestedVersionId = body?.versionId
  const requestedRunId = body?.runId
  for (const [value, label] of [[requestedVersionId, 'versionId'], [requestedRunId, 'runId']]) {
    if (value !== undefined && (typeof value !== 'string' || !value || value.length > 128)) {
      throw new ApiError(400, 'RUN_IDENTITY_INVALID', `${label} 必须是有效版本身份`)
    }
  }
  if (requestedVersionId && requestedRunId && requestedVersionId !== requestedRunId) {
    throw new ApiError(409, 'RUN_IDENTITY_MISMATCH', 'versionId 与 runId 必须指向同一版本')
  }
  const versionId = requestedVersionId || requestedRunId || artifact.versionId
  if (artifact.format === 'zip' && !versionId) {
    throw new ApiError(400, 'VERSION_ID_REQUIRED', 'ZIP 时间戳不是 runId；下载 ZIP 或内嵌条目必须携带 versionId/runId')
  }
  const version = db.prepare(`SELECT * FROM backup_sets WHERE id=? AND run_id=? AND target_account_id=?
    AND provider=? AND deleted_at IS NULL`).get(versionId, versionId, account.id, account.provider)
  if (!version) throw new ApiError(404, 'VERSION_NOT_FOUND', '下载版本不存在、已删除或不属于该存储账号')
  if (artifact.format === 'legacy' && artifact.runId !== version.run_id) {
    throw new ApiError(409, 'RUN_IDENTITY_MISMATCH', 'legacy 下载路径与请求版本身份不一致')
  }
  const coordinates = artifact.format === 'zip'
    ? versionOperationCoordinates(db, version, { requirePackageNaming: true })
    : null
  if (coordinates) {
    assertCurrentAccountMatchesSnapshot(account, coordinates)
    const expectedPackagePath = cloudPackagePath(coordinates.packageNaming, version.run_id, version.created_at)
    if (artifact.packagePath !== expectedPackagePath) {
      throw new ApiError(409, 'RUN_IDENTITY_MISMATCH', 'ZIP 路径的节点、账号、任务或时间戳不属于该版本不可变快照')
    }
  }
  const { config, generation } = assertCloudManualReady(db, account)
  const operationConfig = coordinates?.config || {
    ...(config.profile !== undefined ? { profile: config.profile } : {}),
    ...(config.dedicatedRootRef !== undefined ? { dedicatedRootRef: config.dedicatedRootRef } : {}),
    ...(config.namePath !== undefined ? { namePath: config.namePath } : {}),
    authGeneration: generation,
  }
  const rootRef = coordinates?.rootRef || account.root
  const accountSnapshot = coordinates?.accountSnapshot || snapshotForAccount(account, auth.user.id)
  const pathValue = artifact.path
  const id = randomUUID()
  const commandId = randomUUID()
  const timestamp = nowIso()
  return transaction(db, () => {
    const resumable = db.prepare(`SELECT r.* FROM storage_download_requests r JOIN commands c ON c.id=r.command_id
      WHERE r.requester_user_id=? AND r.account_id=? AND r.path=?
        AND json_extract(c.payload_json,'$.config.authGeneration')=?
        AND COALESCE(json_extract(c.payload_json,'$.runId'),?)=?
      ORDER BY r.created_at DESC,r.rowid DESC LIMIT 1`).get(auth.user.id, account.id, pathValue, operationConfig.authGeneration,
      artifact.format === 'legacy' ? version.run_id : null, version.run_id)
    if (resumable && ['PENDING', 'UNKNOWN'].includes(resumable.status)) return downloadDto(resumable)
    db.prepare(`INSERT INTO commands(id,node_id,run_id,restore_job_id,type,payload_json,status,created_at)
      VALUES(?,?,NULL,NULL,'STORAGE_DOWNLOAD',?,'PENDING',?)`).run(commandId, node.id, JSON.stringify({
      downloadId: id,
      versionId: version.id,
      runId: version.run_id,
      taskId: version.task_id,
      accountId: account.id,
      targetAccountId: account.id,
      path: pathValue,
      rootRef,
      config: operationConfig,
      artifact: {
        format: artifact.format,
        ...(artifact.packagePath ? { packagePath: artifact.packagePath } : {}),
        entryPath: artifact.entryPath,
      },
      entryPath: artifact.entryPath,
      accountSnapshot,
      credentialVersion: account.credential_version,
      ...(coordinates ? {
        subdirectory: coordinates.subdirectory,
        task: coordinates.taskSnapshot,
        taskSnapshot: coordinates.taskSnapshot,
        versionSnapshot: coordinates.versionSnapshot,
        packageNaming: coordinates.packageNaming,
        nodeName: coordinates.nodeName,
        accountName: coordinates.accountName,
        taskName: coordinates.taskName,
      } : {}),
    }), timestamp)
    db.prepare(`INSERT INTO storage_download_requests(
      id,organization_id,account_id,node_id,command_id,requester_user_id,path,status,created_at,updated_at
    ) VALUES(?,?,?,?,?,? ,?,'PENDING',?,?)`).run(id, account.organization_id, account.id, node.id, commandId,
      auth.user.id, pathValue, timestamp, timestamp)
    audit(db, auth, '请求云盘对象暂存下载', account.id, requestId, '已受理', {
      downloadId: id, commandId, path: pathValue, versionId: version.id, runId: version.run_id,
    })
    return downloadDto(db.prepare('SELECT * FROM storage_download_requests WHERE id=?').get(id))
  })
}

export function getStorageDownload(db, auth, accountId, downloadId) {
  const account = scopedActiveAccount(db, auth, accountId)
  requireEnabledAccountProvider(db, account)
  const row = db.prepare('SELECT * FROM storage_download_requests WHERE id=? AND account_id=? AND organization_id=?')
    .get(downloadId, account.id, account.organization_id)
  if (!row) throw new ApiError(404, 'DOWNLOAD_NOT_FOUND', '暂存下载记录不存在')
  if (row.requester_user_id !== auth.user.id && account.owner_user_id !== auth.user.id) {
    throw new ApiError(403, 'DOWNLOAD_READER_FORBIDDEN', '仅下载发起人或账号所有者可查看记录')
  }
  requirePermission(db, auth, 'version.read', { nodeId: row.node_id })
  requirePermission(db, auth, 'version.read', { accountId: account.id })
  return downloadDto(row)
}

function validateDownloadAck(db, row, command, payload) {
  const account = db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(row.account_id)
  if (!account) throw new ApiError(409, 'DOWNLOAD_ACK_ORPHAN', '下载账号已不存在')
  requireEnabledAccountProvider(db, account)
  const { generation } = assertCloudManualReady(db, account)
  const commandPayload = JSON.parse(command.payload_json || '{}')
  const expectedGeneration = commandPayload.config?.authGeneration
  const expectedNamePath = commandPayload.config?.namePath
  const namePathMatches = expectedNamePath === undefined || expectedNamePath === null
    ? payload.namePath === undefined || payload.namePath === null
    : payload.namePath === expectedNamePath
  if (payload.downloadId !== row.id || payload.accountId !== row.account_id || payload.path !== row.path
    || payload.rootRef !== commandPayload.rootRef || payload.authGeneration !== expectedGeneration
    || commandPayload.downloadId !== row.id || commandPayload.accountId !== row.account_id || commandPayload.path !== row.path
    || (payload.versionId !== undefined && payload.versionId !== commandPayload.versionId)
    || (payload.runId !== undefined && payload.runId !== commandPayload.runId)
    || (payload.taskId !== undefined && payload.taskId !== commandPayload.taskId)
    || (commandPayload.config?.dedicatedRootRef !== undefined
      && commandPayload.config.dedicatedRootRef !== commandPayload.rootRef)
    || generation !== expectedGeneration || account.root !== commandPayload.rootRef || !namePathMatches) {
    throw new ApiError(409, 'DOWNLOAD_ACK_MISMATCH', '下载 ACK 坐标、目录身份、专属根或授权代次不匹配')
  }
  return { commandPayload }
}

export function updateStorageDownloadForAck(db, command, body) {
  const row = db.prepare('SELECT * FROM storage_download_requests WHERE command_id=?').get(command.id)
  if (!row) throw new ApiError(409, 'DOWNLOAD_ACK_ORPHAN', '暂存下载 ACK 没有对应请求')
  const timestamp = nowIso()
  if (body.status === 'ACCEPTED') {
    db.prepare('UPDATE storage_download_requests SET started_at=COALESCE(started_at,?),updated_at=? WHERE id=?').run(timestamp, timestamp, row.id)
    return
  }
  const payload = body.payload || {}
  validateDownloadAck(db, row, command, payload)
  if (body.status === 'UNKNOWN') {
    db.prepare("UPDATE storage_download_requests SET status='UNKNOWN',error_json=?,finished_at=?,updated_at=? WHERE id=?")
      .run(JSON.stringify({ code: 'DOWNLOAD_UNKNOWN', message: '暂存下载结果未知，请核查 Agent 暂存区' }), timestamp, timestamp, row.id)
    return
  }
  if (body.status === 'FAILED') {
    db.prepare("UPDATE storage_download_requests SET status='FAILED',error_json=?,finished_at=?,updated_at=? WHERE id=?")
      .run(JSON.stringify(safeOperationError(payload.error, 'DOWNLOAD_FAILED')), timestamp, timestamp, row.id)
    return
  }
  if (body.status !== 'COMPLETED') throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '暂存下载 ACK 状态无效')
  const name = safeDownloadName(payload.name)
  const targetPath = `cloud-downloads/${row.id}/${name}`
  if (payload.targetPath !== targetPath || !Number.isSafeInteger(payload.sizeBytes) || payload.sizeBytes < 0
    || !/^sha256:[a-f0-9]{64}$/.test(payload.sha256 || '')) {
    throw new ApiError(409, 'DOWNLOAD_ACK_INVALID', '暂存路径、大小或 SHA-256 无效')
  }
  db.prepare(`UPDATE storage_download_requests SET status='SUCCEEDED',target_path=?,name=?,size_bytes=?,sha256=?,error_json=NULL,
    finished_at=?,updated_at=? WHERE id=?`).run(targetPath, name, payload.sizeBytes, payload.sha256, timestamp, timestamp, row.id)
}
