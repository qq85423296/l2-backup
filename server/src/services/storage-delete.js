import { ApiError } from '../lib/errors.js'
import { nowIso, transaction } from '../db.js'
import { audit, scopedNode } from '../policy.js'
import { requirePermission } from './access-control.js'
import { scopedActiveAccount } from './user-resources.js'
import { accountConfig, requireAccountOwner } from './storage-common.js'
import { getProviderDefinition } from './provider-registry.js'

export function deleteStorageAccount(db, auth, accountId, requestId) {
  const account = scopedActiveAccount(db, auth, accountId)
  requirePermission(db, auth, 'storage.bind', { accountId: account.id })
  if (account.provider !== 'local-fs') requireAccountOwner(account, auth)
  const nodeReferences = db.prepare('SELECT COUNT(*) AS count FROM storage_account_nodes WHERE account_id=?').get(account.id).count
  if (nodeReferences > 0) throw new ApiError(409, 'ACCOUNT_NODE_REFERENCED', '该存储账号仍被节点引用，请先在节点侧解除绑定')
  const taskReferences = db.prepare('SELECT COUNT(*) AS count FROM backup_tasks WHERE target_account_id=?').get(account.id).count
  if (taskReferences > 0) throw new ApiError(409, 'ACCOUNT_TASK_REFERENCED', '该存储账号仍被备份任务引用，请先处理相关任务')
  const historyReferences = db.prepare('SELECT (SELECT COUNT(*) FROM backup_runs WHERE target_account_id=?)+(SELECT COUNT(*) FROM backup_sets WHERE target_account_id=?) AS count')
    .get(account.id, account.id).count
  if (historyReferences > 0) throw new ApiError(409, 'ACCOUNT_HISTORY_REFERENCED', '该存储账号已有历史运行或版本，不能删除历史证据')
  const currentAuthId = accountConfig(account).currentAuthId
  const activeAuthorizations = currentAuthId
    ? db.prepare("SELECT COUNT(*) AS count FROM storage_auth_requests WHERE id=? AND status IN ('PENDING','AUTH_REQUIRED')").get(currentAuthId).count
    : 0
  if (activeAuthorizations > 0) throw new ApiError(409, 'ACCOUNT_OPERATION_ACTIVE', '该存储账号仍有进行中的授权，请等待完成或重新检查后再删除')
  return transaction(db, () => {
    db.prepare('DELETE FROM storage_accounts WHERE id=?').run(account.id)
    audit(db, auth, '删除存储账号', account.id, requestId, '已删除', { provider: account.provider, name: account.name })
    return { deleted: true, accountId: account.id }
  })
}

export function unbindNodeStorageAccount(db, auth, nodeId, body, requestId) {
  if (typeof body.accountId !== 'string' || !body.accountId) throw new ApiError(400, 'ACCOUNT_ID_REQUIRED', '请选择要解除绑定的存储账号')
  const node = scopedNode(db, auth, nodeId)
  requirePermission(db, auth, 'storage.bind', { nodeId })
  const account = scopedActiveAccount(db, auth, body.accountId)
  if (account.provider !== 'local-fs'
    && !['required', 'optional'].includes(getProviderDefinition(db, account.provider).capabilities?.nodeBinding)) {
    throw new ApiError(400, 'PROVIDER_INVALID', '节点侧解绑仅适用于声明节点绑定的插件账号')
  }
  requireAccountOwner(account, auth)
  requirePermission(db, auth, 'storage.bind', { accountId: account.id })
  const binding = db.prepare('SELECT 1 AS ok FROM storage_account_nodes WHERE account_id=? AND node_id=?').get(account.id, node.id)
  if (!binding) throw new ApiError(409, 'ACCOUNT_BINDING_NOT_FOUND', '该节点与存储账号之间不存在绑定关系')
  const taskReferences = db.prepare('SELECT COUNT(*) AS count FROM backup_tasks WHERE target_account_id=?').get(account.id).count
  if (taskReferences > 0) throw new ApiError(409, 'ACCOUNT_TASK_REFERENCED', '该存储账号仍被备份任务引用，请先处理相关任务后再解绑')
  const currentAuthId = accountConfig(account).currentAuthId
  const activeAuthorization = currentAuthId
    ? db.prepare(`SELECT r.id,r.status AS auth_status,r.command_id,c.status AS command_status
      FROM storage_auth_requests r LEFT JOIN commands c ON c.id=r.command_id WHERE r.id=?`).get(currentAuthId)
    : null
  if (activeAuthorization?.auth_status === 'PENDING' && activeAuthorization.command_status !== 'PENDING') {
    throw new ApiError(409, 'ACCOUNT_OPERATION_ACTIVE', '该存储账号的授权正在由节点执行，请先重新检查结果后再解绑')
  }
  const activeBrowse = db.prepare("SELECT COUNT(*) AS count FROM storage_browse_requests WHERE account_id=? AND status='PENDING'").get(account.id).count
  const activeDownloads = db.prepare("SELECT COUNT(*) AS count FROM storage_download_requests WHERE account_id=? AND status='PENDING'").get(account.id).count
  if (activeBrowse + activeDownloads > 0) throw new ApiError(409, 'ACCOUNT_OPERATION_ACTIVE', '该存储账号仍有目录浏览或下载任务，请等待完成后再解绑')
  return transaction(db, () => {
    if (activeAuthorization && ['PENDING', 'AUTH_REQUIRED'].includes(activeAuthorization.auth_status)) {
      const timestamp = nowIso()
      db.prepare("UPDATE storage_auth_requests SET status='FAILED',auth_page_url=NULL,qr_image_data_uri=NULL,error_json=?,finished_at=?,updated_at=? WHERE id=?")
        .run(JSON.stringify({ code: 'AUTH_CANCELLED_BY_UNBIND', message: '用户解除节点绑定，本次授权已取消' }), timestamp, timestamp, activeAuthorization.id)
      if (activeAuthorization.command_status === 'PENDING') {
        db.prepare("UPDATE commands SET status='CANCELLED',message='授权在投递前由用户解绑取消',completed_at=? WHERE id=?")
          .run(timestamp, activeAuthorization.command_id)
      }
    }
    db.prepare('DELETE FROM storage_account_nodes WHERE account_id=? AND node_id=?').run(account.id, node.id)
    const config = accountConfig(account)
    const nextConfig = { ...config, profile: 'default', dedicatedRootRef: '', namePath: null, authGeneration: 0, currentAuthId: null }
    db.prepare("UPDATE storage_accounts SET status='pending-node',root='',config_json=?,updated_at=? WHERE id=?")
      .run(JSON.stringify(nextConfig), nowIso(), account.id)
    audit(db, auth, '节点解除存储账号绑定', account.id, requestId, '待重新绑定', { nodeId: node.id, accountId: account.id })
    return { unbound: true, nodeId: node.id, accountId: account.id }
  })
}

function cascadeDeleteNode(db, auth, node, requestId) {
  const counts = {
    tasks: db.prepare('SELECT COUNT(*) AS count FROM backup_tasks WHERE node_id=?').get(node.id).count,
    runs: db.prepare('SELECT COUNT(*) AS count FROM backup_runs WHERE node_id=?').get(node.id).count,
    versions: db.prepare('SELECT COUNT(*) AS count FROM backup_sets WHERE node_id=?').get(node.id).count,
    commands: db.prepare('SELECT COUNT(*) AS count FROM commands WHERE node_id=?').get(node.id).count,
  }
  const boundAccounts = db.prepare('SELECT account_id FROM storage_account_nodes WHERE node_id=?').all(node.id)
  return transaction(db, () => {
    if (db.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type='table' AND name='recovery_evidence'").get()) {
      db.prepare('DELETE FROM recovery_evidence WHERE node_id=?').run(node.id)
    }
    db.prepare('DELETE FROM storage_auth_requests WHERE node_id=?').run(node.id)
    db.prepare('DELETE FROM storage_browse_requests WHERE node_id=?').run(node.id)
    db.prepare('DELETE FROM storage_download_requests WHERE node_id=?').run(node.id)
    db.prepare('DELETE FROM commands WHERE node_id=?').run(node.id)
    db.prepare('DELETE FROM restore_jobs WHERE node_id=?').run(node.id)
    db.prepare('DELETE FROM run_events WHERE node_id=?').run(node.id)
    db.prepare('DELETE FROM event_batches WHERE node_id=?').run(node.id)
    db.prepare('DELETE FROM backup_sets WHERE node_id=?').run(node.id)
    db.prepare('DELETE FROM backup_runs WHERE node_id=?').run(node.id)
    db.prepare('DELETE FROM backup_tasks WHERE node_id=?').run(node.id)
    db.prepare('DELETE FROM storage_account_nodes WHERE node_id=?').run(node.id)
    for (const { account_id: accountId } of boundAccounts) {
      const account = db.prepare('SELECT config_json FROM storage_accounts WHERE id=?').get(accountId)
      if (!account) continue
      const config = JSON.parse(account.config_json || '{}')
      db.prepare("UPDATE storage_accounts SET status='pending-node',root='',config_json=?,updated_at=? WHERE id=?")
        .run(JSON.stringify({ ...config, profile: 'default', dedicatedRootRef: '', namePath: null, authGeneration: 0, currentAuthId: null }), nowIso(), accountId)
    }
    db.prepare('DELETE FROM nodes WHERE id=?').run(node.id)
    audit(db, auth, '级联删除节点及历史记录', node.id, requestId, '已删除', { ...counts, cloudAccountsReset: boundAccounts.length })
    return { deleted: true, nodeId: node.id, cascade: true, counts, cloudAccountsReset: boundAccounts.length }
  })
}

export function deleteNode(db, auth, nodeId, requestId, { cascade = false } = {}) {
  const node = scopedNode(db, auth, nodeId)
  requirePermission(db, auth, 'node.approve', { nodeId })
  if (cascade) {
    const lastHeartbeat = Date.parse(node.last_heartbeat || '')
    if (node.enabled && Number.isFinite(lastHeartbeat) && Date.now() - lastHeartbeat < 5 * 60 * 1000) {
      throw new ApiError(409, 'NODE_ONLINE', '节点仍在在线上报，请先在源服务器停止 Agent，再级联删除节点')
    }
    return cascadeDeleteNode(db, auth, node, requestId)
  }
  const storageReferences = db.prepare('SELECT COUNT(*) AS count FROM storage_account_nodes WHERE node_id=?').get(node.id).count
  if (storageReferences > 0) throw new ApiError(409, 'NODE_STORAGE_REFERENCED', '该节点仍引用存储账号，请先解除存储绑定')
  const taskReferences = db.prepare('SELECT COUNT(*) AS count FROM backup_tasks WHERE node_id=?').get(node.id).count
  if (taskReferences > 0) throw new ApiError(409, 'NODE_TASK_REFERENCED', '该节点仍被备份任务引用，请先处理相关任务')
  const historyReferences = db.prepare('SELECT (SELECT COUNT(*) FROM backup_runs WHERE node_id=?)+(SELECT COUNT(*) FROM backup_sets WHERE node_id=?)+(SELECT COUNT(*) FROM commands WHERE node_id=?) AS count')
    .get(node.id, node.id, node.id).count
  if (historyReferences > 0) throw new ApiError(409, 'NODE_HISTORY_REFERENCED', '该节点已有历史运行或版本，不能删除历史证据')
  const activeCommands = db.prepare("SELECT COUNT(*) AS count FROM commands WHERE node_id=? AND status IN ('PENDING','DELIVERED','ACCEPTED')").get(node.id).count
  if (activeCommands > 0) throw new ApiError(409, 'NODE_OPERATION_ACTIVE', '该节点仍有活动命令，请等待处理完成后再删除')
  const lastHeartbeat = Date.parse(node.last_heartbeat || '')
  if (node.enabled && Number.isFinite(lastHeartbeat) && Date.now() - lastHeartbeat < 5 * 60 * 1000) {
    throw new ApiError(409, 'NODE_ONLINE', '节点仍在在线上报，请先在源服务器停止 Agent，再删除节点')
  }
  return transaction(db, () => {
    db.prepare('DELETE FROM nodes WHERE id=?').run(node.id)
    audit(db, auth, '删除节点', node.id, requestId, '已删除', { name: node.name })
    return { deleted: true, nodeId: node.id }
  })
}
