import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { browseExternalStorageDirect } from './direct-storage-browser.js'
import { setTimeout as delay } from 'node:timers/promises'
import { ApiError } from '../lib/errors.js'
import { nowIso, transaction } from '../db.js'
import { audit, scopedNode } from '../policy.js'
import { requirePermission } from './access-control.js'
import { createAccount } from './admin-pages.js'
import { scopedActiveAccount } from './user-resources.js'
import { assertProviderEnabled, getProviderDefinition, isOfficialDirectProvider, officialDirectProviderName } from './provider-registry.js'
import {
  accountAuthGeneration, accountConfig, assertCloudManualReady, requireAccountOwner, requireEnabledAccountProvider,
  safeOperationError, selectOnlineNode, singleAccountNode, snapshotForAccount,
} from './storage-common.js'
import { assertUniquePackageName, packageName } from './resource-names.js'
import { accountDefaultBackupDirectory, defaultBackupDirectory } from './organization-settings.js'
import { requireDirectStorageAccount } from './cloud-workspace.js'

function normalizeBrowsePath(value = '') {
  if (value === '' || value === undefined || value === null) return ''
  if (typeof value !== 'string' || value.length > 1024 || value.includes('\0') || value.includes('\\') || path.posix.isAbsolute(value)) {
    throw new ApiError(400, 'UNSAFE_PATH', '浏览路径必须是安全的相对目录')
  }
  const segments = value.split('/')
  if (segments.some(segment => !segment || segment === '.' || segment === '..')) throw new ApiError(400, 'UNSAFE_PATH', '浏览路径包含不安全路径段')
  return path.posix.normalize(value)
}

function accountResult(account) {
  const config = accountConfig(account)
  const officialDirect = isOfficialDirectProvider(account.provider)
  const backupDirectory = officialDirect ? accountDefaultBackupDirectory(config) : null
  return {
    id: account.id,
    name: account.name,
    provider: account.provider,
    rootRef: account.root,
    status: account.status,
    accountStatus: account.status,
    providerEnabled: true,
    authGeneration: accountAuthGeneration(account),
    ownerUserId: account.owner_user_id || null,
    profile: config.profile || null,
    namePath: config.namePath || null,
    authorizationId: config.currentAuthId || null,
    ...(officialDirect ? { defaultBackupDirectory: backupDirectory, fixedBackupDirectory: backupDirectory } : {}),
    nodeIds: null,
  }
}

export function userCreateStorageAccount(db, auth, body, requestId) {
  requirePermission(db, auth, 'storage.bind')
  const providerId = body.providerId || 'local-fs'
  if (!isOfficialDirectProvider(providerId)) assertProviderEnabled(db, providerId)
  if (providerId !== 'local-fs' && !isOfficialDirectProvider(providerId)) {
    throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', '该存储类型不支持账号创建')
  }
  if (providerId === 'local-fs' && !Array.isArray(body.nodeIds)) throw new ApiError(400, 'NODE_GRANTS_INVALID', 'nodeIds 必须是数组')
  if (isOfficialDirectProvider(providerId) && body.nodeIds !== undefined && !Array.isArray(body.nodeIds)) {
    throw new ApiError(400, 'NODE_GRANTS_INVALID', 'nodeIds 必须是数组')
  }
  const nodeIds = [...new Set(body.nodeIds ?? [])]
  if (providerId === 'local-fs') {
    const nodes = nodeIds.map(nodeId => {
      const node = scopedNode(db, auth, nodeId)
      requirePermission(db, auth, 'storage.bind', { nodeId })
      return node
    })
    const result = createAccount(db, auth, {
      provider: 'local-fs', name: body.name, rootRef: body.rootRef, nodeIds: nodes.map(node => node.id),
      ownerGroup: body.config?.ownerGroup || '', authMethod: body.config?.authMethod || '本地路径配置',
    }, requestId)
    // 资源归属仅由 storage_accounts.owner_user_id 持久化
    return result
  }
  if (isOfficialDirectProvider(providerId)) {
    const name = packageName(body.name || `我的${officialDirectProviderName(providerId)}`, '存储空间名称')
    const id = randomUUID()
    return transaction(db, () => {
      assertUniquePackageName(db, { table: 'storage_accounts', organizationId: auth.user.organizationId, name })
      const backupDirectory = defaultBackupDirectory(db, auth.user.organizationId)
      db.prepare(`INSERT INTO storage_accounts(id,organization_id,name,provider,status,root,config_json,owner_user_id,created_at,updated_at)
        VALUES(?,?,?,?,?,?,?,?,?,?)`).run(id, auth.user.organizationId, name, providerId, 'pending-authorization', '/',
        JSON.stringify({
          namePath: backupDirectory, defaultBackupDirectory: backupDirectory, authGeneration: 0, currentAuthId: null,
          ownerGroup: body.config?.ownerGroup || '',
        }),
        auth.user.id, nowIso(), nowIso())
      // 资源归属仅由 storage_accounts.owner_user_id 持久化
      audit(db, auth, '登记官方直连云盘账号', id, requestId, '待授权', { provider: providerId, nodeIds: [], defaultBackupDirectory: backupDirectory })
      const account = db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(id)
      return { account: {
        ...accountResult(account), nodeIds: [],
        message: '存储空间已创建；请通过云盘官方二维码或授权页完成授权，无需选择节点',
      } }
    })
  }
  throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', '该存储类型需要签名外部插件')
}

export function bindNodeStorageAccount(db, auth, nodeId, body, requestId) {
  if (typeof body.accountId !== 'string' || !body.accountId) throw new ApiError(400, 'ACCOUNT_ID_REQUIRED', '请选择要绑定到此节点的存储账号')
  const node = scopedNode(db, auth, nodeId)
  requirePermission(db, auth, 'storage.bind', { nodeId })
  if (!node.enabled) throw new ApiError(409, 'NODE_DISABLED', '不能绑定已禁用节点')
  const account = scopedActiveAccount(db, auth, body.accountId)
  requireEnabledAccountProvider(db, account)
  if (account.provider !== 'local-fs'
    && !['required', 'optional'].includes(getProviderDefinition(db, account.provider).capabilities?.nodeBinding)) {
    throw new ApiError(400, 'PROVIDER_INVALID', '节点侧绑定仅适用于声明节点绑定的插件账号')
  }
  requireAccountOwner(account, auth)
  requirePermission(db, auth, 'storage.bind', { accountId: account.id })
  if (!['pending-node', 'pending-authorization'].includes(account.status)) {
    throw new ApiError(409, 'ACCOUNT_BINDING_CONFLICT', '已授权账号不能通过节点绑定替换执行节点')
  }
  return transaction(db, () => {
    const existing = db.prepare('SELECT node_id FROM storage_account_nodes WHERE account_id=?').all(account.id)
    if (existing.length) throw new ApiError(409, 'ACCOUNT_BINDING_EXISTS', '该存储账号已绑定节点，请先按既有授权流程处理')
    const duplicate = db.prepare(`SELECT 1 AS ok FROM storage_account_nodes an JOIN storage_accounts a ON a.id=an.account_id
      WHERE an.node_id=? AND a.provider=?`).get(node.id, account.provider)
    if (duplicate) throw new ApiError(409, 'NODE_CLOUD_ACCOUNT_EXISTS', '同一节点不能绑定第二个该类型插件账号')
    db.prepare('INSERT INTO storage_account_nodes(account_id,node_id) VALUES(?,?)').run(account.id, node.id)
    db.prepare("UPDATE storage_accounts SET status='pending-authorization',updated_at=? WHERE id=?").run(nowIso(), account.id)
    audit(db, auth, '节点绑定存储账号', account.id, requestId, '待云盘授权', { nodeId: node.id, accountId: account.id })
    return { account: { ...accountResult(db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(account.id)), nodeIds: [node.id] } }
  })
}

function pendingResult(record, provider) {
  const result = record.result_json ? JSON.parse(record.result_json) : null
  return {
    browseId: record.id,
    provider,
    status: record.status,
    entries: result?.entries || [],
    nextCursor: result?.nextCursor || null,
    truncated: Boolean(result?.truncated),
    error: record.error_json ? JSON.parse(record.error_json) : null,
  }
}

export async function browseStorageAccount(db, auth, accountId, query = {}, serverConfig = null) {
  const account = scopedActiveAccount(db, auth, accountId)
  requireEnabledAccountProvider(db, account)
  const pathValue = normalizeBrowsePath(query.path)
  if (query.browseId) {
    const record = db.prepare('SELECT * FROM storage_browse_requests WHERE id=? AND account_id=? AND organization_id=?')
      .get(query.browseId, account.id, account.organization_id)
    if (!record) throw new ApiError(404, 'BROWSE_NOT_FOUND', '目录浏览请求不存在')
    requirePermission(db, auth, 'version.read', { nodeId: record.node_id, accountId: account.id })
    return pendingResult(record, account.provider)
  }
  const config = accountConfig(account)
  let authGeneration = accountAuthGeneration(account)
  if (account.provider !== 'local-fs') {
    // 修复：非内置外部（官方直连）账号曾以 (db, account) 误调
    // assertCloudManualReady，既因参数不匹配导致浏览恒被拒绝，也绕过了
    // 归属、权限与凭据版本门。统一改走 requireDirectStorageAccount 直读
    // 会话门，与工作区/配额/回收站同口径。
    const session = requireDirectStorageAccount(db, auth, accountId)
    return browseExternalStorageDirect(db, serverConfig, session.account, { ...query, path: pathValue }, session.generation)
  }
  const node = singleAccountNode(db, auth, account)
  requirePermission(db, auth, 'version.read', { nodeId: node.id, accountId: account.id })
  const id = randomUUID()
  const commandId = randomUUID()
  const timestamp = nowIso()
  const created = transaction(db, () => {
    db.prepare(`INSERT INTO commands(id,node_id,run_id,restore_job_id,type,payload_json,status,created_at)
      VALUES(?,?,NULL,NULL,'STORAGE_BROWSE',?,'PENDING',?)`).run(commandId, node.id, JSON.stringify({
      browseId: id, accountId: account.id, provider: account.provider, path: pathValue, cursor: query.cursor || null,
      rootRef: account.root, config: { ...config, authGeneration }, accountSnapshot: snapshotForAccount(account, auth.user.id),
      credentialVersion: account.credential_version,
    }), timestamp)
    db.prepare(`INSERT INTO storage_browse_requests(id,organization_id,account_id,node_id,command_id,path,status,created_at)
      VALUES(?,?,?,?,?,?,?,?)`).run(id, account.organization_id, account.id, node.id, commandId, pathValue, 'PENDING', timestamp)
    audit(db, auth, '浏览存储目录', account.id, String(query.requestId || ''), '已受理', { browseId: id, provider: account.provider })
    return pendingResult(db.prepare('SELECT * FROM storage_browse_requests WHERE id=?').get(id), account.provider)
  })
  if (query.wait !== '1') return created
  const deadline = Date.now() + 12_000
  while (Date.now() < deadline) {
    await delay(250)
    const current = await browseStorageAccount(db, auth, accountId, { browseId: created.browseId })
    if (!['PENDING', 'RUNNING'].includes(current.status)) return current
  }
  return browseStorageAccount(db, auth, accountId, { browseId: created.browseId })
}

export function updateStorageBrowseForAck(db, command, body) {
  const record = db.prepare('SELECT * FROM storage_browse_requests WHERE command_id=?').get(command.id)
  if (!record) throw new ApiError(409, 'BROWSE_ACK_ORPHAN', '目录浏览 ACK 没有对应请求')
  const account = db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(record.account_id)
  if (!account) throw new ApiError(409, 'BROWSE_ACK_ORPHAN', '目录浏览账号已不存在')
  requireEnabledAccountProvider(db, account)
  if (body.status === 'ACCEPTED') {
    db.prepare('UPDATE storage_browse_requests SET started_at=COALESCE(started_at,?) WHERE id=?').run(nowIso(), record.id)
    return
  }
  const payload = body.payload || {}
  const commandPayload = JSON.parse(command.payload_json || '{}')
  if (body.status === 'UNKNOWN') {
    db.prepare("UPDATE storage_browse_requests SET status='UNKNOWN',error_json=?,finished_at=? WHERE id=?")
      .run(JSON.stringify({ code: 'BROWSE_UNKNOWN', message: '目录浏览结果未知，请人工核查后重试' }), nowIso(), record.id)
    return
  }
  const expectedGeneration = commandPayload.config?.authGeneration
  const generationMatches = expectedGeneration === undefined || expectedGeneration === 0
    ? payload.authGeneration === undefined || payload.authGeneration === expectedGeneration
    : payload.authGeneration === expectedGeneration
  const expectedNamePath = commandPayload.config?.namePath
  const namePathMatches = expectedNamePath === undefined || expectedNamePath === null
    ? payload.namePath === undefined || payload.namePath === null
    : payload.namePath === expectedNamePath
  const currentGenerationMatches = account.provider === 'local-fs'
    || (assertCloudManualReady(db, account) && accountAuthGeneration(account) === expectedGeneration)
  if (payload.browseId !== record.id || payload.accountId !== record.account_id
    || payload.path !== commandPayload.path || (payload.cursor ?? null) !== (commandPayload.cursor ?? null)
    || payload.rootRef !== commandPayload.rootRef
    || (commandPayload.provider !== undefined && payload.provider !== commandPayload.provider)
    || !generationMatches || !currentGenerationMatches || !namePathMatches) {
    throw new ApiError(409, 'BROWSE_ACK_MISMATCH', '目录浏览 ACK 业务坐标、Provider、目录身份或授权代次不匹配')
  }
  if (body.status === 'FAILED') {
    db.prepare("UPDATE storage_browse_requests SET status='FAILED',error_json=?,finished_at=? WHERE id=?")
      .run(JSON.stringify(safeOperationError(payload.error, 'BROWSE_FAILED')), nowIso(), record.id)
    return
  }
  const entries = Array.isArray(payload.entries) ? payload.entries.slice(0, 1000).map(entry => ({
    name: String(entry.name || '').slice(0, 255),
    type: ['file', 'directory', 'symlink', 'other'].includes(entry.type) ? entry.type : 'other',
    path: String(entry.path || '').slice(0, 1024),
    sizeBytes: entry.sizeBytes === null || entry.sizeBytes === undefined ? null : Number(entry.sizeBytes),
    modifiedAt: entry.modifiedAt ? String(entry.modifiedAt).slice(0, 100) : null,
  })) : []
  const result = {
    entries,
    nextCursor: payload.nextCursor ? String(payload.nextCursor).slice(0, 2048) : null,
    truncated: Boolean(payload.truncated),
  }
  db.prepare("UPDATE storage_browse_requests SET status='SUCCEEDED',result_json=?,finished_at=? WHERE id=?")
    .run(JSON.stringify(result), nowIso(), record.id)
}
