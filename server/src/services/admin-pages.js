import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { ApiError } from '../lib/errors.js'
import { nowIso, transaction } from '../db.js'
import { audit } from '../policy.js'
import { auditEventHash } from './audit-chain.js'
import { backupDatabase, restoreDatabase } from '../lib/backup.js'
import { queueStorageAlertDeliveries } from './user-alerts.js'
import { assertProviderEnabled, FIXED_BACKUP_DIRECTORY } from './provider-registry.js'
import { accountAuthGeneration, accountConfig } from './storage-common.js'
import { assertUniquePackageName, packageName } from './resource-names.js'
import { readCurrentVersion } from './updates.js'
import { nodeDto as coreNodeDto } from './admin.js'

function freshHeartbeat(node) {
  return Boolean(node.last_heartbeat && Date.now() - Date.parse(node.last_heartbeat) < 120000)
}
function nodeStatus(node) {
  if (!node.enabled) return '已禁用'
  if (node.approval === 'manual' && node.status === '待审批') return '待审批'
  if (node.status === '待注册') return '待接入'
  if (node.config_version !== node.applied_version) return '配置滞后'
  return freshHeartbeat(node) ? '在线' : '离线'
}
function nodeDto(db, node) {
  const latestRun = db.prepare('SELECT config_version FROM backup_runs WHERE node_id=? ORDER BY created_at DESC LIMIT 1').get(node.id)
  const core = coreNodeDto(db, node)
  return {
    ...core, org: '默认组织', agent: node.agent_version || '未上报', expected: `v${node.config_version}`, applied: `v${node.applied_version}`,
    running: latestRun ? `v${latestRun.config_version}` : '尚无运行', lease: '未实现', spool: null,
    storage: node.provider_status || '状态未知', lastSeen: core.lastHeartbeat, install: '未提供',
    whitelist: core.roots, lastDiagnostic: core.diagnosis, approval: node.approval,
  }
}

export function adminOverview(db) {
  const nodes = db.prepare("SELECT * FROM nodes WHERE NOT EXISTS (SELECT 1 FROM meta WHERE key='internal_node_id' AND value=nodes.id) ORDER BY name").all()
  const runs = db.prepare('SELECT * FROM backup_runs ORDER BY created_at DESC LIMIT 200').all()
  const exceptions = runs.filter(run => ['FAILED', 'UNKNOWN'].includes(run.status)).length + nodes.filter(node => !freshHeartbeat(node)).length
  const online = nodes.filter(freshHeartbeat).length
  const since = new Date(Date.now() - 86400000).toISOString()
  const qualified = db.prepare('SELECT COUNT(*) AS count,COALESCE(SUM(size_bytes),0) AS bytes FROM backup_sets WHERE created_at>=?').get(since)
  const unknown = runs.filter(run => run.status === 'UNKNOWN').length
  const metrics = [
    { label: '待处理异常', value: String(exceptions), note: '离线节点与失败/未知运行', trend: '需先核查', tone: 'danger' },
    { label: '节点在线', value: `${online} / ${nodes.length}`, note: '最近 120 秒真实心跳', trend: '按心跳判断', tone: 'info' },
    { label: '24h 合格备份', value: String(qualified.count), note: '仅强核验版本', trend: `${qualified.bytes} 字节`, tone: 'success' },
    { label: '结果待核查', value: String(unknown), note: 'UNKNOWN 不伪装成功或失败', trend: '保留原状态', tone: 'warning' },
  ]
  const risks = [
    ...nodes.filter(node => !freshHeartbeat(node)).map(node => ({
      id: `node-${node.id}`, title: `${node.name} 无新鲜心跳`, description: '中心未收到最近 120 秒心跳，运行结果以补报和对账为准。',
      status: node.enabled ? '状态未知' : '已禁用', tone: 'danger', route: '/admin/nodes', query: { node: node.id }, action: '核查节点',
    })),
    ...runs.filter(run => ['FAILED', 'UNKNOWN'].includes(run.status)).slice(0, 10).map(run => ({
      id: `run-${run.id}`, title: `${run.task_id} · ${run.stage}`, description: run.message || '运行需要核查',
      status: run.status === 'FAILED' ? '核验失败' : '结果未知', tone: 'danger', route: '/admin/tasks', query: { task: run.task_id }, action: '查看运行',
    })),
    ...nodes.filter(node => node.config_version !== node.applied_version).map(node => ({
      id: `config-${node.id}`, title: `${node.name} 配置尚未一致`, description: `期望 v${node.config_version}，节点已应用 v${node.applied_version}。`,
      status: '配置滞后', tone: 'warning', route: '/admin/nodes', query: { node: node.id }, action: '处理配置',
    })),
    { id: 'plugin-boundary', title: '第三方云盘协议不在开源核心内', description: '外部存储能力仅通过已签名且显式启用的插件提供，未安装插件时对应能力不可用。', status: '按插件核实', tone: 'info', route: '/admin/providers', query: {}, action: '查看能力' },
  ]
  const labels = []
  const traffic = []
  const qualifiedData = []
  for (let offset = 6; offset >= 0; offset -= 1) {
    const day = new Date(Date.now() - offset * 86400000)
    const key = day.toISOString().slice(0, 10)
    labels.push(key.slice(5))
    const aggregate = db.prepare('SELECT COUNT(*) AS count,COALESCE(SUM(size_bytes),0) AS bytes FROM backup_sets WHERE created_at>=? AND created_at<?')
      .get(`${key}T00:00:00.000Z`, `${key}T23:59:59.999Z`)
    traffic.push(aggregate.bytes)
    qualifiedData.push(aggregate.count)
  }
  const events = db.prepare('SELECT * FROM audit_logs ORDER BY created_at DESC,id DESC LIMIT 20').all().map(row => ({
    id: row.id, title: row.action, time: row.created_at, status: row.result, tone: row.result === '成功' ? 'success' : 'warning',
    source: row.actor_id || '系统', requestId: row.request_id,
    description: `${row.resource} · ${row.result}`, detail: '来自持久化审计记录；不含密码、令牌或密钥。',
    route: '/admin/audit', query: {},
  }))
  return {
    metrics, risks,
    trends: {
      labels,
      traffic: { data: traffic, unit: ' B', color: '#1f2de6', note: '最近 7 天强核验版本字节数，不代表实际上传吞吐。' },
      qualified: { data: qualifiedData, unit: ' 份', color: '#13795b', note: '最近 7 天强核验版本数量。' },
    },
    nodeHealth: nodes.map(node => {
      const dto = nodeDto(db, node)
      return {
        id: dto.id, name: dto.name, org: '默认组织', status: dto.status,
        tone: dto.status === '在线' ? 'success' : ['离线', '已禁用'].includes(dto.status) ? 'danger' : 'warning',
        config: `${dto.expected} / ${dto.applied} / ${dto.running}`,
        fresh: dto.lastSeen, spool: null,
      }
    }),
    orgHealth: [{ name: '默认组织', nodes: `${online} / ${nodes.length} 在线`, tasks: `${runs.filter(run => run.status === 'SUCCEEDED').length} 个成功运行`, risks: `${exceptions} 项待处理`, tone: exceptions ? 'warning' : 'success' }],
    events,
  }
}

export function adminNodes(db) {
  return { items: db.prepare("SELECT * FROM nodes WHERE NOT EXISTS (SELECT 1 FROM meta WHERE key='internal_node_id' AND value=nodes.id) ORDER BY name").all().map(node => nodeDto(db, node)) }
}

export function setNodeEnabled(db, auth, nodeId, enabled, requestId) {
  return transaction(db, () => {
    const node = db.prepare('SELECT * FROM nodes WHERE id=? AND organization_id=?').get(nodeId, auth.user.organizationId)
    if (!node) throw new ApiError(404, 'NODE_NOT_FOUND', '节点不存在')
    db.prepare('UPDATE nodes SET enabled=?,status=?,agent_token_hash=?,updated_at=? WHERE id=?')
      .run(enabled ? 1 : 0, enabled ? '待注册' : '已禁用', enabled ? node.agent_token_hash : null, nowIso(), node.id)
    audit(db, auth, enabled ? '启用节点' : '禁用节点', node.id, requestId, '已受理')
    return { node: nodeDto(db, db.prepare('SELECT * FROM nodes WHERE id=?').get(node.id)) }
  })
}

export function approveNode(db, auth, nodeId, requestId) {
  return transaction(db, () => {
    const node = db.prepare('SELECT * FROM nodes WHERE id=? AND organization_id=?').get(nodeId, auth.user.organizationId)
    if (!node) throw new ApiError(404, 'NODE_NOT_FOUND', '节点不存在')
    if (node.approval !== 'manual') throw new ApiError(409, 'APPROVAL_NOT_REQUIRED', '该节点不需要人工审批')
    if (node.status !== '待审批') throw new ApiError(409, 'APPROVAL_NOT_REQUIRED', '该节点已完成审批')
    db.prepare("UPDATE nodes SET enabled=1,status='待注册',updated_at=? WHERE id=?").run(nowIso(), node.id)
    audit(db, auth, '审批节点准入', node.id, requestId, '已受理')
    return { node: nodeDto(db, db.prepare('SELECT * FROM nodes WHERE id=?').get(node.id)) }
  })
}

export function diagnoseNode(db, auth, nodeId) {
  const node = db.prepare('SELECT * FROM nodes WHERE id=? AND organization_id=?').get(nodeId, auth.user.organizationId)
  if (!node) throw new ApiError(404, 'NODE_NOT_FOUND', '节点不存在')
  const pending = db.prepare("SELECT COUNT(*) AS count FROM commands WHERE node_id=? AND status IN ('PENDING','DELIVERED','ACCEPTED')").get(node.id).count
  const integrity = db.prepare('PRAGMA integrity_check').get().integrity_check
  return {
    ranAt: nowIso(),
    checks: [
      { check: '中心 SQLite 完整性', status: integrity === 'ok' ? '通过' : '阻断', evidence: `integrity_check=${integrity}` },
      { check: '最近心跳', status: freshHeartbeat(node) ? '通过' : '未知', evidence: node.last_heartbeat || '尚未注册' },
      { check: '期望/应用配置', status: node.config_version === node.applied_version ? '通过' : '待应用', evidence: `v${node.config_version} / v${node.applied_version}` },
      { check: '待处理命令', status: pending ? '待核查' : '通过', evidence: `${pending} 条，未表示执行成功或失败` },
      { check: '源目录白名单', status: '已记录', evidence: `${JSON.parse(node.source_roots).length} 个本机授权根目录` },
      { check: '外部存储插件', status: '按插件核实', evidence: '开源核心仅内置 local-fs；其他存储需要签名外部插件' },
    ],
  }
}

export function adminProviders() {
  return {
    items: [
      { id: 'local-fs', name: '本地 / NAS 文件系统', version: '1.0.0', usage: '当前可用 Provider', evidenceState: 'VERIFIED_WITH_CAVEATS', checkedAt: '当前测试证据', expiresAt: null, releaseState: '内置，不支持动态加载', description: 'local-fs 加密备份、强核验与独立恢复已有 MVP 证据。' },
    ],
    capabilities: [
      { key: 'localFsProvider', name: 'local-fs 备份恢复', state: 'SUPPORTED', reason: '真实 MVP 已验证' },
      { key: 'cloudProvider', name: '外部存储插件', state: 'EXTERNAL_PLUGIN_REQUIRED', reason: '开源核心不包含第三方云盘协议；仅接受签名外部插件' },
      { key: 'physicalDelete', name: '远端物理删除', state: 'UNSUPPORTED', reason: '无真实删除能力与释放空间证据' },
      { key: 'remoteUpgrade', name: '动态代码/远程升级', state: 'UNSUPPORTED', reason: '禁止动态代码上传与远程升级' },
      { key: 'remoteShell', name: '远程 Shell', state: 'UNSUPPORTED', reason: '不提供远程 Shell 或任意命令执行' },
    ],
    releases: [],
    evidence: Array.from({ length: 10 }, (_, index) => ({
      id: `CLOUD-${String(index + 1).padStart(2, '0')}`, domain: '真实云盘能力闸门', state: 'PENDING',
      reason: '需要真实账号与独立证据，当前没有生产放行结论', checkedAt: null,
    })),
  }
}

function accountDto(db, account) {
  const nodes = db.prepare('SELECT node_id FROM storage_account_nodes WHERE account_id=?').all(account.id).map(row => row.node_id)
  const config = accountConfig(account)
  const provider = db.prepare('SELECT enabled FROM provider_definitions WHERE driver=?').get(account.provider)
  return {
    id: account.id, name: account.name, provider: account.provider, organization: '默认组织', ownerGroup: config.ownerGroup || '本地管理员',
    ownerUserId: account.owner_user_id || null, accountStatus: account.status, providerEnabled: Boolean(provider?.enabled),
    authGeneration: accountAuthGeneration(account), manualOnly: account.provider !== 'local-fs',
    authorizationId: config.currentAuthId || null,
    centerState: account.status === 'revoked' ? '中心已吊销' : '已配置', providerState: account.provider === 'local-fs' ? 'local-fs 已配置' : account.status === 'active' || account.status === 'manual-test-ready' ? '插件已授权' : '插件待授权',
    refreshState: account.provider === 'local-fs' ? '不适用' : '插件按授权协议核查', refreshOwner: account.provider === 'local-fs' ? '无自动刷新' : '插件授权流程', generation: null, credentialRef: account.provider === 'local-fs' ? '不保存凭据' : '中心加密保险库', rootRef: account.root,
    rootName: account.provider === 'local-fs' ? account.root : (config.namePath || account.root), namePath: config.namePath || null, rootEvidence: account.provider === 'local-fs' ? '管理员配置的本地路径' : '插件绑定的备份根目录', rootExpiresAt: null, quotaUsed: '未统计', quotaTotal: '未上报',
    quotaPercent: null, nodes, expiresAt: '不适用', lastRefresh: '不适用', nextRefresh: '不适用', authMode: config.authMethod || '本地路径配置',
  }
}
function assertLocalRoot(root) {
  if (typeof root !== 'string' || !path.posix.isAbsolute(root) || root.includes('\0') || root.includes('\\')) throw new ApiError(400, 'ROOT_INVALID', 'local-fs rootRef 必须是 POSIX 绝对路径')
  return path.posix.normalize(root)
}
function validateAccountNodes(db, organizationId, nodeIds) {
  if (!Array.isArray(nodeIds)) throw new ApiError(400, 'NODE_GRANTS_INVALID', 'nodeIds 必须是数组')
  for (const id of new Set(nodeIds)) if (!db.prepare('SELECT 1 AS ok FROM nodes WHERE id=? AND organization_id=?').get(id, organizationId)) throw new ApiError(400, 'NODE_GRANTS_INVALID', '包含组织外节点')
  return [...new Set(nodeIds)]
}

export function adminAccounts(db) { return { items: db.prepare('SELECT * FROM storage_accounts WHERE deleted_at IS NULL ORDER BY name').all().map(account => accountDto(db, account)) } }

export function createAccount(db, auth, body, requestId) {
  assertProviderEnabled(db, body.provider)
  if (body.provider !== 'local-fs') throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', '外部插件账号请使用用户端登记与授权流程')
  const root = assertLocalRoot(body.rootRef)
  const name = packageName(body.name || root, '存储空间名称')
  const nodeIds = validateAccountNodes(db, auth.user.organizationId, body.nodeIds || [])
  const id = randomUUID()
  const ownerUserId = auth.user.role === 'admin' && body.ownerUserId !== undefined ? body.ownerUserId : auth.user.id
  if (!db.prepare('SELECT 1 AS ok FROM users WHERE id=? AND organization_id=?').get(ownerUserId, auth.user.organizationId)) {
    throw new ApiError(400, 'OWNER_USER_INVALID', '归属用户不存在或不属于当前组织')
  }
  return transaction(db, () => {
    assertUniquePackageName(db, { table: 'storage_accounts', organizationId: auth.user.organizationId, name })
    db.prepare('INSERT INTO storage_accounts(id,organization_id,name,provider,status,root,config_json,owner_user_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)')
      .run(id, auth.user.organizationId, name, 'local-fs', 'configured', root,
        JSON.stringify({ ownerGroup: String(body.ownerGroup || ''), authMethod: String(body.authMethod || '本地路径配置') }), ownerUserId, nowIso(), nowIso())
    for (const nodeId of nodeIds) db.prepare('INSERT INTO storage_account_nodes(account_id,node_id) VALUES(?,?)').run(id, nodeId)
    audit(db, auth, '创建本地存储账号', id, requestId)
    return { account: accountDto(db, db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(id)) }
  })
}

export function updateAccountOwner(db, auth, accountId, body, requestId) {
  if (typeof body?.ownerUserId !== 'string' || !body.ownerUserId) throw new ApiError(400, 'OWNER_USER_INVALID', '必须明确指定归属用户')
  return transaction(db, () => {
    const account = db.prepare('SELECT * FROM storage_accounts WHERE id=? AND organization_id=? AND deleted_at IS NULL').get(accountId, auth.user.organizationId)
    if (!account) throw new ApiError(404, 'ACCOUNT_NOT_FOUND', '存储账号不存在')
    const owner = db.prepare("SELECT * FROM users WHERE id=? AND organization_id=? AND status='active'").get(body.ownerUserId, auth.user.organizationId)
    if (!owner) throw new ApiError(400, 'OWNER_USER_INVALID', '归属用户不存在或已停用')
    const tasks = db.prepare('SELECT * FROM backup_tasks WHERE target_account_id=? AND deleted_at IS NULL').all(account.id)
    for (const task of tasks) {
      const nodeOwner = db.prepare('SELECT owner_user_id FROM nodes WHERE id=?').get(task.node_id)?.owner_user_id
      if (nodeOwner !== owner.id) throw new ApiError(409, 'ACCOUNT_OWNER_TASK_CONFLICT', '关联任务的节点也必须属于同一归属用户，请先调整节点归属', { taskId: task.id })
    }
    const before = account.owner_user_id || null
    db.prepare('UPDATE storage_accounts SET owner_user_id=?,updated_at=? WHERE id=?').run(owner.id, nowIso(), account.id)
    if (tasks.length) db.prepare(`UPDATE backup_tasks SET owner_user_id=?,updated_at=? WHERE id IN (${tasks.map(() => '?').join(',')})`)
      .run(owner.id, nowIso(), ...tasks.map(task => task.id))
    audit(db, auth, '变更存储账号归属', account.id, requestId, '成功', { before: { ownerUserId: before }, after: { ownerUserId: owner.id }, taskIds: tasks.map(task => task.id) })
    return { account: accountDto(db, db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(account.id)) }
  })
}

export function testAccount(db, auth, accountId) {
  const account = db.prepare('SELECT * FROM storage_accounts WHERE id=? AND organization_id=?').get(accountId, auth.user.organizationId)
  if (!account) throw new ApiError(404, 'ACCOUNT_NOT_FOUND', '存储账号不存在')
  assertProviderEnabled(db, account.provider)
  if (account.provider !== 'local-fs') throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', '真实云盘连通性检查未开放')
  try {
    const root = fs.realpathSync(account.root)
    const stat = fs.statSync(root)
    if (!stat.isDirectory()) throw new Error('不是目录')
    fs.accessSync(root, fs.constants.R_OK | fs.constants.W_OK)
    const result = { ok: true, root, checkedAt: nowIso(), message: '本地目录存在且当前控制面可读写' }
    queueStorageAlertDeliveries(db, accountId, { status: '检查通过', message: result.message })
    return result
  } catch (error) {
    const result = { ok: false, checkedAt: nowIso(), message: `本地目录不可读写: ${error.code || 'UNKNOWN'}` }
    queueStorageAlertDeliveries(db, accountId, { status: '检查失败', message: result.message })
    return result
  }
}

export function reauthAccount(db, auth, accountId, body, requestId) {
  const account = db.prepare('SELECT * FROM storage_accounts WHERE id=? AND organization_id=?').get(accountId, auth.user.organizationId)
  if (!account) throw new ApiError(404, 'ACCOUNT_NOT_FOUND', '存储账号不存在')
  assertProviderEnabled(db, account.provider)
  if (account.status === 'revoked') throw new ApiError(409, 'ACCOUNT_REVOKED', '已吊销账号不能重新授权或继续创建任务')
  if (account.provider !== 'local-fs') throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', '插件账号请使用通用授权流程')
  const root = assertLocalRoot(body.rootRef || account.root)
  const nodeIds = validateAccountNodes(db, auth.user.organizationId, body.nodeIds || [])
  return transaction(db, () => {
    db.prepare('UPDATE storage_accounts SET root=?,config_json=?,updated_at=? WHERE id=?')
      .run(root, JSON.stringify({ ownerGroup: String(body.ownerGroup || ''), authMethod: String(body.authMethod || '本地路径配置') }), nowIso(), account.id)
    db.prepare('DELETE FROM storage_account_nodes WHERE account_id=?').run(account.id)
    for (const nodeId of nodeIds) db.prepare('INSERT INTO storage_account_nodes(account_id,node_id) VALUES(?,?)').run(account.id, nodeId)
    audit(db, auth, '更新本地存储配置', account.id, requestId)
    const result = { account: accountDto(db, db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(account.id)), mode: 'metadata-update' }
    queueStorageAlertDeliveries(db, account.id, { status: '配置已更新', message: '本地存储配置已更新，未执行 OAuth 或凭据刷新' })
    return result
  })
}

export function revokeAccount(db, auth, accountId, body, requestId) {
  if (body.acknowledged !== true) throw new ApiError(400, 'REVOCATION_ACK_REQUIRED', '必须确认中心与 Provider 状态可能不一致')
  if (body.revokeProvider === true) throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', 'Provider 撤销能力未验证；只能独立处理，不能假报已吊销')
  return transaction(db, () => {
    const account = db.prepare('SELECT * FROM storage_accounts WHERE id=? AND organization_id=?').get(accountId, auth.user.organizationId)
    if (!account) throw new ApiError(404, 'ACCOUNT_NOT_FOUND', '存储账号不存在')
    const tasks = db.prepare('SELECT COUNT(*) AS count FROM backup_tasks WHERE target_account_id=?').get(account.id).count
    if (tasks) throw new ApiError(409, 'ACCOUNT_IN_USE', '仍有关联任务；需先停用并核查执行收敛，不能直接吊销')
    db.prepare("UPDATE storage_accounts SET status='revoked',updated_at=? WHERE id=?").run(nowIso(), account.id)
    db.prepare('DELETE FROM storage_account_nodes WHERE account_id=?').run(account.id)
    audit(db, auth, '中心吊销存储账号', account.id, requestId, '已受理')
    const result = { id: account.id, centerState: 'revoked', providerState: 'not-applicable' }
    queueStorageAlertDeliveries(db, account.id, { status: '中心已吊销', message: '中心已吊销存储账号；Provider 撤销状态未确认' })
    return result
  })
}

export function adminTasks(db) {
  const tasks = db.prepare('SELECT * FROM backup_tasks WHERE deleted_at IS NULL ORDER BY created_at DESC').all().map(task => {
    const node = db.prepare('SELECT * FROM nodes WHERE id=?').get(task.node_id)
    const run = db.prepare('SELECT * FROM backup_runs WHERE task_id=? ORDER BY created_at DESC LIMIT 1').get(task.id)
    const state = !run ? '未产生' : run.status === 'SUCCEEDED' ? '已完成' : run.status === 'FAILED' ? '核验失败' : run.status === 'UNKNOWN' ? '结果未知' : run.status === 'CANCELLED' ? '已取消' : run.status === 'QUEUED' ? '待领取' : '运行中'
    const timeline = run ? db.prepare('SELECT * FROM run_events WHERE run_id=? ORDER BY sequence').all(run.id).map(event => {
      const payload = JSON.parse(event.payload_json)
      return { time: event.occurred_at, title: payload.stage || event.event_type, detail: payload.message || payload.summary || '无附加说明', tone: event.event_type === 'FAILED' ? 'danger' : event.event_type === 'SUCCEEDED' ? 'success' : 'info' }
    }) : []
    return {
      id: task.id, name: task.name, org: '默认组织', nodeId: task.node_id, nodeName: node?.name || '未知节点', nodeStatus: node && freshHeartbeat(node) ? '在线' : '离线',
      enabled: Boolean(task.enabled), appliedEnabled: Boolean(task.enabled && task.config_status === '已应用'),
      schedule: task.schedule_json, timezone: task.timezone, nextRun: task.next_run || '未计划', concurrency: null, maxConcurrency: null,
      overlap: '未实现', expected: `v${task.desired_version}`, applied: `v${task.applied_version}`, running: run ? `v${run.config_version}` : '尚无运行',
      recentRun: run ? { id: run.id, state, time: run.created_at, stage: run.stage } : { id: '', state: '未产生', time: '', stage: '尚无运行' },
      verification: run?.verification || '未产生', minimumVerification: task.verification, target: task.target_account_id,
      command: task.apply_requested ? '配置待应用' : '无待处理指令', cancelState: run?.cancel_requested ? '已记录取消意图' : '',
      sources: JSON.parse(task.source_paths), timeline,
    }
  })
  return { items: tasks }
}

export function cleanupPreview(db) {
  const tasks = db.prepare('SELECT * FROM backup_tasks ORDER BY created_at').all()
  const rules = []
  const candidates = []
  const exclusions = []
  for (const task of tasks) {
    const retention = JSON.parse(task.retention_json)
    const versions = db.prepare('SELECT * FROM backup_sets WHERE task_id=? ORDER BY created_at DESC').all(task.id)
    const protectedByRetention = new Set(versions.slice(0, retention.keepLast).map(version => version.id))
    if (retention.protectLatest && versions[0]) protectedByRetention.add(versions[0].id)
    let candidateCount = 0
    for (const [index, version] of versions.entries()) {
      const activeRestore = db.prepare('SELECT status FROM restore_jobs WHERE version_id=? AND reviewed=0').get(version.id)
      const protectedReason = version.locked ? '手动锁定' : protectedByRetention.has(version.id) ? '最近合格/最新版本保护' : activeRestore ? `恢复占用：${activeRestore.status}` : ''
      if (protectedReason) { exclusions.push({ versionId: version.id, reason: protectedReason }); continue }
      const expired = Date.parse(version.created_at) < Date.now() - retention.minDays * 86400000
      const beyondRecent = index >= retention.keepLast
      if (expired && beyondRecent) {
        candidateCount += 1
        candidates.push({ id: version.id, taskId: task.id, taskName: task.name, createdAt: version.created_at, size: version.size_bytes, fileCount: version.file_count, verification: version.verification, reason: `超过最近 ${retention.keepLast} 份且超过 ${retention.minDays} 天`, action: '仅逻辑候选，未执行删除', locked: false })
      }
    }
    rules.push({
      taskId: task.id, taskName: task.name, keepLast: retention.keepLast, minDays: retention.minDays,
      protectLatest: Boolean(retention.protectLatest), lockedCount: versions.filter(version => version.locked).length,
      candidateCount, updatedAt: task.updated_at,
    })
  }
  return {
    summary: {
      candidateCount: candidates.length,
      lockedCount: db.prepare('SELECT COUNT(*) AS count FROM backup_sets WHERE locked=1').get().count,
      protectedCount: exclusions.length,
      candidateBytes: candidates.reduce((total, candidate) => total + candidate.size, 0),
      physicalDelete: false,
    },
    candidates, rules, exclusions,
  }
}

function validatePolicyConfig(body) {
  const config = body.config || body
  if (!config || typeof config !== 'object') throw new ApiError(400, 'POLICY_INVALID', '策略配置无效')
  if (!Number.isInteger(config.recentQualified) || config.recentQualified < 1 || config.recentQualified > 10000
    || !Number.isInteger(config.minDays) || config.minDays < 0 || config.minDays > 36500
    || typeof config.latestQualified !== 'boolean') throw new ApiError(400, 'POLICY_INVALID', '保留份数、天数或最新版本保护无效')
  return {
    providers: Array.isArray(config.providers) ? config.providers : ['local-fs'],
    accountIds: Array.isArray(config.accountIds) ? config.accountIds : [], nodeGroups: Array.isArray(config.nodeGroups) ? config.nodeGroups : [],
    roots: Array.isArray(config.roots) ? config.roots : [], leaseHours: config.leaseHours ?? null,
    minVerification: config.minVerification || 'STRONG', recentQualified: config.recentQualified, minDays: config.minDays,
    latestQualified: config.latestQualified, manualLocks: Number.isInteger(config.manualLocks) ? config.manualLocks : 0,
    activeRestores: Number.isInteger(config.activeRestores) ? config.activeRestores : 0,
    alerts: config.alerts && typeof config.alerts === 'object' ? config.alerts : { enabled: false, events: [], channels: [], threshold: '' },
  }
}
function policyDto(db, policy) {
  const config = JSON.parse(policy.config_json)
  const bindings = db.prepare('SELECT task_id FROM policy_bindings WHERE policy_id=?').all(policy.id).map(row => row.task_id)
  const ack = { applied: 0, pending: 0, failed: 0 }
  for (const taskId of bindings) {
    const task = db.prepare('SELECT config_status FROM backup_tasks WHERE id=?').get(taskId)
    if (task?.config_status === '已应用') ack.applied += 1
    else ack.pending += 1
  }
  const versions = db.prepare('SELECT * FROM policy_versions WHERE policy_id=? ORDER BY version DESC').all(policy.id).map(version => ({
    id: version.id, version: version.version, state: version.version === policy.current_version ? '已发布' : '已归档', createdAt: version.created_at,
    createdBy: version.created_by || '系统', changes: '保留策略配置快照', digest: version.digest, snapshot: JSON.parse(version.config_json),
  }))
  if (policy.state === '草稿') {
    versions.unshift({
      id: `draft-${policy.id}`, version: policy.current_version + 1, state: '草稿', createdAt: policy.updated_at,
      createdBy: '当前编辑者', changes: '当前未发布配置', digest: 'DRAFT', snapshot: config,
    })
  }
  return {
    id: policy.id, name: policy.name, layer: policy.layer, scope: policy.scope, providers: config.providers,
    accountIds: config.accountIds, nodeGroups: config.nodeGroups, roots: config.roots, leaseHours: config.leaseHours,
    minVerification: config.minVerification, retention: { recentQualified: config.recentQualified, minDays: config.minDays, latestQualified: config.latestQualified, manualLocks: config.manualLocks, activeRestores: config.activeRestores },
    alerts: config.alerts, ack, totalNodes: bindings.length, updatedAt: policy.updated_at, versions,
    state: policy.state, version: policy.current_version, tone: policy.state === '草稿' ? 'warning' : 'success', taskIds: bindings,
    capabilities: { lease: '未实现', alerts: '仅保存配置，未提供通知执行', whitelist: '元数据，不扩大本地授权' },
  }
}

export function adminPolicies(db) { return { items: db.prepare('SELECT * FROM policies ORDER BY updated_at DESC').all().map(policy => policyDto(db, policy)) } }

export function createPolicy(db, auth, body, requestId) {
  if (typeof body.name !== 'string' || !body.name.trim() || typeof body.layer !== 'string' || typeof body.scope !== 'string' || !body.scope.trim()) {
    throw new ApiError(400, 'POLICY_INVALID', '策略名称、层级和范围必填')
  }
  const config = validatePolicyConfig(body)
  const taskIds = Array.isArray(body.taskIds) ? body.taskIds : []
  const id = randomUUID()
  return transaction(db, () => {
    for (const taskId of taskIds) if (!db.prepare('SELECT 1 AS ok FROM backup_tasks WHERE id=? AND organization_id=?').get(taskId, auth.user.organizationId)) throw new ApiError(400, 'POLICY_BINDING_INVALID', '策略绑定包含组织外任务')
    db.prepare('INSERT INTO policies(id,organization_id,name,layer,scope,config_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)')
      .run(id, auth.user.organizationId, body.name.trim(), body.layer, body.scope.trim(), JSON.stringify(config), nowIso(), nowIso())
    for (const taskId of taskIds) db.prepare('INSERT INTO policy_bindings(policy_id,task_id) VALUES(?,?)').run(id, taskId)
    audit(db, auth, '创建策略', id, requestId)
    return { policy: policyDto(db, db.prepare('SELECT * FROM policies WHERE id=?').get(id)) }
  })
}

export function updatePolicy(db, auth, policyId, body, requestId) {
  return transaction(db, () => {
    const policy = db.prepare('SELECT * FROM policies WHERE id=? AND organization_id=?').get(policyId, auth.user.organizationId)
    if (!policy) throw new ApiError(404, 'POLICY_NOT_FOUND', '策略不存在')
    const config = validatePolicyConfig(body)
    const taskIds = Array.isArray(body.taskIds) ? body.taskIds : db.prepare('SELECT task_id FROM policy_bindings WHERE policy_id=?').all(policy.id).map(row => row.task_id)
    if (policy.state !== '草稿') {
      const cloneId = randomUUID()
      const timestamp = nowIso()
      db.prepare('INSERT INTO policies(id,organization_id,name,layer,scope,config_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)')
        .run(cloneId, auth.user.organizationId, `${policy.name}（v${policy.current_version + 1} 草稿）`, policy.layer, policy.scope, JSON.stringify(config), timestamp, timestamp)
      for (const taskId of taskIds) {
        if (!db.prepare('SELECT 1 AS ok FROM backup_tasks WHERE id=? AND organization_id=?').get(taskId, auth.user.organizationId)) throw new ApiError(400, 'POLICY_BINDING_INVALID', '策略绑定包含组织外任务')
        db.prepare('INSERT INTO policy_bindings(policy_id,task_id) VALUES(?,?)').run(cloneId, taskId)
      }
      audit(db, auth, '基于已发布策略创建新草稿', `${policy.id} -> ${cloneId}`, requestId)
      return { policy: policyDto(db, db.prepare('SELECT * FROM policies WHERE id=?').get(cloneId)) }
    }
    db.prepare('UPDATE policies SET config_json=?,updated_at=? WHERE id=?').run(JSON.stringify(config), nowIso(), policy.id)
    db.prepare('DELETE FROM policy_bindings WHERE policy_id=?').run(policy.id)
    for (const taskId of taskIds) {
      if (!db.prepare('SELECT 1 AS ok FROM backup_tasks WHERE id=? AND organization_id=?').get(taskId, auth.user.organizationId)) throw new ApiError(400, 'POLICY_BINDING_INVALID', '策略绑定包含组织外任务')
      db.prepare('INSERT INTO policy_bindings(policy_id,task_id) VALUES(?,?)').run(policy.id, taskId)
    }
    audit(db, auth, '编辑策略草稿', policy.id, requestId)
    return { policy: policyDto(db, db.prepare('SELECT * FROM policies WHERE id=?').get(policy.id)) }
  })
}

export function publishPolicy(db, auth, policyId, requestId) {
  return transaction(db, () => {
    const policy = db.prepare('SELECT * FROM policies WHERE id=? AND organization_id=?').get(policyId, auth.user.organizationId)
    if (!policy) throw new ApiError(404, 'POLICY_NOT_FOUND', '策略不存在')
    if (policy.state !== '草稿') throw new ApiError(409, 'POLICY_PUBLISHED', '当前策略已经发布')
    const version = policy.current_version + 1
    const digest = createHash('sha256').update(policy.config_json).digest('hex')
    db.prepare('INSERT INTO policy_versions(id,policy_id,version,config_json,digest,created_at,created_by) VALUES(?,?,?,?,?,?,?)')
      .run(randomUUID(), policy.id, version, policy.config_json, digest, nowIso(), auth.user.id)
    db.prepare("UPDATE policies SET state='生效中',current_version=?,updated_at=? WHERE id=?").run(version, nowIso(), policy.id)
    const tasks = db.prepare('SELECT * FROM backup_tasks t JOIN policy_bindings b ON b.task_id=t.id WHERE b.policy_id=?').all(policy.id)
    if (tasks.length) {
      const config = JSON.parse(policy.config_json)
      const retention = JSON.stringify({ keepLast: config.recentQualified, minDays: config.minDays, protectLatest: config.latestQualified })
      const nodeIds = [...new Set(tasks.map(task => task.node_id))]
      for (const nodeId of nodeIds) {
        const node = db.prepare('SELECT config_version FROM nodes WHERE id=?').get(nodeId)
        const desired = node.config_version + 1
        db.prepare('UPDATE nodes SET config_version=?,updated_at=? WHERE id=?').run(desired, nowIso(), nodeId)
        for (const task of tasks.filter(item => item.node_id === nodeId)) {
          db.prepare("UPDATE backup_tasks SET retention_json=?,apply_requested=1,desired_version=?,config_status='待应用',enabled=0,next_run=NULL,updated_at=? WHERE id=?")
            .run(retention, desired, nowIso(), task.id)
        }
      }
    }
    audit(db, auth, '发布保留策略', policy.id, requestId, '已受理')
    return { policy: policyDto(db, db.prepare('SELECT * FROM policies WHERE id=?').get(policy.id)) }
  })
}

function verifyAuditChain(db) {
  let previous = null
  const rows = db.prepare('SELECT * FROM audit_logs ORDER BY created_at,id').all()
  for (const row of rows) {
    if (row.previous_hash !== previous || row.event_hash !== auditEventHash(row)) {
      return { status: 'INVALID', checkedAt: nowIso(), message: `审计链在 ${row.id} 处不连续或摘要不匹配` }
    }
    previous = row.event_hash
  }
  const head = db.prepare("SELECT value FROM meta WHERE key='audit_chain_head'").get()?.value || null
  if (rows.length === 0 && head) return { status: 'INVALID', checkedAt: nowIso(), message: '审计记录为空，但存在历史头锚点，记录可能被删除' }
  if (rows.length > 0 && !head) return { status: 'INVALID', checkedAt: nowIso(), message: '审计链缺少头锚点，不能证明当前记录完整性' }
  if (rows.length > 0 && rows.at(-1).event_hash !== head) return { status: 'INVALID', checkedAt: nowIso(), message: '审计头锚点与最后一条记录不一致，可能发生尾删或改写' }
  return { status: 'VALID', checkedAt: nowIso(), message: `${rows.length} 条审计记录的顺序、前序引用、头锚点和 SHA-256 均一致` }
}
function auditFilters(query) {
  const clauses = []
  const params = []
  if (query.search) { clauses.push('(a.action LIKE ? OR a.resource LIKE ? OR a.request_id LIKE ? OR u.email LIKE ?)'); const term = `%${query.search}%`; params.push(term, term, term, term) }
  if (query.action === '配置变更') { clauses.push("(a.action LIKE '%策略%' OR a.action LIKE '%保留%')") }
  else if (query.action === '恢复操作') { clauses.push("a.action LIKE '%恢复%'") }
  else if (query.action === '授权管理') { clauses.push("(a.action LIKE '%授权%' OR a.action LIKE '%吊销%' OR a.action LIKE '%用户%' OR a.action LIKE '%角色%' OR a.action LIKE '%会话%' OR a.action LIKE '%MFA%')") }
  else if (query.action === '清理保护') { clauses.push("(a.action LIKE '%清理%' OR a.action LIKE '%锁定%' OR a.action LIKE '%删除%')") }
  else if (query.action === '节点管理') { clauses.push("a.action LIKE '%节点%'") }
  else if (query.action) { clauses.push('a.action=?'); params.push(query.action) }
  if (query.result) { clauses.push('a.result=?'); params.push(query.result) }
  if (query.start) { clauses.push('a.created_at>=?'); params.push(/^\d{4}-\d{2}-\d{2}$/.test(query.start) ? `${query.start}T00:00:00.000Z` : query.start) }
  if (query.end) { clauses.push('a.created_at<=?'); params.push(/^\d{4}-\d{2}-\d{2}$/.test(query.end) ? `${query.end}T23:59:59.999Z` : query.end) }
  return { where: clauses.length ? `WHERE ${clauses.join(' AND ')}` : '', params }
}
function auditRows(db, query, limit = 5, offset = 0) {
  const { where, params } = auditFilters(query)
  return db.prepare(`SELECT a.*,u.name AS actor_name,u.email AS actor_email FROM audit_logs a LEFT JOIN users u ON u.id=a.actor_id ${where} ORDER BY a.created_at DESC,a.id DESC LIMIT ? OFFSET ?`).all(...params, limit, offset)
}
function auditActionGroup(action) {
  if (/策略|保留/.test(action)) return '配置变更'
  if (/恢复/.test(action)) return '恢复操作'
  if (/授权|吊销|用户|角色|会话|MFA/.test(action)) return '授权管理'
  if (/清理|锁定|删除/.test(action)) return '清理保护'
  if (/节点/.test(action)) return '节点管理'
  return '其他'
}

function auditItem(row, db = null) {
  const details = JSON.parse(row.details_json || '{}')
  let ownerUserId = details.ownerUserId || details.owner_user_id || null
  if (!ownerUserId && db) {
    ownerUserId = db.prepare('SELECT owner_user_id FROM nodes WHERE id=?').get(row.resource)?.owner_user_id
      || db.prepare('SELECT owner_user_id FROM storage_accounts WHERE id=?').get(row.resource)?.owner_user_id
      || db.prepare('SELECT owner_user_id FROM backup_tasks WHERE id=?').get(row.resource)?.owner_user_id || null
  }
  const owner = ownerUserId && db ? db.prepare('SELECT name,email FROM users WHERE id=?').get(ownerUserId) : null
  return {
    id: row.id, time: row.created_at, actor: details.actorDisplay || row.actor_name || row.actor_email || (row.actor_id ? `已删除用户:${row.actor_id}` : '系统'),
    operator: details.actorDisplay || row.actor_name || row.actor_email || '系统', ownerUser: owner ? `${owner.name}（${owner.email}）` : ownerUserId || '管理员',
    actorId: row.actor_id || 'system',
    action: row.action, actionGroup: auditActionGroup(row.action), resource: row.resource, resourceType: '审计资源', result: row.result,
    requestId: row.request_id, sessionId: '未记录', ip: '未记录', org: row.organization_id || '默认组织',
    summary: details.summary || `${row.action} · ${row.result}`, before: details.before || {}, after: details.after || {}, data: details,
    chain: [], previousHash: row.previous_hash || '', eventHash: row.event_hash || '',
  }
}

export function adminAudit(db, query) {
  const page = Math.max(1, Number(query.page) || 1)
  const items = auditRows(db, query, 5, (page - 1) * 5).map(row => auditItem(row, db))
  const { where, params } = auditFilters(query)
  const total = db.prepare(`SELECT COUNT(*) AS count FROM audit_logs a LEFT JOIN users u ON u.id=a.actor_id ${where}`).get(...params).count
  const failures = db.prepare("SELECT COUNT(*) AS count FROM audit_logs a WHERE a.result IN ('失败','已拒绝')").get().count
  const sensitive = db.prepare("SELECT COUNT(*) AS count FROM audit_logs a WHERE a.action LIKE '%恢复%' OR a.action LIKE '%授权%' OR a.action LIKE '%吊销%'").get().count
  return { items, summary: { total, failures, sensitive, page }, chainStatus: verifyAuditChain(db) }
}

export function auditIntegrity(db) { return verifyAuditChain(db) }

export function auditExport(db, auth, body, requestId) {
  const rows = auditRows(db, body, 10000).map(row => auditItem(row, db))
  const escape = value => `"${String(value ?? '').replaceAll('"', '""')}"`
  const csv = ['时间,主体,动作,资源,结果,请求ID', ...rows.map(row => [row.time, row.actor, row.action, row.resource, row.result, row.requestId].map(escape).join(','))].join('\n')
  audit(db, auth, '导出审计记录', 'audit-export', requestId)
  return { csv }
}

function controlBackupDto(row) {
  if (!row) return null
  const report = row.restore_report_json ? JSON.parse(row.restore_report_json) : null
  const verified = row.restore_status.startsWith('已验证')
  return {
    id: row.id, type: 'SQLite 加密备份', completedAt: row.created_at, duration: '服务端记录',
    size: `${row.bytes} B`, copyLocation: '本机受控目录 / 加密文件', integrity: `SHA-256 + ${row.integrity_check}`,
    state: row.restore_status, restoreReport: verified ? `RESTORE-${row.id}` : null, restoreTime: verified ? row.verified_at : null,
    notes: verified ? '已完成独立目录解密与 integrity_check，解密副本已销毁；仅证明该次样本。' : '备份已完成，但尚无成功独立恢复证据。',
    outputPath: row.output_path, bytes: row.bytes, sha256: row.sha256, integrityCheck: row.integrity_check,
    restoreStatus: row.restore_status, restoreReportObject: report, createdAt: row.created_at, verifiedAt: row.verified_at,
  }
}

export function adminSystem(db) {
  const components = [
    { id: 'api', name: 'Node 控制面', category: 'API', status: '健康', version: readCurrentVersion(), primaryMetric: `uptime ${Math.floor(process.uptime())}s`, secondaryMetric: '单进程', checkedAt: nowIso(), description: '真实 Node HTTP 服务', dependencies: ['当前进程'], events: [] },
    { id: 'sqlite', name: 'SQLite 权威存储', category: '数据库', status: db.prepare('PRAGMA integrity_check').get().integrity_check === 'ok' ? '健康' : '异常', version: `user_version ${db.prepare('PRAGMA user_version').get().user_version}`, primaryMetric: 'WAL', secondaryMetric: '单写事务', checkedAt: nowIso(), description: '不是 PostgreSQL/多副本架构', dependencies: ['本地文件系统'], events: [] },
    { id: 'scheduler', name: '内置调度器', category: '任务调度', status: '健康', version: '1.0', primaryMetric: `${db.prepare("SELECT COUNT(*) AS count FROM commands WHERE status IN ('PENDING','DELIVERED','ACCEPTED')").get().count} 条待处理命令`, secondaryMetric: `${db.prepare("SELECT COUNT(*) AS count FROM backup_runs WHERE status='UNKNOWN'").get().count} 个 UNKNOWN`, checkedAt: nowIso(), description: '中心内置调度，不是独立 Worker', dependencies: ['SQLite', 'Agent 出站连接'], events: [] },
  ]
  const pendingJobs = db.prepare("SELECT * FROM commands WHERE status IN ('PENDING','DELIVERED','ACCEPTED') ORDER BY created_at LIMIT 100").all()
  // There is no generic dead-letter/outbox model. Pending commands are not
  // presented as dead letters and are never retried from the UI.
  const jobs = []
  const latestBackup = db.prepare('SELECT * FROM control_backups ORDER BY created_at DESC LIMIT 1').get()
  return {
    components, jobs,
    backupStatus: controlBackupDto(latestBackup),
    queues: [
      { name: '待处理命令', pending: pendingJobs.length, oldest: pendingJobs[0]?.created_at || null, status: pendingJobs.length ? '待处理' : '空闲' },
      { name: 'UNKNOWN 运行', pending: db.prepare("SELECT COUNT(*) AS count FROM backup_runs WHERE status='UNKNOWN'").get().count, oldest: null, status: '需对账' },
    ],
    metrics: {
      dbSize: typeof db.name === 'string' && fs.existsSync(db.name) ? fs.statSync(db.name).size : null,
      commandsPending: pendingJobs.length,
      eventsPending: db.prepare('SELECT COUNT(*) AS count FROM event_batches').get().count,
      activeSessions: db.prepare('SELECT COUNT(*) AS count FROM sessions WHERE revoked_at IS NULL AND expires_at>?').get(nowIso()).count,
    },
  }
}

export async function createControlBackup(db, config, auth, requestId) {
  if (!config.controlBackupKey) throw new ApiError(503, 'BACKUP_KEY_REQUIRED', '未配置 CONTROL_BACKUP_KEY，不能创建中心加密备份')
  const output = path.join(config.controlBackupDir, `control-${Date.now()}-${randomUUID()}.db.enc`)
  const result = await backupDatabase({ dbPath: config.dbPath, output, keyText: config.controlBackupKey })
  const sha256 = createHash('sha256').update(fs.readFileSync(output)).digest('hex')
  const id = randomUUID()
  return transaction(db, () => {
    db.prepare('INSERT INTO control_backups(id,output_path,bytes,sha256,integrity_check,created_at) VALUES(?,?,?,?,?,?)')
      .run(id, output, result.bytes, sha256, result.integrityCheck, nowIso())
    audit(db, auth, '创建中心加密备份', id, requestId)
    return { backup: controlBackupDto(db.prepare('SELECT * FROM control_backups WHERE id=?').get(id)) }
  })
}

export async function verifyControlBackup(db, config, auth, backupId, requestId) {
  const backup = db.prepare('SELECT * FROM control_backups WHERE id=?').get(backupId)
  if (!backup) throw new ApiError(404, 'BACKUP_NOT_FOUND', '中心备份不存在')
  if (!config.controlBackupKey) throw new ApiError(503, 'BACKUP_KEY_REQUIRED', '未配置 CONTROL_BACKUP_KEY，不能执行独立恢复验证')
  const target = path.join(config.controlBackupDir, `restore-verify-${backup.id}`)
  if (fs.existsSync(target)) throw new ApiError(409, 'RESTORE_TARGET_EXISTS', '恢复验证目录已存在，拒绝覆盖')
  try {
    const result = await restoreDatabase({ input: backup.output_path, target, keyText: config.controlBackupKey, runningDbPath: config.dbPath })
    const report = { integrityCheck: result.integrityCheck, independentDirectory: true, evidenceDestroyed: true, verifiedAt: nowIso() }
    fs.rmSync(target, { recursive: true, force: true })
    db.prepare("UPDATE control_backups SET restore_status='已验证（独立目录）',restore_report_json=?,verified_at=? WHERE id=?")
      .run(JSON.stringify(report), report.verifiedAt, backup.id)
    audit(db, auth, '独立恢复验证中心备份', backup.id, requestId)
    return { report }
  } catch (error) {
    fs.rmSync(target, { recursive: true, force: true })
    const report = { integrityCheck: 'failed', independentDirectory: true, evidenceDestroyed: true, verifiedAt: nowIso(), error: String(error.message || error).slice(0, 1000) }
    db.prepare("UPDATE control_backups SET restore_status='验证失败',restore_report_json=?,verified_at=? WHERE id=?")
      .run(JSON.stringify(report), report.verifiedAt, backup.id)
    throw error
  }
}

export function adminUpgrades(db) {
  const releases = [
    { id: 'center', component: '控制中心', kind: '中心', current: readCurrentVersion(), candidate: '暂无', compatibility: 'Agent 协议 1.0', signature: '未提供签名证据', status: '仅版本观察', releasedAt: null, notes: '当前控制面构建；没有发布或回滚证据。', details: ['SQLite user_version 3', '本地部署，不提供远程升级'] },
    ...db.prepare("SELECT id,name,agent_version,protocol,last_heartbeat FROM nodes WHERE NOT EXISTS (SELECT 1 FROM meta WHERE key='internal_node_id' AND value=nodes.id) ORDER BY name").all().map(node => ({
      id: `agent-${node.id}`, component: `备份 Agent · ${node.name}`, kind: 'Agent', current: node.agent_version || '未知', candidate: '暂无', compatibility: node.protocol,
      signature: '未提供签名证据', status: '已安装观察', releasedAt: node.last_heartbeat, notes: '只记录 Agent 实际上报，不推断可升级版本。', details: [`最后心跳：${node.last_heartbeat || '尚未注册'}`],
    })),
    { id: 'provider', component: 'local-fs Provider', kind: 'Provider', current: '1.0.0', candidate: '暂无', compatibility: '备份格式 v1 / 协议 1.0', signature: '未提供签名证据', status: 'MVP 已验证', releasedAt: null, notes: '本地/NAS 文件系统 Provider，不支持动态加载。', details: ['真实强核验和独立恢复证据', '无动态发行入口'] },
    { id: 'protocol', component: 'Agent 通信协议', kind: '协议', current: '1.0', candidate: '暂无', compatibility: '当前协议版本', signature: 'Schema 摘要已登记（项目内）', status: '兼容窗口内', releasedAt: null, notes: '注册时持久化 selectedProtocolVersion，未知枚举不得静默降级。', details: ['新增字段需契约明确', '破坏性变更需协议大版本'] },
    { id: 'db-schema', component: 'SQLite Schema', kind: 'Schema', current: `user_version ${db.prepare('PRAGMA user_version').get().user_version}`, candidate: '暂无', compatibility: '事务迁移', signature: '迁移摘要已登记', status: 'expand 阶段', releasedAt: null, notes: '仅新增表/字段和可空列；不自动删除旧数据。', details: ['v1→v2 commands', 'v2→v3 管理授权与审计'] },
    { id: 'backup-format', component: '备份与清单格式', kind: '格式', current: 'v1', candidate: '暂无', compatibility: '读取能力保留', signature: '测试向量已登记', status: '稳定', releasedAt: null, notes: '对象头、清单和描述符版本化，离线恢复读取 v1。', details: ['AES-256-GCM + gzip', '完整回读 SHA-256'] },
    { id: 'agent-sqlite', component: 'Agent SQLite / 检查点', kind: 'Schema', current: 'v1', candidate: '暂无', compatibility: '本地状态与 run 草稿', signature: '本地迁移向量已登记', status: '本地状态', releasedAt: null, notes: '不远程执行升级，崩溃按原草稿和锁恢复。', details: ['升级前快照', '未知上传先核查'] },
  ]
  return {
    releases,
    compatibilities: [{ center: readCurrentVersion(), agent13: '未验证', agent14: '协议 1.0', agent15: '未验证', provider10: '未验证', provider11: '未验证', provider12: '未验证', provider13: '未验证' }],
    rollouts: [],
    actions: {
      create: { enabled: false, reason: '没有签名制品、受信 key 和发布证据模型，禁止动态创建发布' },
      publish: { enabled: false, reason: '远程升级和灰度发布未实现，禁止伪造下发' },
      rollback: { enabled: false, reason: '没有可验证发布事务与回滚证据，禁止假装回滚' },
    },
  }
}
