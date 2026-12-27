import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { ApiError } from '../lib/errors.js'
import { canonicalize } from '../lib/json.js'
import { nowIso, transaction } from '../db.js'
import { audit } from '../policy.js'
import { requirePermission } from './access-control.js'
import { scopedActiveAccount } from './user-resources.js'
import {
  accountAuthGeneration, accountConfig, assertCloudManualReady, FIXED_BACKUP_DIRECTORY, requireAccountOwner,
  requireEnabledAccountProvider, safeOperationError,
} from './storage-common.js'
import { supportsProviderCapability } from '../../../agent/src/provider-capabilities.js'
import { assertDirectContextUnchanged, requireDirectStorageAccount } from './cloud-workspace.js'
import { directPluginFailure, openDirectStorageSession } from './direct-storage-browser.js'

function normalizeParent(value = '') {
  if (value === '' || value === undefined || value === null) return ''
  if (typeof value !== 'string' || value.length > 1024 || value.includes('\0') || value.includes('\\')
    || path.posix.isAbsolute(value) || path.win32.isAbsolute(value) || /[\r\n]/.test(value)) {
    throw new ApiError(400, 'UNSAFE_PATH', '父目录必须是固定备份根内的安全相对路径')
  }
  const segments = value.split('/')
  if (segments.some(segment => !segment || segment === '.' || segment === '..')) throw new ApiError(400, 'UNSAFE_PATH', '父目录包含不安全路径段')
  return path.posix.normalize(value)
}

function folderName(value) {
  if (typeof value !== 'string' || !value || value.length > 255 || value === '.' || value === '..'
    || /[/\\\u0000-\u001f\u007f]/.test(value)) throw new ApiError(400, 'FOLDER_NAME_INVALID', '目录名称必须是单个安全路径段')
  return value
}

function folderDto(row) {
  return {
    folder: {
      folderId: row.id,
      parentPath: row.parent_path,
      name: row.name,
      path: row.path || null,
      status: row.status,
      error: row.error_json ? JSON.parse(row.error_json) : null,
      createdAt: row.created_at,
      startedAt: row.started_at || null,
      finishedAt: row.finished_at || null,
    },
  }
}

function cloudAccount(db, auth, accountId) {
  const account = scopedActiveAccount(db, auth, accountId)
  requireEnabledAccountProvider(db, account)
  if (account.provider === 'local-fs') {
    throw new ApiError(400, 'PROVIDER_INVALID', '该操作仅适用于外部存储插件账号')
  }
  requireAccountOwner(account, auth)
  assertCloudManualReady(db, account)
  return account
}

const PROTECTED_FOLDER_ROOT = FIXED_BACKUP_DIRECTORY.split('/').filter(Boolean).pop()

// ---------------------------------------------------------------------------
// 云盘目录直连（1.0.14 方案 11.6）：新建与删除空目录由控制面通过存储插件
// 直接执行，不创建 Agent 命令，也不要求节点存在或在线。旧队列记录的查询
// 与 ACK 继续可用；新直连结果不写入 storage_folder_requests（该表 node_id
// 非空且不允许伪造节点），而是复用 idempotency_keys 做预占与结果缓存。

const FOLDER_IDEMPOTENCY_ROUTE = 'direct-storage-folder'
const FOLDER_IDEMPOTENCY_TTL_MS = 7 * 86400000
const RESERVED_RESPONSE_JSON = 'null'
const FOLDER_WRITE_TIMEOUT_MS = 20_000

// 与直读侧一致的插件授权失效族：统一 409 提示重新授权，绝不让前端登出。
const FOLDER_PLUGIN_AUTH_CODES = new Set([
  'AUTH_REQUIRED', 'AUTH_EXPIRED', 'AUTH_SESSION_INVALID', 'PROVIDER_AUTH_REQUIRED', 'CREDENTIAL_INVALID',
])

// 插件明确拒绝且写不可能发生（或确定未写入）的受控错误码白名单；
// 其余任何异常（含网络中断、超时、上游结果未知、畸形回执）一律按结果
// 未知保守处理。白名单内也不透传上游 message，只返回固定中文文案。
const DETERMINISTIC_FAILURE_MESSAGES = Object.freeze({
  FOLDER_NOT_EMPTY: '云端目录非空，未执行删除',
  FOLDER_DUPLICATE: '云端已存在同名对象且无法按原路径创建',
  ACCOUNT_REVOKED: '存储账号已被吊销，操作被拒绝',
  ACCOUNT_DELETED: '存储账号已删除，操作被拒绝',
  ACCOUNT_AUTH_REQUIRED: '云盘账号尚未完成有效授权，操作被拒绝',
  ACCOUNT_CREDENTIAL_REQUIRED: '存储账号缺少有效凭据，操作被拒绝',
  PROVIDER_DISABLED: '该存储类型已停用，操作被拒绝',
  PLUGIN_NOT_READY: '存储插件当前不可加载，操作被拒绝',
  PROVIDER_NOT_FOUND: '存储类型不存在，操作被拒绝',
  PROVIDER_INVALID: '存储类型不支持该操作',
  PERMISSION_DENIED: '缺少执行该目录操作的权限',
  CAPABILITY_UNAVAILABLE: '当前存储插件不支持云盘目录操作',
})

/** 以数据库为弱引用键的同路径互斥表：库回收后锁表随之释放。 */
const folderLocksByDb = new WeakMap()

function folderLocks(db) {
  let locks = folderLocksByDb.get(db)
  if (!locks) {
    locks = new Map()
    folderLocksByDb.set(db, locks)
  }
  return locks
}

function unknownFolderError(action) {
  return {
    code: 'FOLDER_UNKNOWN',
    message: action === 'DELETE' ? '云盘目录删除结果未知，请先核查再重试' : '云盘目录创建结果未知，请先查重再重试',
  }
}

function normalizeIdempotencyKey(value) {
  if (value === undefined || value === null || value === '') return null
  if (typeof value !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(value)) {
    throw new ApiError(400, 'INVALID_IDEMPOTENCY_KEY', 'Idempotency-Key 格式无效')
  }
  return value
}

function folderScopeHash(scope) {
  return createHash('sha256').update(canonicalize(scope)).digest('hex')
}

/** 预占幂等键：区分用户（actor）、账号、动作、路径与授权代次；结果完成后缓存。 */
function reserveFolderIdempotency(db, auth, scope, idempotencyKey) {
  const requestHash = folderScopeHash(scope)
  return transaction(db, () => {
    const existing = db.prepare('SELECT * FROM idempotency_keys WHERE actor_id=? AND route=? AND key=?')
      .get(auth.user.id, FOLDER_IDEMPOTENCY_ROUTE, idempotencyKey)
    if (existing && existing.expires_at > nowIso()) {
      if (existing.request_hash !== requestHash) {
        throw new ApiError(409, 'IDEMPOTENCY_CONFLICT', '相同幂等键不能用于不同的云盘目录操作')
      }
      if (existing.response_json === RESERVED_RESPONSE_JSON) {
        throw new ApiError(409, 'IDEMPOTENCY_IN_FLIGHT', '同一幂等键的云盘目录操作正在执行或结果未确认，请先核查')
      }
      return JSON.parse(existing.response_json)
    }
    if (existing) db.prepare('DELETE FROM idempotency_keys WHERE actor_id=? AND route=? AND key=?')
      .run(auth.user.id, FOLDER_IDEMPOTENCY_ROUTE, idempotencyKey)
    db.prepare(`INSERT INTO idempotency_keys(actor_id,route,key,request_hash,response_status,response_json,created_at,expires_at)
      VALUES(?,?,?,?,200,?,?,?)`)
      .run(auth.user.id, FOLDER_IDEMPOTENCY_ROUTE, idempotencyKey, requestHash,
        RESERVED_RESPONSE_JSON, nowIso(), new Date(Date.now() + FOLDER_IDEMPOTENCY_TTL_MS).toISOString())
    return null
  })
}

/** 确定未写入时撤销幂等预占，允许修复后重试同一键。 */
function revokeFolderReservation(db, auth, idempotencyKey) {
  if (!idempotencyKey) return
  db.prepare('DELETE FROM idempotency_keys WHERE actor_id=? AND route=? AND key=? AND response_json=?')
    .run(auth.user.id, FOLDER_IDEMPOTENCY_ROUTE, idempotencyKey, RESERVED_RESPONSE_JSON)
}

/**
 * 与正常入口共用的幂等坐标构造：账号、Provider、动作、父目录、名称、
 * 固定根、namePath、授权代次与凭据版本全部纳入请求哈希。
 */
function folderScopeFor(account, body, action) {
  const scope = {
    accountId: account.id,
    provider: account.provider,
    action,
    parentPath: normalizeParent(body?.parentPath),
    name: folderName(body?.name),
    generation: accountAuthGeneration(account),
    rootRef: account.root,
    namePath: accountConfig(account).namePath ?? null,
    credentialVersion: account.credential_version ?? null,
  }
  return scope
}

/**
 * 入口鉴权失败时的受限回退：仅当目标账号仍存在且未删除、当前用户仍具
 * 归属或管理权限（移归属/普通用户失权一律保留原拒绝）、请求坐标与正常
 * 入口共用构造完全一致（同键不同账号/动作/路径/根/代次/凭据/provider/
 * namePath 均按键冲突），且缓存结果是“结果未知”时，才返回原未知提示以
 * 防重复提交；已成功的结果绝不回显，避免以缓存掩盖失权后的可见性。
 */
function cachedUnknownOutcomeForStaleAccount(db, auth, accountId, body, action, idempotencyKey) {
  if (!idempotencyKey) return null
  const row = db.prepare('SELECT * FROM idempotency_keys WHERE actor_id=? AND route=? AND key=?')
    .get(auth.user.id, FOLDER_IDEMPOTENCY_ROUTE, idempotencyKey)
  if (!row || row.expires_at <= nowIso()) return null
  const account = db.prepare('SELECT * FROM storage_accounts WHERE id=? AND organization_id=? AND deleted_at IS NULL')
    .get(accountId, auth.user.organizationId)
  if (!account) return null
  const stillAuthorized = auth.user.role === 'admin' || account.owner_user_id === auth.user.id
  if (!stillAuthorized) return null
  if (row.request_hash !== folderScopeHash(folderScopeFor(account, body, action))) {
    throw new ApiError(409, 'IDEMPOTENCY_CONFLICT', '相同幂等键不能用于不同的云盘目录操作')
  }
  if (row.response_json === RESERVED_RESPONSE_JSON) {
    throw new ApiError(409, 'IDEMPOTENCY_IN_FLIGHT', '同一幂等键的云盘目录操作正在执行或结果未确认，请先核查')
  }
  const cached = JSON.parse(row.response_json)
  if (cached?.folder?.status !== 'UNKNOWN') return null
  return cached
}

function directFolderDto({ folderId, parentPath, name, status, path, error, createdAt, finishedAt, extra }) {
  return {
    folder: {
      folderId,
      parentPath,
      name,
      path: path ?? null,
      status,
      error: error ?? null,
      createdAt,
      finishedAt,
      ...(extra || {}),
    },
  }
}

function unknownizedOutcome(outcome, message) {
  return {
    folder: {
      folderId: outcome.folder.folderId,
      parentPath: outcome.folder.parentPath,
      name: outcome.folder.name,
      path: null,
      status: 'UNKNOWN',
      error: { code: 'FOLDER_UNKNOWN', message },
      createdAt: outcome.folder.createdAt,
      finishedAt: nowIso(),
    },
  }
}

/** 有界写：写已发出后超时不中断底层调用，按结果未知返回。 */
function boundedWrite(underlying, timeoutMs) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      const error = new Error('云盘目录写入未在时限内返回')
      error.code = 'FOLDER_WRITE_TIMEOUT'
      reject(error)
    }, timeoutMs)
    timer.unref?.()
    underlying.then(value => { clearTimeout(timer); resolve(value) },
      error => { clearTimeout(timer); reject(error) })
  })
}

function classifyProviderWriteError(action, error) {
  const code = typeof error?.code === 'string' ? error.code : ''
  if (Object.hasOwn(DETERMINISTIC_FAILURE_MESSAGES, code)) {
    return { status: 'FAILED', error: { code, message: DETERMINISTIC_FAILURE_MESSAGES[code] } }
  }
  // 网络、超时、上游结果未知等无法确定副作用，一律保守未知。
  return { status: 'UNKNOWN', error: unknownFolderError(action) }
}

/** 上游插件自身授权失效：写请求被明确拒绝，确定未写入。 */
function providerAuthFailure(error) {
  return error?.status === 401 || error?.statusCode === 401 || FOLDER_PLUGIN_AUTH_CODES.has(error?.code)
}

function providerAuthRequiredError() {
  return new ApiError(409, 'PROVIDER_AUTH_REQUIRED', '网盘授权已失效，请重新授权')
}

/** 校验请求并预占幂等键；base 为轻量账号会话（打开上游之前即可完成）。 */
function prepareFolderRequest(db, auth, body, action, options, base) {
  const parentPath = normalizeParent(body?.parentPath)
  const name = folderName(body?.name)
  const expectedPath = parentPath ? `${parentPath}/${name}` : name
  if (action === 'DELETE' && PROTECTED_FOLDER_ROOT
    && (expectedPath === PROTECTED_FOLDER_ROOT || expectedPath.startsWith(`${PROTECTED_FOLDER_ROOT}/`))) {
    throw new ApiError(403, 'FOLDER_DELETE_PROTECTED', '固定备份命名空间及其子目录禁止直接删除')
  }
  const idempotencyKey = normalizeIdempotencyKey(options.idempotencyKey)
  // 与鉴权失败回退共用同一坐标构造（含 provider 与 namePath）。
  const scope = folderScopeFor(base.account, body, action)
  const generation = scope.generation
  // 互斥键以 JSON 数组拼接避免分隔符碰撞：数据库弱引用外层区分，键内区分
  // 用户、账号、固定根、代次与凭据版本；路径级键再叠加动作形成操作级键。
  const pathKey = JSON.stringify([auth.user.id, scope.accountId, scope.rootRef, scope.generation, scope.credentialVersion, expectedPath])
  const opKey = JSON.stringify([action])
  let replay = null
  if (idempotencyKey) replay = reserveFolderIdempotency(db, auth, scope, idempotencyKey)
  return { parentPath, name, expectedPath, idempotencyKey, scope, pathKey, opKey, replay }
}

/**
 * 本地收尾短事务：写后复核账号上下文（读组共享助手；授权或根变化不报
 * 成功、按未知化并保留幂等与审计）、审计与幂等结果缓存，不跨 await。
 */
function completeFolderOutcome(db, auth, accountId, requestId, action, idempotencyKey, outcome, base) {
  return transaction(db, () => {
    let final = outcome
    try {
      assertDirectContextUnchanged(db, auth, accountId, base, 'task.manage')
    } catch {
      final = unknownizedOutcome(outcome, '云盘目录写入后账号授权已变化，结果未知，请先核查')
    }
    audit(db, auth, action === 'DELETE' ? '删除云盘空目录' : '创建云盘目录', accountId, requestId,
      final.folder.status === 'SUCCEEDED' ? '成功' : final.folder.status === 'UNKNOWN' ? '结果未知' : '失败',
      { folderId: final.folder.folderId, path: final.folder.path, status: final.folder.status })
    if (idempotencyKey) {
      db.prepare('UPDATE idempotency_keys SET response_json=? WHERE actor_id=? AND route=? AND key=?')
        .run(JSON.stringify(final), auth.user.id, FOLDER_IDEMPOTENCY_ROUTE, idempotencyKey)
    }
    return final
  })
}

async function publicFolderMutation(db, auth, accountId, body, requestId, action, options) {
  // 轻量鉴权与幂等预占先于打开上游；重放不重复打开上游，也不二次写入。
  let base
  try {
    base = requireDirectStorageAccount(db, auth, accountId, 'task.manage')
  } catch (error) {
    const key = normalizeIdempotencyKey(options.idempotencyKey)
    const cached = cachedUnknownOutcomeForStaleAccount(db, auth, accountId, body, action, key)
    if (cached) return cached
    throw error
  }
  const prepared = prepareFolderRequest(db, auth, body, action, options, base)
  if (prepared.replay) return prepared.replay
  // 打开插件之前即取得同路径互斥：同一路径的并发请求在此合并或拒绝，
  // 不会出现第二个请求在第一个释放锁之后才完成上游打开并重复写入。
  const locks = folderLocks(db)
  const existing = locks.get(prepared.pathKey)
  if (existing) {
    if (existing.opKey === prepared.opKey) {
      // 完全相同的操作（用户/账号/根/代次/凭据/动作/路径一致）：合并等待。
      try {
        const shared = await existing.promise
        return completeFolderOutcome(db, auth, accountId, requestId, action, prepared.idempotencyKey, shared, base)
      } catch (error) {
        revokeFolderReservation(db, auth, prepared.idempotencyKey)
        throw error
      }
    }
    // 相反动作或不同调用者/会话上下文：明确互斥，绝不共享成功或错误审计。
    revokeFolderReservation(db, auth, prepared.idempotencyKey)
    throw new ApiError(409, 'FOLDER_OPERATION_IN_PROGRESS', '同一路径已有其他云盘目录操作正在进行，请稍后重试')
  }
  const entry = { opKey: prepared.opKey, promise: null, underlying: null }
  const releaseLock = () => { if (locks.get(prepared.pathKey) === entry) locks.delete(prepared.pathKey) }
  const promise = (async () => {
    let session
    try {
      const { provider, input } = await openDirectStorageSession(db, options.serverConfig, base.account, base.generation)
      session = { account: base.account, config: base.config, generation: base.generation, provider, input }
    } catch (error) {
      // 会话打开失败：写未发出。授权失效族与插件错误统一走读组安全映射。
      throw directPluginFailure(error, 'FOLDER_SESSION_OPEN_FAILED', '云盘目录直连会话打开失败')
    }
    // 写前上下文复核：账号归属、状态、凭据、固定根或授权代次过时即不发写。
    assertDirectContextUnchanged(db, auth, accountId, base, 'task.manage')
    const method = action === 'DELETE' ? 'deleteFolder' : 'createFolder'
    const folderId = randomUUID()
    const startedAt = nowIso()
    if (!supportsProviderCapability(session.provider, 'folder', method)) {
      return directFolderDto({
        folderId, parentPath: prepared.parentPath, name: prepared.name, status: 'FAILED', error: {
          code: 'CAPABILITY_UNAVAILABLE',
          message: DETERMINISTIC_FAILURE_MESSAGES.CAPABILITY_UNAVAILABLE,
        }, createdAt: startedAt, finishedAt: nowIso(),
      })
    }
    const input = { ...session.input, parentPath: prepared.parentPath, name: prepared.name, path: prepared.expectedPath }
    let result
    try {
      // 锁只在底层调用真正结束后释放：超时按未知返回也不让重复写穿透。
      const underlying = Promise.resolve(session.provider[method](input))
      entry.underlying = underlying
      underlying.then(() => {}, () => {}).finally(releaseLock)
      result = await boundedWrite(underlying, Number.isSafeInteger(options.timeoutMs) && options.timeoutMs > 0
        ? options.timeoutMs : FOLDER_WRITE_TIMEOUT_MS)
    } catch (error) {
      if (providerAuthFailure(error)) {
        // 写请求已被上游以授权失效明确拒绝：确定未写入，撤销预占并提示重新授权。
        revokeFolderReservation(db, auth, prepared.idempotencyKey)
        throw providerAuthRequiredError()
      }
      const classified = classifyProviderWriteError(action, error)
      return directFolderDto({
        folderId, parentPath: prepared.parentPath, name: prepared.name, status: classified.status, error: classified.error,
        createdAt: startedAt, finishedAt: nowIso(),
      })
    }
    // 写后回执无法核对（路径不一致、改名、确认字段缺失或类型无效）时，
    // 副作用不可验证：一律按结果未知保守处理，绝不报成功，也不回显回执。
    if (action === 'DELETE') {
      if (result?.deletedPath !== prepared.expectedPath || typeof result.deleted !== 'boolean') {
        return directFolderDto({
          folderId, parentPath: prepared.parentPath, name: prepared.name, status: 'UNKNOWN',
          error: unknownFolderError('DELETE'), createdAt: startedAt, finishedAt: nowIso(),
        })
      }
      return directFolderDto({
        folderId, parentPath: prepared.parentPath, name: prepared.name, status: 'SUCCEEDED', path: prepared.expectedPath,
        createdAt: startedAt, finishedAt: nowIso(), extra: { deleted: result.deleted },
      })
    }
    if (result?.renamed === true || typeof result?.created !== 'boolean' || result?.path !== prepared.expectedPath) {
      return directFolderDto({
        folderId, parentPath: prepared.parentPath, name: prepared.name, status: 'UNKNOWN',
        error: unknownFolderError('CREATE'), createdAt: startedAt, finishedAt: nowIso(),
      })
    }
    return directFolderDto({
      folderId, parentPath: prepared.parentPath, name: prepared.name, status: 'SUCCEEDED', path: prepared.expectedPath,
      createdAt: startedAt, finishedAt: nowIso(), extra: { created: result.created },
    })
  })()
  entry.promise = promise
  locks.set(prepared.pathKey, entry)
  try {
    const outcome = await promise
    // 写未发出（会话打开或能力判定即失败）：终态已定，立即释放互斥。
    if (!entry.underlying) releaseLock()
    return completeFolderOutcome(db, auth, accountId, requestId, action, prepared.idempotencyKey, outcome, base)
  } catch (error) {
    if (!entry.underlying) {
      releaseLock()
      revokeFolderReservation(db, auth, prepared.idempotencyKey)
    }
    throw error
  }
}

export async function createStorageFolder(db, auth, accountId, body, requestId, options = {}) {
  return publicFolderMutation(db, auth, accountId, body, requestId, 'CREATE', options)
}

export async function deleteStorageFolder(db, auth, accountId, body, requestId, options = {}) {
  return publicFolderMutation(db, auth, accountId, body, requestId, 'DELETE', options)
}

export function getStorageFolder(db, auth, accountId, folderId) {
  const account = cloudAccount(db, auth, accountId)
  const row = db.prepare('SELECT * FROM storage_folder_requests WHERE id=? AND account_id=? AND organization_id=?')
    .get(folderId, account.id, account.organization_id)
  if (!row) throw new ApiError(404, 'FOLDER_NOT_FOUND', '云盘目录请求不存在')
  requirePermission(db, auth, 'task.manage', { nodeId: row.node_id, accountId: account.id })
  return folderDto(row)
}

export function updateStorageFolderForAck(db, command, body) {
  const row = db.prepare('SELECT * FROM storage_folder_requests WHERE command_id=?').get(command.id)
  if (!row) throw new ApiError(409, 'FOLDER_ACK_ORPHAN', '云盘目录 ACK 没有对应请求')
  const timestamp = nowIso()
  if (body.status === 'ACCEPTED') {
    db.prepare('UPDATE storage_folder_requests SET started_at=COALESCE(started_at,?) WHERE id=?').run(timestamp, row.id)
    return
  }
  const payload = body.payload || {}
  const commandPayload = JSON.parse(command.payload_json || '{}')
  const deleting = commandPayload.operation === 'DELETE'
  const account = db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(row.account_id)
  if (!account || account.deleted_at) throw new ApiError(409, 'FOLDER_ACK_ORPHAN', '云盘目录 ACK 账号已不存在')
  const expectedGeneration = commandPayload.config?.authGeneration
  if (payload.folderId !== row.id || payload.accountId !== row.account_id || payload.provider !== account.provider
    || payload.parentPath !== row.parent_path || payload.name !== row.name || payload.rootRef !== commandPayload.rootRef
    || payload.authGeneration !== expectedGeneration || accountAuthGeneration(account) !== expectedGeneration
    || payload.namePath !== commandPayload.config?.namePath || commandPayload.folderId !== row.id
    || commandPayload.accountId !== row.account_id || commandPayload.path !== (row.parent_path ? `${row.parent_path}/${row.name}` : row.name)
    || (commandPayload.operation !== undefined && !['CREATE', 'DELETE'].includes(commandPayload.operation))) {
    throw new ApiError(409, 'FOLDER_ACK_MISMATCH', '云盘目录 ACK 坐标、固定根或授权代次不匹配')
  }
  if (body.status === 'UNKNOWN') {
    db.prepare("UPDATE storage_folder_requests SET status='UNKNOWN',error_json=?,finished_at=? WHERE id=?")
      .run(JSON.stringify({
        code: 'FOLDER_UNKNOWN',
        message: deleting ? '云盘目录删除结果未知，请先核查再重试' : '云盘目录创建结果未知，请先查重再重试',
      }), timestamp, row.id)
    return
  }
  if (body.status === 'FAILED') {
    db.prepare("UPDATE storage_folder_requests SET status='FAILED',error_json=?,finished_at=? WHERE id=?")
      .run(JSON.stringify(safeOperationError(payload.error, deleting ? 'FOLDER_DELETE_FAILED' : 'FOLDER_CREATE_FAILED')), timestamp, row.id)
    return
  }
  if (body.status !== 'COMPLETED') throw new ApiError(409, 'FOLDER_ACK_INVALID', '云盘目录 ACK 状态无效')
  if (deleting) {
    if (payload.deletedPath !== commandPayload.path || typeof payload.deleted !== 'boolean') {
      throw new ApiError(409, 'FOLDER_ACK_INVALID', '目录删除必须返回原请求路径和明确的 deleted 布尔结果')
    }
  } else if (payload.renamed === true || (payload.created !== true && payload.existed !== true)
    || payload.createdPath !== commandPayload.path) {
    throw new ApiError(409, 'FOLDER_ACK_INVALID', '目录创建必须先定位且返回固定根内的原请求路径，禁止静默改名')
  }
  db.prepare("UPDATE storage_folder_requests SET status='SUCCEEDED',path=?,error_json=NULL,finished_at=? WHERE id=?")
    .run(commandPayload.path, timestamp, row.id)
}
