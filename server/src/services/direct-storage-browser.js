import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { ApiError } from '../lib/errors.js'
import { openDirectProvider } from '../../../agent/src/plugins/registry.js'
import { readDirectPluginOptions } from '../../../agent/src/config.js'
import { supportsProviderCapability } from '../../../agent/src/provider-capabilities.js'
import { credentialForAccount } from './storage-vault.js'
import { accountConfig, accountAuthGeneration } from './storage-common.js'

const DIRECT_BROWSE_WAIT_MS = 20_000

// 上游插件自身授权失效的错误族：页面把 HTTP 401 视为本系统未登录并清空
// 会话，因此插件 401/AUTH 族错误必须统一映射为 409 PROVIDER_AUTH_REQUIRED
// （提示重新授权网盘），不得让工作区被登出；本系统未登录的 401 仍由
// 鉴权层真实返回，不经此映射。账号本地未授权保持 409 ACCOUNT_AUTH_REQUIRED。
const DIRECT_PLUGIN_AUTH_CODES = new Set([
  'AUTH_REQUIRED', 'AUTH_EXPIRED', 'AUTH_SESSION_INVALID', 'PROVIDER_AUTH_REQUIRED', 'CREDENTIAL_INVALID',
])
const PROVIDER_AUTH_FAILURE = () => new ApiError(409, 'PROVIDER_AUTH_REQUIRED', '网盘授权已失效，请重新授权')

// 插件错误稳定分类的中文安全映射：任何插件消息文本、URL、嵌套详情或
// 英文状态都不得透传给网页，只按稳定错误码给出服务器文案。
const DIRECT_PLUGIN_ERROR_MESSAGES = Object.freeze({
  CAPABILITY_UNAVAILABLE: '当前存储插件不支持该直读能力',
  PROVIDER_UNAVAILABLE: '云盘上游暂不可用，请稍后重试',
  PROVIDER_TIMEOUT: '云盘上游响应超时，请稍后重试',
  PROVIDER_PROTOCOL_ERROR: '云盘插件返回了无法解析的结果',
  PROVIDER_DOWNLOAD_FAILED: '云盘上游读取失败',
  PROVIDER_FAILED: '云盘插件操作失败',
  ACCOUNT_CONFIG_MISMATCH: '云盘账号绑定或授权配置不一致，请重新授权',
  RECYCLE_FAILED: '云盘回收站操作失败',
})

// 控制面自有错误的稳定重建表：即使插件复用同一 ApiError 类，携带白名单
// 码也无法透传其消息、details 或状态——一律按本表的状态码与固定中文
// 文案重建。未列出的码一律按插件/未知来源处理（仅保留稳定码）。
const DIRECT_CONTROL_PLANE_FAILURES = Object.freeze({
  ACCOUNT_NOT_FOUND: [404, '账号不存在或不属于当前用户'],
  ACCOUNT_REVOKED: [409, '存储账号已被中心吊销，不能继续执行新操作'],
  ACCOUNT_DELETED: [409, '存储账号已删除，不能继续执行新操作'],
  ACCOUNT_AUTH_REQUIRED: [409, '云盘账号尚未完成有效授权和备份根目录绑定，请重新授权'],
  ACCOUNT_CREDENTIAL_REQUIRED: [409, '存储账号需要重新授权凭据'],
  ACCOUNT_CONTEXT_CHANGED: [409, '账号授权或凭据在查询期间发生变化，请重试'],
  PROVIDER_DISABLED: [409, '该存储类型已停用并使此账号失效；请由管理员重新开启'],
  PROVIDER_INVALID: [400, '该操作仅适用于已授权的云盘账号'],
  PROVIDER_NOT_FOUND: [404, 'Provider 定义不存在'],
  PLUGIN_NOT_READY: [409, '存储插件尚未安装或加载，原有账号与凭据已保留'],
  PERMISSION_DENIED: [403, '缺少权限或资源归属'],
  PERMISSION_INVALID: [400, '直读会话仅支持 version.read 或 task.manage 权限'],
  QUOTA_TIMEOUT: [504, '上游容量查询超时；可在容量区域稍后重试'],
  RECYCLE_LIST_TIMEOUT: [504, '回收站直读超时；请稍后重试'],
  BROWSE_TIMEOUT: [504, '云盘目录直读超时；请稍后重试'],
  BROWSE_INVALID: [502, '云盘插件目录结果不符合安全契约'],
  CAPABILITY_UNAVAILABLE: [501, '当前存储插件不支持该直读能力'],
  DIRECT_SESSION_TIMEOUT: [504, '云盘插件会话打开超时；请稍后重试'],
  QUOTA_ACK_INVALID: [409, '上游配额回执数据无效'],
  RECYCLE_ACK_INVALID: [409, '回收站回执数据无效'],
  DIRECT_BROWSE_CONFIG_REQUIRED: [500, '目录直读缺少控制面数据目录配置'],
})

/**
 * 直读共享安全映射：插件授权失效族（含 401）统一 409 PROVIDER_AUTH_REQUIRED；
 * 控制面自有码与已知插件契约码按自有映射重建固定中文文案；其余任意
 * 插件/未知错误使用调用方给定的固定安全码与固定文案。任何来源的消息
 * 文本、嵌套 details 或上游内容都不透传，稳定错误契约不受插件影响。
 * 所有直读（browse/quota/recycle）共用。
 */
export function directPluginFailure(error, fallbackCode, fallbackMessage) {
  // 授权失效族（含插件 401）统一 409 PROVIDER_AUTH_REQUIRED。
  if (error?.status === 401 || error?.statusCode === 401 || DIRECT_PLUGIN_AUTH_CODES.has(error?.code)) {
    return PROVIDER_AUTH_FAILURE()
  }
  // 控制面自有码：按稳定状态码与固定中文文案重建（消息/details 一律不采信）。
  const control = DIRECT_CONTROL_PLANE_FAILURES[error?.code]
  if (control) return new ApiError(control[0], error.code, control[1])
  // 已知插件契约码：仅保留契约错误码（降级分类等行为依赖），文案取自有映射。
  const recognized = DIRECT_PLUGIN_ERROR_MESSAGES[error?.code]
  if (recognized) return new ApiError(502, error.code, recognized)
  // 其余任意插件/未知错误：固定安全码 + 固定中文，不采信插件的错误码、
  // 消息或嵌套内容，保持稳定错误契约。
  return new ApiError(502, fallbackCode, fallbackMessage)
}

function withDirectTimeout(promise, timeoutMs, code, message) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new ApiError(504, code, message)), timeoutMs)
    timer.unref?.()
    promise.then(value => {
      clearTimeout(timer)
      resolve(value)
    }, error => {
      clearTimeout(timer)
      reject(error)
    })
  })
}

/**
 * 会话隔离目录：真实插件以 dirname(spoolDir) 下的同名缓存保存凭据，且仅
 * 缓存缺失时导入服务器凭据。父目录必须按账号、根、provider、授权代次与
 * 凭据版本无碰撞隔离，避免换账号/重新授权后复用旧缓存；敏感坐标
 * （root/namePath 等）只进入摘要，不拼接明文。目录树为
 * <dbDir>/direct-spool/<provider>/<scope摘要>/spool：插件缓存落在隔离的
 * scope 目录内；旧布局目录一律不接触、不清理。
 */
function directSessionScopeDir(config, account, { authGeneration, credentialVersion, namePath }) {
  if (typeof config?.dbPath !== 'string' || !config.dbPath) throw new ApiError(500, 'DIRECT_BROWSE_CONFIG_REQUIRED', '目录直读缺少控制面数据目录配置')
  const scope = createHash('sha256').update(JSON.stringify({
    provider: account.provider,
    accountId: account.id,
    rootRef: account.root,
    namePath,
    authGeneration,
    credentialVersion,
  })).digest('hex').slice(0, 32)
  return path.resolve(path.dirname(config.dbPath), 'direct-spool', account.provider, scope)
}

/**
 * 异步等待后的账号上下文复核（DB 级）：等待期间吊销、停用、删除、换根、
 * 换授权代次、轮换凭据或转移归属都必须拒绝返回旧会话结果，不得把插件
 * 错误或超时当作掩盖。成功与失败分支均调用。
 */
function assertDirectAccountFresh(db, account, expected) {
  const current = db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(account.id)
  if (!current || current.deleted_at) throw new ApiError(404, 'ACCOUNT_NOT_FOUND', '账号不存在或不属于当前用户')
  if (current.status === 'revoked') throw new ApiError(409, 'ACCOUNT_REVOKED', '存储账号已被中心吊销，不能继续创建或使用任务')
  if (current.provider_disabled_at) {
    throw new ApiError(409, 'PROVIDER_DISABLED', '该存储类型已停用并使此账号失效；请由管理员重新开启')
  }
  // 与 cloud-workspace.assertDirectContextUnchanged 同一坐标集合的 DB 级
  // 比对：状态、根（rootRef）、固定根路径（namePath）、Provider、归属、
  // 组织、授权代次与凭据版本。同根 ID 但根路径或归属变化不接纳旧结果；
  // 成功与失败分支共用。
  if (current.status !== account.status || current.root !== account.root
    || current.provider !== expected.provider
    || current.owner_user_id !== expected.ownerUserId
    || current.organization_id !== expected.organizationId
    || accountConfig(current).namePath !== expected.namePath
    || accountAuthGeneration(current) !== expected.authGeneration
    || current.credential_version !== expected.credentialVersion) {
    throw new ApiError(409, 'ACCOUNT_CONTEXT_CHANGED', '账号授权或凭据在查询期间发生变化，请重试')
  }
}

/**
 * 打开控制面直读会话：从保险库解出当前凭据，按插件契约打开 Provider 并
 * 完成 useAccount。会话输入只包含账号坐标（accountId/credential/
 * credentialVersion/rootRef/namePath/authGeneration/config），不含任何
 * 操作字段；配额、回收站、目录等调用方在此基础上附加各自的参数。
 * useAccount 是账号绑定的必要环节：插件未声明 accountBrowse/useAccount
 * 时不得静默跳过绑定（否则后续操作可能落在插件的默认账号上）。
 * 打开与绑定均在调用方给定的有界时间内完成；超时后不再发起后续操作。
 * directOptions 携带服务器确认的当前 rootRef/namePath/authGeneration，
 * 客户端字段不参与；spool 父目录按会话坐标无碰撞隔离。该会话不创建
 * Agent 命令，也不要求任何节点在线。
 */
export async function openDirectStorageSession(db, serverConfig, account, authGeneration, { waitMs = DIRECT_BROWSE_WAIT_MS, timeoutCode = 'DIRECT_SESSION_TIMEOUT' } = {}) {
  const { credential, credentialVersion } = credentialForAccount(db, account.id)
  const configSnapshot = { ...accountConfig(account), authGeneration }
  const scopeDir = directSessionScopeDir(serverConfig, account, {
    authGeneration, credentialVersion, namePath: configSnapshot.namePath,
  })
  const provider = await withDirectTimeout(openDirectProvider(account.provider, {
    credential,
    spoolDir: path.join(scopeDir, 'spool'),
    directOptions: {
      ...readDirectPluginOptions(account.provider, process.env),
      rootRef: account.root,
      namePath: configSnapshot.namePath,
      authGeneration,
    },
  }), waitMs, timeoutCode, '云盘插件会话打开超时；请稍后重试')
  if (!supportsProviderCapability(provider, 'accountBrowse', 'useAccount')) {
    throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', '当前存储插件不支持账号绑定直读会话')
  }
  const input = {
    accountId: account.id, credential, credentialVersion,
    rootRef: account.root, namePath: configSnapshot.namePath,
    authGeneration, config: configSnapshot,
  }
  await withDirectTimeout(provider.useAccount(input), waitMs, timeoutCode, '云盘插件账号绑定超时；请稍后重试')
  return { provider, input, scopeDir }
}

function safeBrowseName(value) {
  if (typeof value !== 'string' || !value || value.length > 255 || value === '.' || value === '..'
    || value.includes('/') || value.includes('\\') || /[\u0000-\u001f\u007f]/.test(value)) {
    return null
  }
  return value
}

function safeBrowseEntryPath(value, browsePath, name) {
  // 条目路径必须是当前固定根内所浏览目录的直接子项：与 name 拼接一致、
  // 不含遍历或绝对路径，未知形态一律拒绝而不是截断放行。
  if (typeof value !== 'string' || !value || value.length > 1024
    || value.includes('\\') || value.includes('\0') || /[\u0000-\u001f\u007f]/.test(value)
    || path.posix.isAbsolute(value) || path.win32.isAbsolute(value)) {
    return null
  }
  const segments = value.split('/')
  if (segments.some(segment => !segment || segment === '.' || segment === '..')
    || path.posix.normalize(value) !== value) {
    return null
  }
  const expected = browsePath ? `${browsePath}/${name}` : name
  if (value !== expected) return null
  return value
}

function safeBrowseCursor(value) {
  if (value === undefined || value === null || value === '') return null
  if (typeof value !== 'string' || value.length > 4096 || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new ApiError(502, 'BROWSE_INVALID', '云盘插件返回的游标不符合安全契约')
  }
  return value
}

/**
 * 请求侧游标校验：与回执侧 safeBrowseCursor 同一格式/长度约束，非法
 * 游标在打开会话之前拒绝（不触保险库、不触插件）。游标与账号/根/路径/
 * 授权代次的绑定语义仍由插件或控制面契约约束，本层不解析游标内容。
 */
function normalizeBrowseRequestCursor(value) {
  if (value === undefined || value === null || value === '') return null
  if (typeof value !== 'string' || value.length > 4096 || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new ApiError(400, 'CURSOR_INVALID', '浏览游标格式无效')
  }
  return value
}

/**
 * 直读目录条目白名单：沿用客户端与既有 STORAGE_BROWSE 回执的同一字段
 * 契约（name/type/path/sizeBytes/modifiedAt），插件返回的任何其他字段
 * （含上游凭据样字段）一律剥离；字段缺失或形态不安全时整页拒绝，
 * 不得截断放行或透传原始对象。
 */
function whitelistedEntries(rawEntries, browsePath) {
  if (!Array.isArray(rawEntries)) {
    throw new ApiError(502, 'BROWSE_INVALID', '云盘插件返回的目录条目不是数组')
  }
  return rawEntries.map(entry => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new ApiError(502, 'BROWSE_INVALID', '云盘插件返回的目录条目无效')
    }
    const name = safeBrowseName(entry.name)
    if (name === null) throw new ApiError(502, 'BROWSE_INVALID', '云盘插件返回的目录名不安全')
    const entryPath = safeBrowseEntryPath(entry.path, browsePath, name)
    if (entryPath === null) {
      throw new ApiError(502, 'BROWSE_INVALID', '云盘插件返回的条目路径不在当前目录内')
    }
    if (!['file', 'directory', 'symlink', 'other'].includes(entry.type)) {
      throw new ApiError(502, 'BROWSE_INVALID', '云盘插件返回的条目类型无效')
    }
    let sizeBytes = null
    if (entry.sizeBytes !== undefined && entry.sizeBytes !== null) {
      if (!Number.isSafeInteger(entry.sizeBytes) || entry.sizeBytes < 0) {
        throw new ApiError(502, 'BROWSE_INVALID', '云盘插件返回的条目大小无效')
      }
      sizeBytes = entry.sizeBytes
    }
    let modifiedAt = null
    if (entry.modifiedAt !== undefined && entry.modifiedAt !== null) {
      if (typeof entry.modifiedAt !== 'string' || entry.modifiedAt.length > 100) {
        throw new ApiError(502, 'BROWSE_INVALID', '云盘插件返回的条目时间无效')
      }
      modifiedAt = entry.modifiedAt
    }
    return { name, type: entry.type, path: entryPath, sizeBytes, modifiedAt }
  })
}

/**
 * 云盘目录是控制面只读操作，不创建 Agent 命令，也不等待节点在线或空闲。
 * 打开会话与读取目录均在有界时间内完成，超时后不再发起后续操作；
 * 返回条目经白名单提取，路径必须是所浏览目录的直接子项；成功与失败
 * 分支都先复核账号上下文（吊销/停用/换根/换代次/换凭据/转移归属），
 * 插件错误经共享安全映射（授权失效统一 409 PROVIDER_AUTH_REQUIRED）。
 */
export async function browseExternalStorageDirect(db, config, account, query, authGeneration, { waitMs = DIRECT_BROWSE_WAIT_MS } = {}) {
  const requestCursor = normalizeBrowseRequestCursor(query?.cursor)
  const expected = {
    authGeneration,
    credentialVersion: account.credential_version,
    status: account.status, root: account.root,
    provider: account.provider,
    ownerUserId: account.owner_user_id,
    organizationId: account.organization_id,
    namePath: accountConfig(account).namePath,
  }
  try {
    const { provider, input } = await openDirectStorageSession(db, config, account, authGeneration, {
      waitMs, timeoutCode: 'BROWSE_TIMEOUT',
    })
    const browsePath = query.path || ''
    const browseInput = { ...input, path: browsePath, cursor: requestCursor }
    let result
    if (typeof provider.browseDirectory === 'function') {
      result = await withDirectTimeout(provider.browseDirectory(browseInput), waitMs,
        'BROWSE_TIMEOUT', '云盘目录直读超时；请稍后重试')
    } else if (typeof provider.listDirectory === 'function') {
      result = await withDirectTimeout(provider.listDirectory({ path: browsePath, cursor: requestCursor }), waitMs,
        'BROWSE_TIMEOUT', '云盘目录直读超时；请稍后重试')
    } else {
      throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', '当前存储插件不支持控制面目录直读')
    }
    assertDirectAccountFresh(db, account, expected)
    if (!result || typeof result !== 'object' || Array.isArray(result)) {
      throw new ApiError(502, 'BROWSE_INVALID', '云盘插件目录结果无效')
    }
    if (typeof result.truncated !== 'boolean') {
      throw new ApiError(502, 'BROWSE_INVALID', '云盘插件目录结果缺少有效分页标志')
    }
    const entries = whitelistedEntries(result.entries || result.items || [], browsePath)
    return {
      browseId: randomUUID(),
      provider: account.provider,
      status: 'SUCCEEDED',
      entries,
      nextCursor: safeBrowseCursor(result.nextCursor),
      truncated: result.truncated,
      error: null,
    }
  } catch (error) {
    // 失败/超时分支同样先复核上下文，再用共享安全映射返回。
    assertDirectAccountFresh(db, account, expected)
    throw directPluginFailure(error, 'CLOUD_DIRECT_BROWSE_FAILED', '云盘目录直读失败')
  }
}
