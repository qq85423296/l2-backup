import { randomUUID } from 'node:crypto'
import path from 'node:path'
import { createDirectAuthorization as createRegisteredDirectAuthorization, hasDirectAuthorization } from '../../../agent/src/plugins/registry.js'
import { renderQrImageDataUri } from '../../../agent/src/qr-image.js'
import { ApiError } from '../lib/errors.js'
import { transaction } from '../db.js'
import { audit } from '../policy.js'
import { requirePermission } from './access-control.js'
import { scopedActiveAccount } from './user-resources.js'
import {
  accountAuthGeneration, accountConfig, FIXED_BACKUP_DIRECTORY, requireAccountOwner,
  requireEnabledAccountProvider, safeOperationError,
} from './storage-common.js'
import { isOfficialDirectProvider } from './provider-registry.js'
import { importGenericAccountCredential } from './storage-vault.js'

const pluginSessions = new Map()
const pluginPollsInFlight = new Map()
let pluginAuth = {
  createAuthorization: createRegisteredDirectAuthorization,
  fetchImpl: undefined,
  now: Date.now,
  production: false,
}

export function configurePluginDirectAuth(options = {}) { pluginAuth = { ...pluginAuth, ...options } }
export function configureDirectCloudAuth() { /* Legacy private protocols are not present in open core. */ }
export function resetDirectCloudAuthSessions() { pluginSessions.clear() }
export async function createDirectStorageAuthorization() {
  throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', '旧专用云盘授权已移除；请使用签名外部插件')
}

function requireAuthorizationProvider(db, account) {
  requireEnabledAccountProvider(db, account)
  if (!isOfficialDirectProvider(account.provider) || !hasDirectAuthorization(account.provider)) {
    throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', '该存储账号需要支持直接授权的签名外部插件')
  }
}
function iso(milliseconds) { return new Date(milliseconds).toISOString() }
function validatedAuthPageUrl(value) {
  if (typeof value !== 'string' || !value || value.length > 4096 || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new ApiError(409, 'AUTH_URL_INVALID', '授权页 URL 无效')
  }
  let parsed
  try { parsed = new URL(value) } catch { throw new ApiError(409, 'AUTH_URL_INVALID', '授权页 URL 无效') }
  if (parsed.protocol !== 'https:' || !parsed.hostname || parsed.username || parsed.password || /\s/.test(parsed.hostname)) {
    throw new ApiError(409, 'AUTH_URL_INVALID', '授权页必须是无 userinfo 的合法 HTTPS URL')
  }
  return parsed.toString()
}
function validatedQrImageDataUri(value) {
  if (value === undefined || value === null || value === '') return null
  if (typeof value !== 'string' || value.length > 350000) throw new ApiError(409, 'AUTH_QR_INVALID', '二维码数据无效')
  const match = /^data:image\/png;base64,([A-Za-z0-9+/]+={0,2})$/.exec(value)
  if (!match || match[1].length % 4 !== 0) throw new ApiError(409, 'AUTH_QR_INVALID', '二维码必须是 PNG 图片')
  const bytes = Buffer.from(match[1], 'base64')
  if (bytes.length < 100 || bytes.length > 256 * 1024 || bytes.subarray(0, 8).toString('hex') !== '89504e470d0a0a') {
    throw new ApiError(409, 'AUTH_QR_INVALID', '二维码 PNG 内容无效')
  }
  return value
}
function authorizationDto(row, nowMilliseconds = pluginClockMs()) {
  const expired = Date.parse(row.expires_at) <= nowMilliseconds
  return { authorization: {
    authId: row.id,
    status: row.status,
    ...(row.status === 'AUTH_REQUIRED' && row.auth_page_url && !expired ? { authPageUrl: row.auth_page_url } : {}),
    ...(row.status === 'AUTH_REQUIRED' && row.qr_image_data_uri && !expired ? { qrImageDataUri: row.qr_image_data_uri } : {}),
    ...(row.status === 'SUCCEEDED' ? { rootRef: row.root_ref, namePath: row.name_path } : {}),
    ...(row.error_json ? { error: JSON.parse(row.error_json) }
      : expired && row.status === 'AUTH_REQUIRED' ? { error: { code: 'AUTH_EXPIRED', message: '授权请求已过期，请重新发起' } } : {}),
  } }
}
function latestOwnedAccount(db, auth, accountId) {
  const account = scopedActiveAccount(db, auth, accountId)
  requireAuthorizationProvider(db, account)
  requireAccountOwner(account, auth)
  requirePermission(db, auth, 'storage.bind', { accountId: account.id })
  return account
}
function requireCurrentPendingAuthorization(account, authId) {
  const config = accountConfig(account)
  if (account.status !== 'pending-authorization' || config.currentAuthId !== authId) {
    throw new ApiError(409, 'DIRECT_AUTH_STALE', '授权请求已被后续授权取代，拒绝覆盖新凭据')
  }
  return config
}
function directRow(db, auth, account, authId) {
  const row = db.prepare('SELECT * FROM storage_auth_requests WHERE id=? AND account_id=? AND organization_id=? AND requester_user_id=?')
    .get(authId, account.id, account.organization_id, auth.user.id)
  if (!row) throw new ApiError(404, 'AUTH_NOT_FOUND', '授权请求不存在或不属于当前账号所有者')
  if (row.node_id !== null || row.command_id !== null) throw new ApiError(409, 'AUTH_MODE_MISMATCH', '该请求不是直接授权会话')
  return row
}
function currentDirectRow(db, authId) {
  const row = db.prepare('SELECT * FROM storage_auth_requests WHERE id=?').get(authId)
  if (!row || row.node_id !== null || row.command_id !== null) throw new ApiError(409, 'AUTH_MODE_MISMATCH', '授权会话已变化，请重新发起')
  return row
}
function sanitizedError(error, fallbackCode, secrets = [], fallbackMessage = '外部插件授权失败') {
  const safe = safeOperationError(error, fallbackCode)
  let code = safe.code
  let message = safe.message || fallbackMessage
  for (const secret of secrets) {
    if (typeof secret !== 'string' || secret.length < 4) continue
    if (code.includes(secret)) code = fallbackCode
    message = message.replaceAll(secret, '[REDACTED]')
    const encoded = encodeURIComponent(secret)
    if (encoded !== secret) message = message.replaceAll(encoded, '[REDACTED]')
  }
  return { code, message: message.slice(0, 1000) }
}

function pluginBackupNamePath(config) {
  const configured = config.namePath
  // Legacy official-direct rows used '/' before the dedicated root existed.
  if (configured === undefined || configured === null || configured === '' || configured === '/') {
    return FIXED_BACKUP_DIRECTORY
  }
  if (typeof configured !== 'string' || configured.length > 1024 || configured.includes('\\')
    || /[\u0000-\u001f\u007f]/.test(configured) || !path.posix.isAbsolute(configured)
    || path.posix.normalize(configured) !== configured) {
    throw new ApiError(409, 'ACCOUNT_CONFIG_INVALID', '云盘备份根目录 namePath 无效')
  }
  return configured
}

function pluginClockMs() {
  const value = typeof pluginAuth.now === 'function' ? pluginAuth.now() : Date.now()
  const milliseconds = value instanceof Date ? value.getTime() : Number(value)
  if (!Number.isFinite(milliseconds)) throw new ApiError(500, 'DIRECT_AUTH_CLOCK_INVALID', '直接授权时钟无效')
  return milliseconds
}

function ownedPluginAccount(db, auth, accountId) {
  const account = scopedActiveAccount(db, auth, accountId)
  requireAuthorizationProvider(db, account)
  if (!isOfficialDirectProvider(account.provider)) {
    throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', '该存储类型不支持官方直接授权')
  }
  requireAccountOwner(account, auth)
  requirePermission(db, auth, 'storage.bind', { accountId: account.id })
  return account
}

function normalizedPluginSession(value) {
  const stringSession = typeof value === 'string' && value.length > 0 && value.length <= 65_536
    && !/[\u0000-\u001f\u007f]/.test(value)
  const objectSession = value && typeof value === 'object' && !Array.isArray(value)
    && [Object.prototype, null].includes(Object.getPrototypeOf(value)) && Object.keys(value).length > 0
  if (!stringSession && !objectSession) throw new ApiError(409, 'AUTH_SESSION_INVALID', '官方授权会话必须是非空字符串或普通对象')
  let encoded
  try { encoded = JSON.stringify(value) } catch {
    throw new ApiError(409, 'AUTH_SESSION_INVALID', '官方授权会话不是可序列化的 JSON 状态')
  }
  if (encoded === undefined || Buffer.byteLength(encoded) > 1024 * 1024) {
    throw new ApiError(409, 'AUTH_SESSION_INVALID', '官方授权会话缺失或过大')
  }
  return JSON.parse(encoded)
}

function secretStrings(value, result = [], depth = 0) {
  if (depth > 12 || result.length >= 500) return result
  if (typeof value === 'string') {
    if (value.length >= 4) result.push(value)
    return result
  }
  if (!value || typeof value !== 'object') return result
  for (const child of Object.values(value)) secretStrings(child, result, depth + 1)
  return result
}

function pluginError(error, fallbackCode, secrets = []) {
  return sanitizedError(error, fallbackCode, secrets, '云盘官方授权失败，请重新发起授权')
}

function pluginBeginFailure(error, secrets = []) {
  const safe = pluginError(error, 'DIRECT_AUTH_BEGIN_FAILED', secrets)
  const capability = safe.code === 'CAPABILITY_UNAVAILABLE'
  const status = capability ? 501
    : Number.isInteger(error?.httpStatus) && error.httpStatus >= 400 && error.httpStatus <= 599 ? error.httpStatus : 502
  return new ApiError(status, safe.code, safe.message || '该云盘尚未提供官方直接授权能力')
}

async function preparePluginSession(provider, { authority } = {}) {
  let authorization
  try {
    authorization = await pluginAuth.createAuthorization(provider, {
      fetchImpl: pluginAuth.fetchImpl,
      now: pluginAuth.now,
      ...(authority ? { authority } : {}),
    })
  } catch (error) {
    throw pluginBeginFailure(error)
  }
  if (!authorization || typeof authorization.begin !== 'function' || typeof authorization.poll !== 'function') {
    throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', '外部存储插件未提供直接授权能力')
  }
  let begun
  try { begun = await authorization.begin() } catch (error) { throw pluginBeginFailure(error) }
  const expiresAt = begun?.expiresAt instanceof Date ? begun.expiresAt.getTime() : Number(begun?.expiresAt)
  if (!Number.isFinite(expiresAt) || expiresAt <= pluginClockMs()) {
    throw new ApiError(409, 'AUTH_SESSION_INVALID', '外部插件授权会话缺少有效到期时间')
  }
  const session = normalizedPluginSession(begun?.session)
  const authPageUrl = begun?.authPageUrl === undefined || begun?.authPageUrl === null || begun?.authPageUrl === ''
    ? null : validatedAuthPageUrl(begun.authPageUrl)
  let qrImageDataUri = validatedQrImageDataUri(begun?.qrImageDataUri)
  if (!qrImageDataUri && authPageUrl) qrImageDataUri = validatedQrImageDataUri(await renderQrImageDataUri(authPageUrl))
  if (!authPageUrl && !qrImageDataUri) {
    throw new ApiError(409, 'AUTH_ENTRY_REQUIRED', '外部插件未返回二维码或授权页')
  }
  return { authorization, session, authPageUrl, qrImageDataUri, expiresAt, referenceSecrets: [] }
}

function failedPluginAuthorization(db, auth, account, requestId, authId, error, secrets = []) {
  pluginSessions.delete(authId)
  const safe = pluginError(error, 'DIRECT_AUTH_FAILED', secrets)
  const timestamp = iso(pluginClockMs())
  const updated = db.prepare(`UPDATE storage_auth_requests SET status='FAILED',auth_page_url=NULL,qr_image_data_uri=NULL,
    error_json=?,finished_at=?,updated_at=? WHERE id=? AND node_id IS NULL AND command_id IS NULL AND status<>'SUCCEEDED'`)
    .run(JSON.stringify(safe), timestamp, timestamp, authId)
  if (updated.changes === 1) {
    audit(db, auth, '云盘官方直接授权', account.id, requestId, '失败', {
      authId, direct: true, official: true, provider: account.provider, code: safe.code,
    })
  }
  return authorizationDto(currentDirectRow(db, authId), pluginClockMs())
}

async function newPluginAuthorization(db, auth, account, requestId, { authority } = {}) {
  let prepared
  try { prepared = await preparePluginSession(account.provider, { authority }) } catch (error) {
    if (error instanceof ApiError) throw error
    throw pluginBeginFailure(error)
  }
  const authId = randomUUID()
  const timestamp = iso(pluginClockMs())
  const expiresAt = iso(prepared.expiresAt)
  transaction(db, () => {
    const latestAccount = latestOwnedAccount(db, auth, account.id)
    const config = accountConfig(latestAccount)
    db.prepare(`INSERT INTO storage_auth_requests(
      id,organization_id,account_id,node_id,command_id,requester_user_id,status,auth_page_url,qr_image_data_uri,
      expires_at,created_at,updated_at
    ) VALUES(?,?,?,NULL,NULL,?,'AUTH_REQUIRED',?,?,?,?,?)`)
      .run(authId, latestAccount.organization_id, latestAccount.id, auth.user.id, prepared.authPageUrl,
        prepared.qrImageDataUri, expiresAt, timestamp, timestamp)
    const nextConfig = { ...config, currentAuthId: authId, namePath: pluginBackupNamePath(config) }
    db.prepare("UPDATE storage_accounts SET status='pending-authorization',config_json=?,updated_at=? WHERE id=?")
      .run(JSON.stringify(nextConfig), timestamp, account.id)
    audit(db, auth, '请求云盘官方直接授权', account.id, requestId, '已受理', {
      authId, direct: true, official: true, provider: account.provider,
    })
  })
  pluginSessions.set(authId, {
    provider: account.provider,
    authorization: prepared.authorization,
    session: prepared.session,
    expiresAt: prepared.expiresAt,
    referenceSecrets: prepared.referenceSecrets,
  })
  return authorizationDto(currentDirectRow(db, authId), pluginClockMs())
}

async function pollPluginAuthorizationExclusive(db, auth, account, requestId, authId) {
  const initialRow = directRow(db, auth, account, authId)
  if (['SUCCEEDED', 'FAILED', 'UNKNOWN'].includes(initialRow.status)) {
    return authorizationDto(initialRow, pluginClockMs())
  }
  const nowMilliseconds = pluginClockMs()
  const current = pluginSessions.get(authId)
  if (Date.parse(initialRow.expires_at) <= nowMilliseconds || (current && current.expiresAt <= nowMilliseconds)) {
    return failedPluginAuthorization(db, auth, account, requestId, authId,
      new ApiError(409, 'AUTH_EXPIRED', '官方授权请求已过期，请重新发起'))
  }
  if (!current) {
    return failedPluginAuthorization(db, auth, account, requestId, authId,
      new ApiError(409, 'AUTH_SESSION_INVALID', '官方授权会话已失效，请重新发起'))
  }
  if (current.provider !== account.provider || typeof current.authorization?.poll !== 'function') {
    return failedPluginAuthorization(db, auth, account, requestId, authId,
      new ApiError(409, 'AUTH_SESSION_INVALID', '官方授权会话已失效，请重新发起'))
  }

  let credential
  try {
    const result = await current.authorization.poll(current.session)
    if (!result || !['AUTH_REQUIRED', 'SUCCEEDED', 'EXPIRED'].includes(result.status)) {
      throw new ApiError(409, 'PROVIDER_PROTOCOL_ERROR', '云盘官方授权轮询返回了未知状态')
    }
    const nextSession = normalizedPluginSession(result.session)
    if (result.status !== 'SUCCEEDED' && result.credential !== undefined) {
      throw new ApiError(409, 'PROVIDER_PROTOCOL_ERROR', '云盘官方授权在非成功状态返回了凭据')
    }
    if (result.status === 'EXPIRED') {
      return failedPluginAuthorization(db, auth, account, requestId, authId,
        new ApiError(409, 'AUTH_EXPIRED', '官方授权请求已过期，请重新发起'), [...secretStrings(nextSession), ...(current.referenceSecrets || [])])
    }
    if (result.status === 'AUTH_REQUIRED') {
      current.session = nextSession
      const timestamp = iso(pluginClockMs())
      transaction(db, () => {
        const latestAccount = latestOwnedAccount(db, auth, account.id)
        requireCurrentPendingAuthorization(latestAccount, authId)
        const row = currentDirectRow(db, authId)
        if (!['AUTH_REQUIRED', 'FAILED'].includes(row.status)) throw new ApiError(409, 'DIRECT_AUTH_STALE', '授权请求状态已变化，请重新发起')
        db.prepare("UPDATE storage_auth_requests SET status='AUTH_REQUIRED',error_json=NULL,finished_at=NULL,updated_at=? WHERE id=?")
          .run(timestamp, authId)
      })
      return authorizationDto(currentDirectRow(db, authId), pluginClockMs())
    }

    credential = result.credential
    if (!credential) throw new ApiError(409, 'CREDENTIAL_INVALID', '云盘官方授权成功结果缺少凭据')
    current.session = nextSession
    const finishedAt = iso(pluginClockMs())
    const committed = transaction(db, () => {
      const latestAccount = latestOwnedAccount(db, auth, account.id)
      const latestRow = directRow(db, auth, latestAccount, authId)
      if (latestRow.status === 'SUCCEEDED') return { row: latestRow }
      if (latestAccount.status !== 'pending-authorization') {
        throw new ApiError(409, 'DIRECT_AUTH_STALE', '存储账号授权状态已变化，拒绝覆盖其他授权结果')
      }
      const latestConfig = accountConfig(latestAccount)
      if (latestConfig.currentAuthId !== authId) {
        throw new ApiError(409, 'DIRECT_AUTH_STALE', '授权请求已被后续授权取代，拒绝覆盖新凭据')
      }
      const namePath = pluginBackupNamePath(latestConfig)
      const nextGeneration = accountAuthGeneration(latestAccount) + 1
      if (!Number.isSafeInteger(nextGeneration) || nextGeneration < 1) {
        throw new ApiError(409, 'AUTH_GENERATION_EXHAUSTED', '授权代次不可继续递增')
      }
      const claimed = db.prepare(`UPDATE storage_auth_requests SET status='SUCCEEDED',auth_page_url=NULL,qr_image_data_uri=NULL,
        root_ref=?,name_path=?,error_json=NULL,finished_at=?,updated_at=?
        WHERE id=? AND node_id IS NULL AND command_id IS NULL AND status<>'SUCCEEDED'`)
        .run(namePath, namePath, finishedAt, finishedAt, authId)
      if (claimed.changes !== 1) {
        const row = currentDirectRow(db, authId)
        if (row.status === 'SUCCEEDED') return { row }
        throw new ApiError(409, 'DIRECT_AUTH_STALE', '授权请求状态已变化，请重新发起')
      }
      const imported = importGenericAccountCredential(db, account.id, credential, {
        baseCredentialVersion: latestAccount.credential_version,
      })
      const nextConfig = {
        ...latestConfig, profile: 'default', dedicatedRootRef: namePath, namePath,
        authGeneration: nextGeneration, currentAuthId: authId,
      }
      const updatedAccount = db.prepare(`UPDATE storage_accounts SET root=?,status='active',config_json=?,updated_at=?
        WHERE id=? AND credential_version=?`)
        .run(namePath, JSON.stringify(nextConfig), finishedAt, account.id, imported.credentialVersion)
      if (updatedAccount.changes !== 1) {
        throw new ApiError(409, 'CREDENTIAL_VERSION_CONFLICT', '凭据版本已变化，拒绝覆盖较新的凭据')
      }
      audit(db, auth, '云盘官方直接授权', account.id, requestId, '成功', {
        authId, direct: true, official: true, provider: account.provider,
      })
      return { row: currentDirectRow(db, authId) }
    })
    pluginSessions.delete(authId)
    return authorizationDto(committed.row, pluginClockMs())
  } catch (error) {
    return failedPluginAuthorization(db, auth, account, requestId, authId, error,
      [...secretStrings(credential), ...secretStrings(current.session), ...(current.referenceSecrets || [])])
  }
}

async function pollPluginAuthorization(db, auth, account, requestId, authId) {
  const row = directRow(db, auth, account, authId)
  if (['SUCCEEDED', 'FAILED', 'UNKNOWN'].includes(row.status)) return authorizationDto(row, pluginClockMs())
  const existing = pluginPollsInFlight.get(authId)
  if (existing) return existing
  const operation = pollPluginAuthorizationExclusive(db, auth, account, requestId, authId)
  pluginPollsInFlight.set(authId, operation)
  try {
    return await operation
  } finally {
    if (pluginPollsInFlight.get(authId) === operation) pluginPollsInFlight.delete(authId)
  }
}

export async function createPluginDirectStorageAuthorization(db, auth, accountId, requestId, { authId, authority } = {}) {
  const account = ownedPluginAccount(db, auth, accountId)
  if (authId !== undefined && (typeof authId !== 'string' || !authId)) {
    throw new ApiError(400, 'AUTH_ID_REQUIRED', 'authId 必须是非空字符串')
  }
  return authId
    ? pollPluginAuthorization(db, auth, account, requestId, authId)
    : newPluginAuthorization(db, auth, account, requestId, { authority })
}
