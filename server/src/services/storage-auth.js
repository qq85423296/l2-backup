import { ApiError } from '../lib/errors.js'
import { scopedActiveAccount } from './user-resources.js'
import { requireAccountOwner, requireEnabledAccountProvider } from './storage-common.js'
import { createPluginDirectStorageAuthorization } from './direct-storage-auth.js'
import { isOfficialDirectProvider } from './provider-registry.js'

function ownedExternalAccount(db, auth, accountId) {
  const account = scopedActiveAccount(db, auth, accountId)
  requireEnabledAccountProvider(db, account)
  if (!isOfficialDirectProvider(account.provider)) {
    throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', '该存储类型需要支持授权协议的签名外部插件')
  }
  requireAccountOwner(account, auth)
  return account
}

export async function createStorageAuthorization(db, auth, accountId, requestId, options = {}) {
  const account = ownedExternalAccount(db, auth, accountId)
  return createPluginDirectStorageAuthorization(db, auth, account.id, requestId, {
    authId: options.authId,
    authority: options.authority,
  })
}

export function getStorageAuthorization(db, auth, accountId, authId) {
  ownedExternalAccount(db, auth, accountId)
  if (typeof authId !== 'string' || !authId) throw new ApiError(400, 'AUTH_ID_REQUIRED', '必须指定 authId')
  const row = db.prepare('SELECT * FROM storage_auth_requests WHERE id=? AND account_id=?').get(authId, accountId)
  if (!row) throw new ApiError(404, 'AUTH_NOT_FOUND', '授权请求不存在')
  return { authorization: {
    authId: row.id,
    status: row.status,
    ...(row.auth_page_url ? { authPageUrl: row.auth_page_url } : {}),
    ...(row.qr_image_data_uri ? { qrImageDataUri: row.qr_image_data_uri } : {}),
    ...(row.root_ref ? { rootRef: row.root_ref, namePath: row.name_path } : {}),
    ...(row.error_json ? { error: JSON.parse(row.error_json) } : {}),
  } }
}

export function updateStorageAuthorizationForAck() {
  throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', '旧专用云盘授权 ACK 已移除；请使用签名外部插件授权协议')
}
