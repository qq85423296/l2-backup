import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { ApiError } from '../lib/errors.js'
import { decodeBackupKey } from '../lib/crypto.js'
import { nowIso } from '../db.js'

let vaultKey = null

export function configureStorageVault(keyText) {
  vaultKey = decodeBackupKey(keyText)
}

function key() {
  if (!vaultKey) throw new ApiError(500, 'STORAGE_VAULT_UNAVAILABLE', '存储凭据保险库未配置')
  return vaultKey
}

function invalidCredential(message) {
  return new ApiError(409, 'CREDENTIAL_INVALID', message)
}

function cloneCredentialJson(value, depth, counter) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw invalidCredential('插件凭据包含非有限数值')
    return value
  }
  if (typeof value !== 'object' || depth > 16 || ++counter.value > 20000) {
    throw invalidCredential('插件凭据过大或结构过深')
  }
  if (Array.isArray(value)) {
    if (Object.keys(value).length !== value.length) throw invalidCredential('插件凭据数组包含空位或额外属性')
    return value.map(item => cloneCredentialJson(item, depth + 1, counter))
  }
  const prototype = Object.getPrototypeOf(value)
  if (![Object.prototype, null].includes(prototype) || Object.getOwnPropertySymbols(value).length) {
    throw invalidCredential('插件凭据只能包含普通 JSON 数据')
  }
  const output = {}
  for (const key of Object.keys(value)) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key)
    if (['__proto__', 'prototype', 'constructor'].includes(key) || /[\u0000-\u001f\u007f]/.test(key)
      || !descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) {
      throw invalidCredential('插件凭据包含无效属性')
    }
    output[key] = cloneCredentialJson(descriptor.value, depth + 1, counter)
  }
  return output
}

/** Credentials are opaque plugin data; only JSON and resource limits apply. */
export function validateCredential(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length === 0) {
    throw invalidCredential('插件凭据必须是非空 JSON 对象')
  }
  const credential = cloneCredentialJson(value, 0, { value: 0 })
  if (Buffer.byteLength(JSON.stringify(credential), 'utf8') > 256 * 1024) {
    throw invalidCredential('插件凭据超过 256 KiB 上限')
  }
  return credential
}

export function validateGenericCredential(value) {
  return validateCredential(value)
}

function seal(accountId, credential) {
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key(), iv)
  cipher.setAAD(Buffer.from(accountId, 'utf8'))
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(credential), 'utf8'), cipher.final()])
  return `v1.${iv.toString('base64url')}.${cipher.getAuthTag().toString('base64url')}.${ciphertext.toString('base64url')}`
}

function canonicalBase64Url(value) {
  const bytes = Buffer.from(value, 'base64url')
  if (bytes.toString('base64url') !== value) throw new Error('non-canonical base64url')
  return bytes
}

function open(accountId, encoded) {
  try {
    const [version, ivText, tagText, ciphertextText] = String(encoded).split('.')
    if (version !== 'v1') throw new Error('version')
    const iv = canonicalBase64Url(ivText)
    const tag = canonicalBase64Url(tagText)
    const ciphertext = canonicalBase64Url(ciphertextText)
    const decipher = createDecipheriv('aes-256-gcm', key(), iv)
    decipher.setAAD(Buffer.from(accountId, 'utf8'))
    decipher.setAuthTag(tag)
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8')
    const parsed = JSON.parse(plaintext)
    return validateCredential(parsed)
  } catch (error) {
    if (error instanceof ApiError && error.code === 'STORAGE_VAULT_UNAVAILABLE') throw error
    throw new ApiError(409, 'CREDENTIAL_INVALID', '存储凭据密文无法解密或已损坏')
  }
}

function importCredential(db, accountId, value, { baseCredentialVersion, authGeneration } = {}) {
  const credential = validateCredential(value)
  const account = db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(accountId)
  if (!account || account.deleted_at) throw new ApiError(409, 'ACCOUNT_NOT_FOUND', '凭据对应存储账号不存在或已删除')
  if (!Number.isSafeInteger(baseCredentialVersion) || baseCredentialVersion < 0
    || account.credential_version !== baseCredentialVersion) {
    throw new ApiError(409, 'CREDENTIAL_VERSION_CONFLICT', '凭据版本已变化，拒绝覆盖较新的凭据')
  }
  if (authGeneration !== undefined) {
    let currentGeneration
    try { currentGeneration = JSON.parse(account.config_json || '{}').authGeneration ?? 0 } catch { currentGeneration = -1 }
    if (currentGeneration !== authGeneration) throw new ApiError(409, 'ACCOUNT_GENERATION_MISMATCH', '凭据授权代次不匹配')
  }
  const timestamp = nowIso()
  const ciphertext = seal(accountId, credential)
  const updated = db.prepare(`UPDATE storage_accounts SET credential_ciphertext=?,credential_updated_at=?,
    credential_version=credential_version+1,updated_at=? WHERE id=? AND credential_version=?`)
    .run(ciphertext, timestamp, timestamp, accountId, baseCredentialVersion)
  if (updated.changes !== 1) throw new ApiError(409, 'CREDENTIAL_VERSION_CONFLICT', '凭据版本已变化，拒绝覆盖较新的凭据')
  return { credentialVersion: baseCredentialVersion + 1, credentialUpdatedAt: timestamp }
}

export function importAccountCredential(db, accountId, value, options = {}) {
  return importCredential(db, accountId, value, options)
}

export function importGenericAccountCredential(db, accountId, value, options = {}) {
  return importCredential(db, accountId, value, options)
}

export function credentialForAccount(db, accountId) {
  const account = db.prepare('SELECT provider,credential_ciphertext,credential_version,deleted_at FROM storage_accounts WHERE id=?').get(accountId)
  if (!account || account.deleted_at || !account.credential_ciphertext) {
    throw new ApiError(409, 'ACCOUNT_CREDENTIAL_REQUIRED', '存储账号需要重新授权凭据')
  }
  return {
    credential: open(accountId, account.credential_ciphertext),
    credentialVersion: account.credential_version,
  }
}
