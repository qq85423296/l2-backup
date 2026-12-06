import path from 'node:path'
import { ApiError } from '../lib/errors.js'
import { nowIso, transaction } from '../db.js'
import { audit, requireAdmin } from '../policy.js'

export const DEFAULT_BACKUP_DIRECTORY = '/L2云备份'
const MAX_BACKUP_DIRECTORY_LENGTH = 1024
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f-\u009f]/

export function ensureOrganizationSettingsSchema(db) {
  // Expand-only: missing rows use the current default for future accounts/tasks;
  // existing account configuration and historical snapshots are never backfilled.
  db.exec(`CREATE TABLE IF NOT EXISTS organization_settings (
    organization_id TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    default_backup_directory TEXT NOT NULL,
    updated_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`)
}

export function validateDefaultBackupDirectory(value) {
  if (typeof value !== 'string' || !value || value.length > MAX_BACKUP_DIRECTORY_LENGTH
    || value === '/' || !path.posix.isAbsolute(value) || value.includes('\\')
    || CONTROL_CHARACTERS.test(value)) {
    throw new ApiError(400, 'BACKUP_DIRECTORY_INVALID', '默认备份目录必须是非根目录的安全 POSIX 绝对路径，且不能包含控制字符或反斜杠')
  }
  const segments = value.slice(1).split('/')
  if (segments.some(segment => !segment || segment === '.' || segment === '..')) {
    throw new ApiError(400, 'BACKUP_DIRECTORY_INVALID', '默认备份目录不能包含路径穿越、点路径段、重复斜杠或末尾斜杠')
  }
  return value
}

function settingsDto(row) {
  return {
    defaultBackupDirectory: row?.default_backup_directory || DEFAULT_BACKUP_DIRECTORY,
    updatedAt: row?.updated_at || null,
    updatedBy: row?.updated_by_user_id || null,
  }
}

export function getOrganizationSettings(db, organizationId) {
  ensureOrganizationSettingsSchema(db)
  const row = db.prepare('SELECT * FROM organization_settings WHERE organization_id=?').get(organizationId)
  if (!row) return { settings: settingsDto(null) }
  try {
    validateDefaultBackupDirectory(row.default_backup_directory)
  } catch {
    throw new ApiError(409, 'ORGANIZATION_SETTING_INVALID', '组织默认备份目录数据无效，请由管理员重新保存')
  }
  return { settings: settingsDto(row) }
}

export function defaultBackupDirectory(db, organizationId) {
  return getOrganizationSettings(db, organizationId).settings.defaultBackupDirectory
}

export function accountDefaultBackupDirectory(config) {
  const configured = config?.defaultBackupDirectory
    ?? (typeof config?.namePath === 'string' && config.namePath !== '/' ? config.namePath : undefined)
  if (configured === undefined) return DEFAULT_BACKUP_DIRECTORY
  try {
    return validateDefaultBackupDirectory(configured)
  } catch {
    throw new ApiError(409, 'ACCOUNT_CONFIG_INVALID', '存储账号创建时的默认备份目录无效')
  }
}

export function updateOrganizationSettings(db, auth, body, requestId) {
  requireAdmin(auth)
  if (!body || typeof body !== 'object' || Array.isArray(body)
    || Object.keys(body).length !== 1 || !Object.hasOwn(body, 'defaultBackupDirectory')) {
    throw new ApiError(400, 'ORGANIZATION_SETTINGS_INVALID', '请求体只能包含 defaultBackupDirectory')
  }
  const next = validateDefaultBackupDirectory(body.defaultBackupDirectory)
  ensureOrganizationSettingsSchema(db)
  return transaction(db, () => {
    const previous = getOrganizationSettings(db, auth.user.organizationId).settings.defaultBackupDirectory
    const timestamp = nowIso()
    db.prepare(`INSERT INTO organization_settings(
      organization_id,default_backup_directory,updated_by_user_id,created_at,updated_at
    ) VALUES(?,?,?,?,?) ON CONFLICT(organization_id) DO UPDATE SET
      default_backup_directory=excluded.default_backup_directory,
      updated_by_user_id=excluded.updated_by_user_id,
      updated_at=excluded.updated_at`)
      .run(auth.user.organizationId, next, auth.user.id, timestamp, timestamp)
    audit(db, auth, '更新组织默认备份目录', auth.user.organizationId, requestId, '成功', {
      before: { defaultBackupDirectory: previous },
      after: { defaultBackupDirectory: next },
      appliesTo: 'new-accounts-and-new-tasks-only',
    })
    return getOrganizationSettings(db, auth.user.organizationId)
  })
}
