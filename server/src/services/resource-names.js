import { ApiError } from '../lib/errors.js'

const TABLES = new Set(['nodes', 'storage_accounts', 'backup_tasks'])

export function packageName(value, label) {
  const normalized = typeof value === 'string' ? value.trim().normalize('NFC') : ''
  if (!normalized || normalized.length > 120 || normalized === '.' || normalized === '..'
    || /[/\\\u0000-\u001f\u007f-\u009f]/.test(normalized)) {
    throw new ApiError(400, 'RESOURCE_NAME_INVALID', `${label}必须是 1–120 位安全名称，不能包含斜杠或控制字符`)
  }
  return normalized
}

export function assertUniquePackageName(db, { table, organizationId, name, excludeId = null }) {
  if (!TABLES.has(table)) throw new Error('unsupported resource table')
  const row = db.prepare(`SELECT id FROM ${table} WHERE organization_id=? AND deleted_at IS NULL AND name=? LIMIT 1`)
    .get(organizationId, name)
  if (row && row.id !== excludeId) throw new ApiError(409, 'RESOURCE_NAME_CONFLICT', '同一组织内节点、存储空间和任务名称必须唯一')
}
