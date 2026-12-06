import { FIXED_BACKUP_DIRECTORY, LEGACY_FIXED_BACKUP_DIRECTORY } from './provider-registry.js'
import { packageName } from './resource-names.js'

export const PACKAGE_TIMESTAMP_PLACEHOLDER = '<时间戳>.zip'
const PACKAGE_TIMESTAMP = /(\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}\.\d{3}Z)$/

/** Return only validated, UI-safe immutable naming metadata. */
export function validPackageNaming(snapshot) {
  const naming = snapshot?.packageNaming
  if (!naming || typeof naming !== 'object' || Array.isArray(naming)) return null
  if (naming.encrypted !== undefined && typeof naming.encrypted !== 'boolean') return null
  if (naming.encryptionLegacy !== undefined && naming.encryptionLegacy !== true) return null
  try {
    const result = {
      nodeName: packageName(naming.nodeName, '历史节点名称'),
      accountName: packageName(naming.accountName, '历史存储空间名称'),
      taskName: packageName(naming.taskName, '历史任务名称'),
      ...(typeof naming.encrypted === 'boolean' ? { encrypted: naming.encrypted } : {}),
      ...(naming.encryptionLegacy === true ? { encryptionLegacy: true } : {}),
    }
    return result.nodeName === naming.nodeName && result.accountName === naming.accountName && result.taskName === naming.taskName
      ? result : null
  } catch { return null }
}

function packageFileName(row) {
  const runId = row.run_id || row.id
  const trailing = PACKAGE_TIMESTAMP.exec(runId || '')?.[1]
  if (trailing) {
    const iso = trailing.replace(/T(\d{2})-(\d{2})-(\d{2})/, 'T$1:$2:$3')
    const parsed = new Date(iso)
    if (Number.isFinite(parsed.getTime()) && parsed.toISOString().replaceAll(':', '-') === trailing) return `${trailing}.zip`
    return null
  }
  if (Number.isFinite(Date.parse(row.created_at))) {
    return `${new Date(row.created_at).toISOString().replaceAll(':', '-')}.zip`
  }
  return null
}

export function historicalPackageTarget(row, snapshot) {
  const packageNaming = validPackageNaming(snapshot)
  const fileName = packageNaming ? packageFileName(row) : null
  // Missing historical roots predate the L2 default and must not be reinterpreted.
  const backupDirectory = snapshot.namePath || LEGACY_FIXED_BACKUP_DIRECTORY
  const fixedRootKnown = [FIXED_BACKUP_DIRECTORY, LEGACY_FIXED_BACKUP_DIRECTORY].includes(backupDirectory)
  const path = fileName && fixedRootKnown
    ? `${backupDirectory}/${packageNaming.nodeName}/${packageNaming.accountName}/${packageNaming.taskName}/${fileName}`
    : null
  return {
    target: path,
    packagePath: path,
    packageNaming,
    targetStatus: path ? 'exact' : 'unknown',
    ...(path ? {} : { targetUnknownReason: '历史记录缺少完整不可变命名快照或时间戳，不能推断精确 ZIP 路径' }),
  }
}

export function templatePackageTarget(naming, backupDirectory = FIXED_BACKUP_DIRECTORY) {
  const packageNaming = validPackageNaming({ packageNaming: naming })
  const path = packageNaming
    ? `${backupDirectory}/${packageNaming.nodeName}/${packageNaming.accountName}/${packageNaming.taskName}/${PACKAGE_TIMESTAMP_PLACEHOLDER}`
    : null
  return {
    target: path,
    packagePath: path,
    packageNaming,
    packageTimestampPlaceholder: PACKAGE_TIMESTAMP_PLACEHOLDER,
    targetStatus: path ? 'template' : 'unknown',
    ...(path ? {} : { targetUnknownReason: '任务缺少有效 packageNaming，不能生成 ZIP 路径模板' }),
  }
}

/**
 * Encryption is read only from the durable run/set snapshot. Pre-v15 snapshots
 * have no boolean and must remain explicitly legacy rather than being inferred
 * from the task's current settings.
 */
export function snapshotEncryptionDto(snapshot) {
  const taskSnapshot = snapshot?.taskSnapshot && typeof snapshot.taskSnapshot === 'object' ? snapshot.taskSnapshot : null
  const naming = snapshot?.packageNaming && typeof snapshot.packageNaming === 'object' ? snapshot.packageNaming : null
  const candidates = [taskSnapshot?.encrypted, naming?.encrypted, snapshot?.encrypted].filter(value => value !== undefined)
  const encrypted = candidates.length && candidates.every(value => typeof value === 'boolean' && value === candidates[0])
    ? candidates[0] : null
  const legacy = taskSnapshot?.encryptionLegacy === true || naming?.encryptionLegacy === true || snapshot?.encryptionLegacy === true
  return {
    encrypted,
    ...(legacy || encrypted === null ? { encryptionLegacy: true } : {}),
  }
}
