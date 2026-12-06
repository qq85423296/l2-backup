import { ApiError } from '../lib/errors.js'
import { scopedVersion } from '../policy.js'
import { requirePermission } from './access-control.js'

export function getBackupSetManifest(db, auth, versionId) {
  const version = scopedVersion(db, auth, versionId)
  requirePermission(db, auth, 'version.read', { nodeId: version.node_id })
  requirePermission(db, auth, 'version.read', { accountId: version.target_account_id })
  let manifest
  try { manifest = JSON.parse(version.manifest_json || '[]') } catch { throw new ApiError(409, 'MANIFEST_INVALID', '版本清单无法解析') }
  if (!Array.isArray(manifest) || manifest.length > 100000) throw new ApiError(409, 'MANIFEST_INVALID', '版本清单格式无效')
  const entries = manifest.map(entry => {
    if (!entry || typeof entry.path !== 'string' || !['file', 'directory'].includes(entry.type)) {
      throw new ApiError(409, 'MANIFEST_INVALID', '版本清单包含无效条目')
    }
    return {
      path: entry.path,
      type: entry.type,
      sizeBytes: entry.type === 'file' ? Number(entry.size || 0) : null,
      sha256: entry.type === 'file' ? String(entry.plaintextDigest || '') : null,
      mode: entry.mode ?? null,
      mtimeMs: entry.mtimeMs ?? null,
    }
  })
  return {
    versionId: version.id,
    taskId: version.task_id,
    targetAccountId: version.target_account_id,
    provider: version.provider,
    accountSnapshot: JSON.parse(version.account_snapshot_json || '{}'),
    createdAt: version.created_at,
    manifestDigest: version.manifest_digest,
    truncated: Boolean(version.manifest_truncated),
    complete: !version.manifest_truncated,
    entries,
  }
}
