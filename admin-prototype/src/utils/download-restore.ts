import type { BackupVersion } from '../stores/workspace'

export interface CloudObjectRef {
  objectId: string
}

export interface DownloadRestorePayload {
  mode: 'download'
  targetNodeId: string
  targetPath?: string
  files?: CloudObjectRef[]
}

/**
 * 构造“只下载批次文件”的恢复请求载荷（方案 §3.5）。
 * files 严格使用云端对象白名单 [{objectId}]；未选择对象 = 整批（缺省 files，
 * 由服务端按批次 descriptor / ZIP 对象展开，绝不携带包内源文件路径）。
 */
export function buildDownloadPayload(
  batchId: string,
  targetNodeId: string,
  options: { objectIds?: string[]; targetPath?: string } = {},
): DownloadRestorePayload {
  const payload: DownloadRestorePayload = { mode: 'download', targetNodeId }
  const targetPath = options.targetPath?.trim()
  if (targetPath) payload.targetPath = targetPath
  if (options.objectIds?.length) payload.files = options.objectIds.map(objectId => ({ objectId }))
  return payload
}

/** 下载还原请求地址。 */
export function downloadRestorePath(batchId: string): string {
  return `/api/v1/backup-sets/${encodeURIComponent(batchId)}/restore-jobs`
}

/**
 * 批次的云端备份对象白名单（objects：id/name/path 必含）。
 * - ZIP/加密包：objects 为整包一项且 objectsComplete=true。
 * - 旧多对象：objects 为各云端对象；objectsComplete=false 表示中心缺对象快照。
 * 绝不把 manifest（包内源文件列表）当作云端对象。
 */
export function batchObjectList(version: BackupVersion): NonNullable<BackupVersion['objects']> {
  if (Array.isArray(version.objects) && version.objects.length) return version.objects
  if (Array.isArray(version.objectPaths) && version.objectPaths.length) {
    return version.objectPaths.map(path => ({ id: path, name: path.split('/').pop() || path, path }))
  }
  const packageFileName = version.packagePath?.split('/').pop() || version.id
  return [{ id: version.id, name: packageFileName, path: version.packagePath || version.id }]
}

/** objectsComplete=false：中心无法枚举安全对象白名单，只允许整批下载。 */
export function batchNeedsWholeBatch(version: BackupVersion): boolean {
  return version.objectsComplete === false && !version.objects?.length
}

/** 节点未上报可写下载根目录时的具体缺失说明。 */
export function downloadRootMissingReason(nodeName: string): string {
  return `节点 ${nodeName} 尚未上报可写的备份下载目录；请先在其本机配置下载根目录（备份源扫描范围以外），等待节点上报后重试。`
}
