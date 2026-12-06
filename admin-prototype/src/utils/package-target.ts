import type { PackageNaming, PackageTargetDto } from '../stores/workspace'

const FIXED_BACKUP_DIRECTORY = '/L2云备份'
const DEFAULT_PACKAGE_TIMESTAMP_PLACEHOLDER = '<时间戳>.zip'
const TRAILING_PACKAGE_TIMESTAMP = /(\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}\.\d{3}Z)$/

function nonEmpty(value: string | null | undefined): string | null {
  return typeof value === 'string' && value.trim() ? value : null
}

function validSegment(value: unknown): value is string {
  return typeof value === 'string' && Boolean(value)
    && value !== '.' && value !== '..'
    && !value.includes('/') && !value.includes('\\') && !value.includes('\0')
}

function validPackageNaming(value: PackageNaming | null | undefined): value is PackageNaming {
  return Boolean(value && validSegment(value.nodeName) && validSegment(value.accountName) && validSegment(value.taskName))
}

/** Join only the immutable naming snapshot supplied by the DTO, never current names or rootRef. */
export function joinImmutablePackagePath(packageNaming: PackageNaming | null | undefined, fileName: string | null | undefined): string | null {
  if (!validPackageNaming(packageNaming) || !validSegment(fileName)) return null
  return `${FIXED_BACKUP_DIRECTORY}/${packageNaming.nodeName}/${packageNaming.accountName}/${packageNaming.taskName}/${fileName}`
}

function resolvePackageTarget(dto: PackageTargetDto, fallbackFileName?: string): string | null {
  return nonEmpty(dto.target)
    ?? nonEmpty(dto.packagePath)
    ?? joinImmutablePackagePath(dto.packageNaming, fallbackFileName)
}

export function resolveTaskPackageTarget(task: PackageTargetDto): string | null {
  return resolvePackageTarget(task, nonEmpty(task.packageTimestampPlaceholder) ?? DEFAULT_PACKAGE_TIMESTAMP_PLACEHOLDER)
}

function packageFileName(item: PackageTargetDto & { id: string; startedAt?: string; createdAt?: string }): string | undefined {
  const trailing = TRAILING_PACKAGE_TIMESTAMP.exec(item.id)?.[1]
  if (trailing) {
    const iso = trailing.replace(/T(\d{2})-(\d{2})-(\d{2})/, 'T$1:$2:$3')
    return Number.isFinite(Date.parse(iso)) ? `${trailing}.zip` : undefined
  }
  const timestamp = item.createdAt ?? item.startedAt
  if (!timestamp) return undefined
  const parsed = new Date(timestamp)
  return Number.isFinite(parsed.getTime()) ? `${parsed.toISOString().replaceAll(':', '-')}.zip` : undefined
}

export function resolveArtifactPackageTarget(item: PackageTargetDto & { id: string; startedAt?: string; createdAt?: string }): string | null {
  return resolvePackageTarget(item, packageFileName(item))
}

export function packageTargetText(target: string | null): string {
  return target ?? '未知：DTO 未提供可验证的 ZIP 路径'
}

export function packageTargetDescription(dto: PackageTargetDto, target: string | null): string {
  if (target) return dto.target || dto.packagePath
    ? '路径直接采用 DTO target / packagePath 原值，不使用不透明 rootRef 拼接。'
    : 'DTO 未提供 target / packagePath；此路径仅由不可变 packageNaming 快照与时间戳回退生成。'
  return nonEmpty(dto.targetUnknownReason) ?? '缺少 target / packagePath、完整不可变 packageNaming 或有效时间戳，不能推断精确 ZIP 路径。'
}
