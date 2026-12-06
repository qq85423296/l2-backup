export interface VersionInfo {
  version: string
  githubUrl?: string
  giteeUrl?: string
}

export interface UpdateRelease {
  app: string
  version: string
  arch: string
  url: string
  sha256: string
  signature: string | null
  signatureVerified: boolean
  signatureSource: 'feed' | 'package' | 'none'
}

export interface UpdateSnapshot extends VersionInfo {
  currentVersion: string
  latestVersion: string
  latest: UpdateRelease | null
  updateAvailable: boolean
  canApply: boolean
  reason: string
  checkedAt: string | null
  feedUrl?: string
}

export type UpdateState = 'IDLE' | 'CHECKING' | 'DOWNLOADING' | 'VERIFYING' | 'STAGED' | 'APPLYING' | 'RESTARTING' | 'SUCCEEDED' | 'FAILED' | 'ROLLED_BACK'

export interface UpdateStatus {
  id: string | null
  state: UpdateState
  status: UpdateState
  currentVersion: string
  targetVersion: string | null
  startedAt: string | null
  updatedAt: string | null
  completedAt: string | null
  error: { code: string; message: string } | null
  rollback: { attempted: boolean; succeeded: boolean }
  preserved: { data: boolean; plugins: boolean }
  downloadedBytes: number
  accepted?: boolean
}

export interface HealthStatus {
  status: string
  database?: string
  version?: string
  time?: string
}

export const activeUpdateStates: UpdateState[] = ['CHECKING', 'DOWNLOADING', 'VERIFYING', 'STAGED', 'APPLYING', 'RESTARTING']

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function optionalString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() ? value.trim() : undefined
}

function nullableString(value: unknown): string | null {
  return optionalString(value) ?? null
}

/** Only render HTTP(S) links supplied by the service; never invent a repository URL. */
export function safeExternalUrl(value: unknown): string | undefined {
  const candidate = optionalString(value)
  if (!candidate) return undefined
  try {
    const url = new URL(candidate)
    return ['https:', 'http:'].includes(url.protocol) ? url.toString() : undefined
  } catch {
    return undefined
  }
}

export function formatVersion(version: string | null | undefined): string {
  if (!version) return '—'
  return /^v/i.test(version) ? version : `v${version}`
}

export function parseVersionInfo(value: unknown): VersionInfo {
  if (!isRecord(value)) throw new Error('版本服务响应不完整。')
  const version = optionalString(value.version) ?? optionalString(value.currentVersion)
  if (!version) throw new Error('版本服务未返回当前版本。')
  return { version, githubUrl: safeExternalUrl(value.githubUrl), giteeUrl: safeExternalUrl(value.giteeUrl) }
}

function parseRelease(value: unknown): UpdateRelease | null {
  if (value === null || value === undefined) return null
  if (!isRecord(value)) throw new Error('更新服务返回了无效的最新版本信息。')
  const signatureSource = value.signatureSource
  if (signatureSource !== 'feed' && signatureSource !== 'package' && signatureSource !== 'none') {
    throw new Error('更新服务返回了无效的签名来源。')
  }
  return {
    app: optionalString(value.app) ?? 'l2-backup',
    version: optionalString(value.version) ?? '',
    arch: optionalString(value.arch) ?? '',
    url: optionalString(value.url) ?? '',
    sha256: optionalString(value.sha256) ?? '',
    signature: nullableString(value.signature),
    signatureVerified: value.signatureVerified === true,
    signatureSource,
  }
}

export function parseUpdateSnapshot(value: unknown): UpdateSnapshot {
  if (!isRecord(value)) throw new Error('更新服务响应不完整。')
  const version = parseVersionInfo(value)
  const latest = parseRelease(value.latest)
  const currentVersion = optionalString(value.currentVersion) ?? version.version
  return {
    ...version,
    currentVersion,
    latest,
    latestVersion: latest?.version ?? currentVersion,
    updateAvailable: value.updateAvailable === true && Boolean(latest?.version),
    // canApply is the server authorization. Even an unsigned feed must pass package signature verification before staging.
    canApply: value.canApply === true && value.updateAvailable === true && Boolean(latest?.version),
    reason: optionalString(value.reason) ?? 'STATE_INVALID',
    checkedAt: nullableString(value.checkedAt),
    feedUrl: safeExternalUrl(value.feedUrl),
  }
}

const updateStates = new Set<UpdateState>(['IDLE', 'CHECKING', 'DOWNLOADING', 'VERIFYING', 'STAGED', 'APPLYING', 'RESTARTING', 'SUCCEEDED', 'FAILED', 'ROLLED_BACK'])

function parseState(value: unknown): UpdateState {
  if (typeof value !== 'string' || !updateStates.has(value as UpdateState)) throw new Error('更新状态响应包含未知状态。')
  return value as UpdateState
}

export function parseUpdateStatus(value: unknown): UpdateStatus {
  if (!isRecord(value)) throw new Error('更新状态响应不完整。')
  const state = parseState(value.state ?? value.status)
  const error = isRecord(value.error) ? {
    code: optionalString(value.error.code) ?? 'UPDATE_FAILED',
    message: optionalString(value.error.message) ?? '更新失败。',
  } : null
  const rollback = isRecord(value.rollback) ? value.rollback : {}
  const preserved = isRecord(value.preserved) ? value.preserved : {}
  return {
    id: nullableString(value.id),
    state,
    status: state,
    currentVersion: optionalString(value.currentVersion) ?? '',
    targetVersion: nullableString(value.targetVersion),
    startedAt: nullableString(value.startedAt),
    updatedAt: nullableString(value.updatedAt),
    completedAt: nullableString(value.completedAt),
    error,
    rollback: { attempted: rollback.attempted === true, succeeded: rollback.succeeded === true },
    preserved: { data: preserved.data === true, plugins: preserved.plugins === true },
    downloadedBytes: typeof value.downloadedBytes === 'number' && value.downloadedBytes >= 0 ? value.downloadedBytes : 0,
    ...(value.accepted === true ? { accepted: true } : {}),
  }
}

export function parseHealthStatus(value: unknown): HealthStatus {
  if (!isRecord(value)) throw new Error('健康检查响应不完整。')
  const status = optionalString(value.status)
  if (!status) throw new Error('健康检查未返回状态。')
  return { status, database: optionalString(value.database), version: optionalString(value.version), time: optionalString(value.time) }
}

export function healthIsOk(value: HealthStatus | null): boolean {
  return Boolean(value && /^(ok|healthy)$/i.test(value.status) && (!value.database || /^ok$/i.test(value.database)))
}

export function healthyTargetVersion(health: HealthStatus | null, targetVersion: string | null): boolean {
  return Boolean(targetVersion && health && healthIsOk(health) && health.version === targetVersion)
}

export function updateIsActive(status: UpdateStatus | null): boolean {
  return Boolean(status && activeUpdateStates.includes(status.state))
}
