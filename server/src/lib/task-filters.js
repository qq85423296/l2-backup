import { ApiError } from './errors.js'

export const DEFAULT_TASK_FILTERS = Object.freeze({
  include: ['**/*'],
  exclude: [],
  maxFileSizeBytes: 1024 * 1024 * 1024 * 1024,
  stableWindowMs: 0,
  watchEnabled: false,
  watchDebounceMs: 60_000,
})

function patterns(value, fallback, name) {
  if (value === undefined) return [...fallback]
  if (!Array.isArray(value) || value.length > 100) throw new ApiError(400, 'FILTER_INVALID', `${name} 必须是至多 100 项的 glob 数组`)
  return value.map((pattern, index) => {
    if (typeof pattern !== 'string' || !pattern.trim() || pattern.length > 256 || pattern.includes('\0') || pattern.includes('\\')) {
      throw new ApiError(400, 'FILTER_INVALID', `${name}[${index}] 不是有效的 POSIX glob`)
    }
    const normalized = pattern.trim()
    if (normalized.startsWith('/') || normalized.split('/').includes('..')) throw new ApiError(400, 'FILTER_INVALID', `${name} 不允许绝对路径或 ..`)
    return normalized
  })
}

function integer(value, fallback, name, min, max) {
  const parsed = value === undefined ? fallback : value
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) throw new ApiError(400, 'FILTER_INVALID', `${name} 必须是 ${min}–${max} 的整数`)
  return parsed
}

export function validateTaskFilters(value = {}) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new ApiError(400, 'FILTER_INVALID', 'filters 必须是对象')
  const watchEnabled = value.watchEnabled ?? DEFAULT_TASK_FILTERS.watchEnabled
  if (typeof watchEnabled !== 'boolean') throw new ApiError(400, 'FILTER_INVALID', 'watchEnabled 必须是布尔值')
  return {
    include: patterns(value.include, DEFAULT_TASK_FILTERS.include, 'include'),
    exclude: patterns(value.exclude, DEFAULT_TASK_FILTERS.exclude, 'exclude'),
    maxFileSizeBytes: integer(value.maxFileSizeBytes, DEFAULT_TASK_FILTERS.maxFileSizeBytes, 'maxFileSizeBytes', 1, 1024 * 1024 * 1024 * 1024),
    stableWindowMs: integer(value.stableWindowMs, DEFAULT_TASK_FILTERS.stableWindowMs, 'stableWindowMs', 0, 24 * 60 * 60 * 1000),
    watchEnabled,
    watchDebounceMs: integer(value.watchDebounceMs, DEFAULT_TASK_FILTERS.watchDebounceMs, 'watchDebounceMs', 1000, 60 * 60 * 1000),
  }
}
