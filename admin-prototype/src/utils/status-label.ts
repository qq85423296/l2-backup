/**
 * 统一的状态中文映射。任何后端状态值在渲染前必须经过 statusLabel：
 * 已知枚举给出固定中文；纯英文枚举形态（大写字母或下划线）一律显示“状态未知”，
 * 不得把 UNKNOWN/PENDING/SUCCEEDED 等英文状态词原样呈现给用户。
 */
const statusLabels: Record<string, string> = {
  UNVERIFIED: '待联调',
  INITIAL_UNVERIFIED: '待联调',
  READY: '已就绪',
  AUTH_REQUIRED: '待授权',
  PENDING: '等待处理',
  QUEUED: '排队中',
  RUNNING: '运行中',
  SUCCEEDED: '已完成',
  SUCCESS: '成功',
  COMPLETED: '已完成',
  FAILED: '失败',
  FAILURE: '失败',
  UNKNOWN: '状态未知',
  CANCELLED: '已取消',
  CANCELED: '已取消',
  ACCEPTED: '已受理',
  DELIVERED: '已交付',
  EXPIRED: '已过期',
  IDLE: '等待操作',
  enabled: '已启用',
  disabled: '已停用',
  ENABLED: '已启用',
  DISABLED: '已停用',
  ACTIVE: '正常',
  SUPPORTED: '已支持',
  UNSUPPORTED: '不支持',
  NOT_SUPPORTED: '不支持',
  STRONG: '强核验',
  WEAK: '弱核验',
  FULL_READBACK_SHA256: '完整回读核验',
  BEST_EFFORT: '尽力核验',
  DIRECT_READY: '直连已就绪',
  CAPABILITY_UNAVAILABLE: '能力不可用',
  AUTHORIZED: '已授权',
  UNAUTHORIZED: '未授权',
  ok: '正常',
  degraded: '降级',
  failed: '失败',
  healthy: '健康',
  valid: '有效',
  VALID: '完整',
  INVALID: '不完整',
  PASS: '通过',
  FAIL: '未通过',
  ERROR: '执行错误',
}

/** 纯英文枚举形态：仅由 ASCII 字母数字与 _ . : - 组成，且含大写字母或下划线。 */
const ENGLISH_ENUM_PATTERN = /^[A-Za-z0-9_.:-]+$/

export function isEnglishEnumToken(value: string): boolean {
  return ENGLISH_ENUM_PATTERN.test(value) && /[A-Z_]/.test(value)
}

export function statusLabel(status: string | null | undefined): string {
  const value = String(status ?? '').trim()
  if (!value) return '状态未知'
  const known = statusLabels[value]
  if (known) return known
  if (isEnglishEnumToken(value)) return '状态未知'
  return value
}
