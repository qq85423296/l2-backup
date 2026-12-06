/**
 * 展示层统一时间格式化：Asia/Shanghai 下的 `YYYY-MM-DD HH:mm:ss`。
 * 数据库时间保持服务端标准存储，只在这里转换展示。
 */
const SHANGHAI_FORMATTER = new Intl.DateTimeFormat('zh-CN', {
  timeZone: 'Asia/Shanghai',
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hourCycle: 'h23',
})

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return '—'
  const time = Date.parse(value)
  if (Number.isNaN(time)) return value
  const parts = SHANGHAI_FORMATTER.formatToParts(new Date(time))
  const get = (type: Intl.DateTimeFormatPartTypes) => parts.find(part => part.type === type)?.value ?? ''
  return `${get('year')}-${get('month')}-${get('day')} ${get('hour')}:${get('minute')}:${get('second')}`
}

/** 字节用量单行展示；无数据返回“未上报”。 */
export function formatBytes(bytes: number | null | undefined): string {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) return '未上报'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let value = bytes
  let index = 0
  while (value >= 1024 && index < units.length - 1) { value /= 1024; index += 1 }
  return `${index ? value.toFixed(1) : value} ${units[index]}`
}

/** 已用/总存储单行摘要。 */
export function formatQuota(used: number | null | undefined, total: number | null | undefined): string {
  if (typeof total !== 'number' || !Number.isFinite(total) || total <= 0) return '未上报'
  const usedText = formatBytes(used)
  if (usedText === '未上报') return `未上报 / ${formatBytes(total)}`
  return `${usedText} / ${formatBytes(total)}`
}
