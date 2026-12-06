import { ApiError } from './errors.js'

const partFormatter = new Map()

function formatter(timezone) {
  if (!partFormatter.has(timezone)) {
    partFormatter.set(timezone, new Intl.DateTimeFormat('en-CA', {
      timeZone: timezone,
      year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit',
      hourCycle: 'h23',
    }))
  }
  return partFormatter.get(timezone)
}

export function validateTimezone(timezone) {
  try { formatter(timezone).format(new Date()) } catch {
    throw new ApiError(400, 'INVALID_TIMEZONE', 'timezone 必须是有效的 IANA 时区')
  }
}

export function zonedParts(date, timezone) {
  const parts = Object.fromEntries(formatter(timezone).formatToParts(date)
    .filter(part => part.type !== 'literal').map(part => [part.type, Number(part.value)]))
  return { year: parts.year, month: parts.month, day: parts.day, hour: parts.hour, minute: parts.minute, second: parts.second }
}

function zonedTimeToUtc(parts, timezone) {
  const desired = Date.UTC(parts.year, parts.month - 1, parts.day, parts.hour, parts.minute, 0)
  let guess = desired
  for (let iteration = 0; iteration < 4; iteration += 1) {
    const actual = zonedParts(new Date(guess), timezone)
    const represented = Date.UTC(actual.year, actual.month - 1, actual.day, actual.hour, actual.minute, 0)
    const difference = desired - represented
    guess += difference
    if (difference === 0) break
  }
  return new Date(guess)
}

function calendarDay(parts, offset) {
  const shifted = new Date(Date.UTC(parts.year, parts.month - 1, parts.day + offset))
  return { year: shifted.getUTCFullYear(), month: shifted.getUTCMonth() + 1, day: shifted.getUTCDate() }
}

export function validateSchedule(schedule) {
  if (!schedule || !['daily', 'weekly', 'every6h'].includes(schedule.frequency)) {
    throw new ApiError(400, 'INVALID_SCHEDULE', 'schedule.frequency 仅支持 daily、weekly、every6h')
  }
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(schedule.time || '')) {
    throw new ApiError(400, 'INVALID_SCHEDULE', 'schedule.time 必须是 HH:mm')
  }
  if (schedule.frequency === 'weekly' && (!Number.isInteger(schedule.weekday) || schedule.weekday < 0 || schedule.weekday > 6)) {
    throw new ApiError(400, 'INVALID_SCHEDULE', 'weekly 任务的 weekday 必须为 0 到 6，0 表示周日')
  }
  return {
    frequency: schedule.frequency,
    time: schedule.time,
    ...(schedule.frequency === 'weekly' ? { weekday: schedule.weekday } : {}),
  }
}

export function nextScheduledRun(schedule, timezone, after = new Date()) {
  validateTimezone(timezone)
  schedule = validateSchedule(schedule)
  const [hour, minute] = schedule.time.split(':').map(Number)
  const local = zonedParts(after, timezone)
  if (schedule.frequency === 'every6h') {
    const candidates = []
    for (let dayOffset = -1; dayOffset <= 2; dayOffset += 1) {
      const day = calendarDay(local, dayOffset)
      const anchor = zonedTimeToUtc({ ...day, hour, minute }, timezone)
      for (let slot = 0; slot < 4; slot += 1) candidates.push(new Date(anchor.getTime() + slot * 6 * 60 * 60 * 1000))
    }
    return candidates.filter(date => date > after).sort((a, b) => a - b)[0]?.toISOString() || null
  }
  for (let offset = 0; offset <= 8; offset += 1) {
    const day = calendarDay(local, offset)
    if (schedule.frequency === 'weekly') {
      const weekday = new Date(Date.UTC(day.year, day.month - 1, day.day)).getUTCDay()
      if (weekday !== schedule.weekday) continue
    }
    const candidate = zonedTimeToUtc({ ...day, hour, minute }, timezone)
    if (candidate > after) return candidate.toISOString()
  }
  return null
}

export function scheduleText(schedule) {
  if (schedule.frequency === 'daily') return `每天 ${schedule.time}`
  if (schedule.frequency === 'weekly') return `每周${'日一二三四五六'[schedule.weekday]} ${schedule.time}`
  return `每 6 小时（每日 ${schedule.time} 起）`
}
