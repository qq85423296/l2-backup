export function canonicalize(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`
  const keys = Object.keys(value).sort()
  return `{${keys.map(key => `${JSON.stringify(key)}:${canonicalize(value[key])}`).join(',')}}`
}

export function parseJson(value, fallback = null) {
  if (value === null || value === undefined || value === '') return fallback
  return JSON.parse(value)
}

export function asInteger(value, name, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  const number = typeof value === 'number' ? value : Number(value)
  if (!Number.isSafeInteger(number) || number < min || number > max) {
    const error = new Error(`${name} must be an integer between ${min} and ${max}`)
    error.code = 'VALIDATION_ERROR'
    throw error
  }
  return number
}
