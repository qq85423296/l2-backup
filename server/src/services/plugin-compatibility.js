export const CORE_PLUGIN_API_VERSION = 1

export const SEMVER_PATTERN = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/

export function comparePluginVersions(left, right) {
  const a = SEMVER_PATTERN.exec(String(left))
  const b = SEMVER_PATTERN.exec(String(right))
  if (!a || !b) throw new TypeError('版本必须使用 major.minor.patch 语义化格式')
  for (let index = 1; index <= 3; index += 1) {
    const difference = Number(a[index]) - Number(b[index])
    if (difference) return Math.sign(difference)
  }
  if (!a[4] && b[4]) return 1
  if (a[4] && !b[4]) return -1
  if (!a[4] && !b[4]) return 0
  const aParts = a[4].split('.')
  const bParts = b[4].split('.')
  for (let index = 0; index < Math.max(aParts.length, bParts.length); index += 1) {
    if (aParts[index] === undefined) return -1
    if (bParts[index] === undefined) return 1
    const aNumeric = /^\d+$/.test(aParts[index])
    const bNumeric = /^\d+$/.test(bParts[index])
    if (aNumeric && bNumeric && Number(aParts[index]) !== Number(bParts[index])) {
      return Math.sign(Number(aParts[index]) - Number(bParts[index]))
    }
    if (aNumeric !== bNumeric) return aNumeric ? -1 : 1
    if (aParts[index] !== bParts[index]) return aParts[index] < bParts[index] ? -1 : 1
  }
  return 0
}

export function validatePluginCompatibility(value) {
  if (value === undefined) return undefined
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).some(key => !['core', 'providerApi'].includes(key))) {
    throw new TypeError('插件 compatibility 只能包含 core 和 providerApi')
  }
  if (value.core !== undefined) {
    if (typeof value.core !== 'string' || !value.core.trim() || value.core.length > 256
      || /[\u0000-\u001f\u007f]/.test(value.core)) throw new TypeError('插件 compatibility.core 无效')
    // Validate every comparator when the package is built/imported, rather than
    // deferring a malformed range until a core update is already in progress.
    coreRangeMatches('0.0.0', value.core)
  }
  if (value.providerApi !== undefined
    && (!Number.isSafeInteger(value.providerApi) || value.providerApi < 1 || value.providerApi > 1000)) {
    throw new TypeError('插件 compatibility.providerApi 必须是正整数')
  }
  return Object.freeze({ ...value })
}

export function coreRangeMatches(version, range) {
  if (!SEMVER_PATTERN.test(String(version))) throw new TypeError('核心版本无效')
  if (typeof range !== 'string' || !range.trim() || range.length > 256) throw new TypeError('核心兼容范围无效')
  const text = range.trim()
  if (text === '*') return true
  const comparators = text.split(/\s+/)
  return comparators.every(comparator => {
    const match = /^(>=|<=|>|<|=)?(.+)$/.exec(comparator)
    const operator = match?.[1] || '='
    const target = match?.[2] || ''
    if (!SEMVER_PATTERN.test(target)) throw new TypeError(`核心兼容范围包含无效版本: ${target.slice(0, 80)}`)
    const comparison = comparePluginVersions(version, target)
    return operator === '>=' ? comparison >= 0
      : operator === '<=' ? comparison <= 0
        : operator === '>' ? comparison > 0
          : operator === '<' ? comparison < 0 : comparison === 0
  })
}

export function pluginCompatibility(manifest, {
  coreVersion,
  providerApiVersion = CORE_PLUGIN_API_VERSION,
} = {}) {
  const declared = validatePluginCompatibility(manifest?.compatibility) || {}
  const reasons = []
  if (declared.core && !coreRangeMatches(coreVersion, declared.core)) {
    reasons.push({
      code: 'PLUGIN_CORE_VERSION_INCOMPATIBLE',
      message: `需要核心版本 ${declared.core}，目标版本为 ${coreVersion}`,
    })
  }
  const requiredApi = declared.providerApi ?? manifest?.apiVersion
  if (requiredApi !== providerApiVersion) {
    reasons.push({
      code: 'PLUGIN_API_INCOMPATIBLE',
      message: `需要 Provider 接口 ${requiredApi}，目标核心提供 ${providerApiVersion}`,
    })
  }
  return { compatible: reasons.length === 0, reasons }
}
