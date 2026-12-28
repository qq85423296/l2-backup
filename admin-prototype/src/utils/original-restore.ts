/**
 * “恢复原文件”前端纯逻辑（方案 §11.2 / §11.7，1.1.0）。
 *
 * 职责：
 * - 解析 `GET /api/v1/backup-sets/:id/manifest` 的批次明文清单（原始条目），
 *   与“云端对象白名单”（下载备份包用，见 download-restore.ts）严格区分。
 * - 展开所选路径：目录包含全部后代，交叠选择只计一次，并统计文件/目录/字节。
 * - 构造 `POST /api/v1/backup-sets/:id/restore-originals` 的请求载荷
 *   `{mode:"original", targetNodeId, targetPath?, manifestDigest, paths}`。
 * - 投影原文件恢复作业的中文状态、完成统计、失败项与具体目标目录。
 * - 清单加载器以序号防切换/异步竞态：过时的成功与错误结果一律丢弃。
 *
 * 本模块不依赖 Vue、运行模式与网络客户端；网络访问由调用方注入。
 */

import { formatBytes } from './format.ts'

/** 请求 paths 上限：清单中 1 至 1000 个唯一的规范相对路径。 */
export const ORIGINAL_RESTORE_MAX_PATHS = 1000

/** 清单摘要格式：sha256 加冒号及 64 位小写十六进制。 */
export const MANIFEST_DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/

/** 失败回执 failedPaths 的协议上限。 */
export const ORIGINAL_RESTORE_MAX_FAILED_PATHS = 20

/** 清单缺失/截断时的引导话术：改用下载备份包或离线取回。 */
const MANIFEST_FALLBACK_ADVICE = '可改用“下载备份包”或离线取回。'

export type OriginalManifestEntryType = 'file' | 'directory'

export interface OriginalManifestEntry {
  path: string
  type: OriginalManifestEntryType
  /** 文件字节大小（零字节文件为 0）；目录为 null。 */
  size: number | null
  /** 文件明文摘要 sha256:…；目录为 null。 */
  plaintextDigest: string | null
}

export interface OriginalManifest {
  manifestDigest: string
  /** 按路径 JavaScript 字符串升序排列的清单条目。 */
  entries: OriginalManifestEntry[]
}

export interface OriginalManifestRejection {
  /** MANIFEST_INCOMPLETE：清单缺失或截断；MANIFEST_INVALID：清单内容无效。 */
  code: 'MANIFEST_INCOMPLETE' | 'MANIFEST_INVALID'
  message: string
}

export type OriginalManifestParseResult =
  | { ok: true; manifest: OriginalManifest }
  | { ok: false; rejection: OriginalManifestRejection }

export interface OriginalSelectionStats {
  /** 去重排序后的原始选择（请求携带的 paths）。 */
  paths: string[]
  /** 展开后的全部条目路径（含被选目录的全部后代，隐式父目录除外）。 */
  expandedPaths: string[]
  fileCount: number
  directoryCount: number
  sizeBytes: number
}

export interface OriginalRestorePayload {
  mode: 'original'
  targetNodeId: string
  targetPath?: string
  manifestDigest: string
  paths: string[]
}

export interface OriginalRestoreReceipt {
  mode?: unknown
  commandId?: unknown
  restoreJobId?: unknown
  versionId?: unknown
  targetDir?: unknown
  manifestDigest?: unknown
  selectionDigest?: unknown
  fileCount?: unknown
  directoryCount?: unknown
  sizeBytes?: unknown
  verified?: unknown
  [key: string]: unknown
}

export interface OriginalRestoreFailure {
  code?: unknown
  message?: unknown
  failedPaths?: unknown
  [key: string]: unknown
}

/** 恢复中心列表/详情行投影所需的最小字段（服务端数据不可信，按宽松类型读取）。 */
export interface OriginalRestoreRowLike {
  status?: string | null
  statusCode?: string | null
  path?: string | null
  targetRoot?: string | null
  operation?: string | null
  result?: OriginalRestoreReceipt | null
  error?: OriginalRestoreFailure | null
  files?: string[] | null
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function messageOf(error: unknown, fallback: string): string {
  if (error instanceof Error && error.message) return error.message
  if (isRecord(error) && typeof error.message === 'string' && error.message) return error.message
  return fallback
}

/** sha256:加 64 位小写十六进制的摘要格式校验（manifestDigest 与 selectionDigest 同格式）。 */
export function isValidDigestFormat(value: unknown): value is string {
  return typeof value === 'string' && MANIFEST_DIGEST_PATTERN.test(value)
}

/**
 * 规范相对路径校验（与控制面/节点语义对齐）：
 * 非空 POSIX 相对路径，无反斜杠、NUL、空段、点段或 .. 段。
 */
export function isSafeRelativePath(value: unknown): value is string {
  if (typeof value !== 'string' || !value || value.length > 1024) return false
  if (value.includes('\0') || value.includes('\\') || value.startsWith('/')) return false
  const segments = value.split('/')
  return segments.every(segment => segment && segment !== '.' && segment !== '..')
}

/** 读取清单条目：兼容服务端 DTO `{path,type,sizeBytes,sha256}`、清单源对象与元组 `[path,"file",size,digest]`。 */
function readEntry(raw: unknown, index: number): { entry: OriginalManifestEntry } | { error: string } {
  let pathValue: unknown
  let typeValue: unknown
  let sizeValue: unknown
  let digestValue: unknown
  if (Array.isArray(raw) && raw.length >= 2) {
    ;[pathValue, typeValue, sizeValue, digestValue] = [raw[0], raw[1], raw[2], raw[3]]
  } else if (isRecord(raw)) {
    pathValue = raw.path
    typeValue = raw.type ?? raw.kind
    sizeValue = raw.sizeBytes ?? raw.size
    digestValue = raw.sha256 ?? raw.plaintextDigest
  } else {
    return { error: `清单第 ${index + 1} 项不是有效的条目` }
  }
  if (!isSafeRelativePath(pathValue)) return { error: `清单条目 ${String(pathValue)} 不是安全的相对路径` }
  const path = pathValue
  if (typeValue !== 'file' && typeValue !== 'directory') {
    return { error: `清单条目 ${path} 的类型必须是 file 或 directory` }
  }
  if (typeValue === 'directory') {
    if (sizeValue !== null && sizeValue !== undefined) return { error: `清单目录 ${path} 不应携带大小` }
    if (digestValue !== null && digestValue !== undefined) return { error: `清单目录 ${path} 不应携带摘要` }
    return { entry: { path, type: 'directory', size: null, plaintextDigest: null } }
  }
  if (typeof sizeValue !== 'number' || !Number.isSafeInteger(sizeValue) || sizeValue < 0) {
    return { error: `清单文件 ${path} 的大小无效（零字节文件必须为 0）` }
  }
  if (!isValidDigestFormat(digestValue)) {
    return { error: `清单文件 ${path} 的明文摘要必须是 sha256:加 64 位小写十六进制` }
  }
  return { entry: { path, type: 'file', size: sizeValue, plaintextDigest: digestValue } }
}

/**
 * 解析批次明文清单。仅完整且有效的清单可用于按路径选择；
 * 缺失或截断返回 MANIFEST_INCOMPLETE，内容异常返回 MANIFEST_INVALID。
 */
export function parseOriginalManifest(payload: unknown): OriginalManifestParseResult {
  if (!isRecord(payload)) {
    return { ok: false, rejection: { code: 'MANIFEST_INVALID', message: '清单响应格式无效，不能按路径选择。' } }
  }
  const manifestDigest = payload.manifestDigest
  if (!isValidDigestFormat(manifestDigest)) {
    return {
      ok: false,
      rejection: { code: 'MANIFEST_INVALID', message: '清单缺少有效的 manifestDigest（sha256:…），不能按路径选择。' },
    }
  }
  if (payload.truncated === true || payload.complete === false) {
    return {
      ok: false,
      rejection: { code: 'MANIFEST_INCOMPLETE', message: `批次明文清单缺失或被截断，不能按路径选择；${MANIFEST_FALLBACK_ADVICE}` },
    }
  }
  const rawEntries = payload.entries
  if (!Array.isArray(rawEntries) || rawEntries.length === 0) {
    return {
      ok: false,
      rejection: { code: 'MANIFEST_INCOMPLETE', message: `批次没有可用的明文清单条目，不能按路径选择；${MANIFEST_FALLBACK_ADVICE}` },
    }
  }
  const entries: OriginalManifestEntry[] = []
  const byPath = new Map<string, OriginalManifestEntry>()
  for (let index = 0; index < rawEntries.length; index += 1) {
    const read = readEntry(rawEntries[index], index)
    if ('error' in read) return { ok: false, rejection: { code: 'MANIFEST_INVALID', message: read.error } }
    if (byPath.has(read.entry.path)) {
      return { ok: false, rejection: { code: 'MANIFEST_INVALID', message: `清单路径重复：${read.entry.path}` } }
    }
    byPath.set(read.entry.path, read.entry)
    entries.push(read.entry)
  }
  for (const entry of entries) {
    const segments = entry.path.split('/')
    for (let index = 1; index < segments.length; index += 1) {
      const parent = byPath.get(segments.slice(0, index).join('/'))
      if (parent?.type === 'file') {
        return {
          ok: false,
          rejection: { code: 'MANIFEST_INVALID', message: `清单存在文件/目录路径冲突：${entry.path}` },
        }
      }
    }
  }
  entries.sort((left, right) => (left.path < right.path ? -1 : left.path > right.path ? 1 : 0))
  return { ok: true, manifest: { manifestDigest, entries } }
}

/** 展开所选路径：目录包含全部后代，交叠选择只计一次，隐式父目录不计入统计。 */
export function expandOriginalSelection(
  manifest: OriginalManifest,
  selectedPaths: readonly unknown[],
): { ok: true; stats: OriginalSelectionStats } | { ok: false; error: string } {
  const byPath = new Map(manifest.entries.map(entry => [entry.path, entry] as const))
  const selectedSet = new Set<string>()
  const selected: string[] = []
  for (const raw of selectedPaths) {
    if (typeof raw !== 'string' || !isSafeRelativePath(raw)) {
      return { ok: false, error: `所选路径无效：${String(raw)}` }
    }
    if (!byPath.has(raw)) return { ok: false, error: `所选路径不在批次清单内：${raw}` }
    if (!selectedSet.has(raw)) {
      selectedSet.add(raw)
      selected.push(raw)
    }
  }
  selected.sort((left, right) => (left < right ? -1 : left > right ? 1 : 0))
  const isSelected = (entryPath: string): boolean => {
    if (selectedSet.has(entryPath)) return true
    let slash = entryPath.lastIndexOf('/')
    while (slash > 0) {
      if (selectedSet.has(entryPath.slice(0, slash))) return true
      slash = entryPath.lastIndexOf('/', slash - 1)
    }
    return false
  }
  const expandedPaths: string[] = []
  let fileCount = 0
  let directoryCount = 0
  let sizeBytes = 0
  for (const entry of manifest.entries) {
    if (!isSelected(entry.path)) continue
    expandedPaths.push(entry.path)
    if (entry.type === 'file') {
      fileCount += 1
      sizeBytes += entry.size ?? 0
    } else {
      directoryCount += 1
    }
  }
  return { ok: true, stats: { paths: selected, expandedPaths, fileCount, directoryCount, sizeBytes } }
}

/** 恢复原文件请求地址（与旧恢复入口分开，旧中心遇到新请求会明确失败）。 */
export function originalRestorePath(batchId: string): string {
  return `/api/v1/backup-sets/${encodeURIComponent(batchId)}/restore-originals`
}

/** 批次明文清单请求地址。 */
export function originalManifestPath(batchId: string): string {
  return `/api/v1/backup-sets/${encodeURIComponent(batchId)}/manifest`
}

/**
 * 构造恢复原文件请求载荷。paths 为去重升序的 1 至 1000 个规范相对路径；
 * 指定目录也必须是全新的安全相对目录（默认 original-<作业ID> 由服务端生成）。
 * 输入不满足契约时抛出带中文说明的错误，由调用方就地展示。
 */
export function buildOriginalRestorePayload(
  targetNodeId: string,
  options: { targetPath?: string; manifestDigest: unknown; paths: readonly unknown[] },
): OriginalRestorePayload {
  if (typeof targetNodeId !== 'string' || !targetNodeId) {
    throw new Error('必须选择已上报备份下载目录的目标节点。')
  }
  if (!isValidDigestFormat(options.manifestDigest)) {
    throw new Error('批次清单摘要无效，请重新加载清单后再执行恢复。')
  }
  if (!Array.isArray(options.paths) || options.paths.length === 0) {
    throw new Error('请先在明文清单中选择要恢复的文件或目录。')
  }
  const unique: string[] = []
  for (const raw of options.paths) {
    if (typeof raw !== 'string' || !isSafeRelativePath(raw)) {
      throw new Error(`所选路径无效：${String(raw)}`)
    }
    if (!unique.includes(raw)) unique.push(raw)
  }
  if (unique.length > ORIGINAL_RESTORE_MAX_PATHS) {
    throw new Error(`一次最多选择 ${ORIGINAL_RESTORE_MAX_PATHS} 个路径（当前 ${unique.length} 个），请分批恢复。`)
  }
  unique.sort((left, right) => (left < right ? -1 : left > right ? 1 : 0))
  const payload: OriginalRestorePayload = {
    mode: 'original',
    targetNodeId,
    manifestDigest: options.manifestDigest,
    paths: unique,
  }
  const targetPath = typeof options.targetPath === 'string' ? options.targetPath.trim() : ''
  if (targetPath) {
    if (!isSafeRelativePath(targetPath)) {
      throw new Error('恢复目录必须是全新的安全相对子目录：不含绝对路径、反斜杠、点段或 ..。')
    }
    if (targetPath.length > 256 || targetPath.split('/').length > 8) {
      throw new Error('恢复目录最长 256 字符且最多 8 层。')
    }
    payload.targetPath = targetPath
  }
  return payload
}

/** 同一原文件恢复意图的幂等键标识：批次、目标节点、目标目录、清单摘要与选择都参与。 */
export function originalRestoreIntentFingerprint(batchId: string, payload: OriginalRestorePayload): string {
  return JSON.stringify([
    batchId,
    payload.mode,
    payload.targetNodeId,
    payload.targetPath ?? '',
    payload.manifestDigest,
    payload.paths,
  ])
}

let originalRestoreKeySequence = 0

/** 生成符合服务端 `[A-Za-z0-9._:-]{1,128}` 约束的新幂等键（重新开始或意图变化时使用）。 */
export function newOriginalRestoreIdempotencyKey(batchId: string): string {
  originalRestoreKeySequence += 1
  const safeBatch = batchId.replace(/[^A-Za-z0-9._:-]/g, '_').slice(0, 48) || 'batch'
  const random = Math.random().toString(36).slice(2, 10)
  return `original-${safeBatch}-${Date.now()}-${originalRestoreKeySequence}-${random}`
}

/**
 * 原文件恢复幂等键跟踪器：
 * - 同一向导内相同请求重试（例如响应丢失后用户再次点击提交）复用同一个幂等键；
 * - 批次、目标、路径或清单选择变化，以及 reset() 重新开始后生成新键。
 * 只负责管理键，不自动重发请求。
 */
export function createOriginalRestoreIdempotencyTracker(
  createKey: (batchId: string) => string = newOriginalRestoreIdempotencyKey,
) {
  let batchId = ''
  let intent = ''
  let key = ''

  function reset(): void {
    batchId = ''
    intent = ''
    key = ''
  }

  function keyFor(currentBatchId: string, payload: OriginalRestorePayload): string {
    const nextIntent = originalRestoreIntentFingerprint(currentBatchId, payload)
    if (!key || batchId !== currentBatchId || intent !== nextIntent) {
      batchId = currentBatchId
      intent = nextIntent
      key = createKey(currentBatchId)
    }
    return key
  }

  return { reset, keyFor }
}

/** 原文件恢复作业的机器状态码到中文状态的映射（§11.7.5）。 */
const ORIGINAL_STATUS_TEXT_BY_CODE: Record<string, string> = {
  QUEUED: '排队中',
  PENDING: '排队中',
  RUNNING: '恢复执行中',
  RESTORING: '恢复执行中',
  SUCCEEDED: '已完成',
  COMPLETED: '已完成',
  FAILED: '恢复失败',
  FAILURE: '恢复失败',
  UNKNOWN: '结果未知',
}

/** 原文件恢复作业状态中文文本：优先机器状态码，回退服务端中文状态。 */
export function originalRestoreStatusText(row: OriginalRestoreRowLike): string {
  const code = typeof row.statusCode === 'string' ? row.statusCode : ''
  if (ORIGINAL_STATUS_TEXT_BY_CODE[code]) return ORIGINAL_STATUS_TEXT_BY_CODE[code]
  const status = typeof row.status === 'string' ? row.status.trim() : ''
  return status || '排队中'
}

/** 原文件恢复作业状态色调：已完成为成功，恢复失败/结果未知为危险，其余为信息。 */
export function originalRestoreStatusTone(row: OriginalRestoreRowLike): 'success' | 'danger' | 'info' | 'neutral' {
  const status = originalRestoreStatusText(row)
  if (status === '已完成') return 'success'
  if (status === '恢复失败' || status === '结果未知') return 'danger'
  if (status === '已取消') return 'neutral'
  return 'info'
}

/** 作业是否为原文件恢复（operation="original"）。 */
export function isOriginalRestoreOperation(row: { operation?: string | null }): boolean {
  return row.operation === 'original'
}

/** 具体目标目录：优先成功回执 targetDir，其次上报根加相对目录，最后相对目录。 */
export function originalTargetDir(row: OriginalRestoreRowLike): string {
  if (typeof row.result?.targetDir === 'string' && row.result.targetDir) return row.result.targetDir
  const root = typeof row.targetRoot === 'string' ? row.targetRoot.replace(/\/+$/, '') : ''
  const relative = typeof row.path === 'string' ? row.path.replace(/^\/+/, '') : ''
  if (root && relative) return `${root}/${relative}`
  return root || relative || '—'
}

function receiptCount(value: unknown): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null
}

/** 成功回执的完成统计（文件/目录/字节/复读核验）；非成功回执返回空字符串。 */
export function originalRestoreResultSummary(row: OriginalRestoreRowLike): string {
  const result = row.result
  if (!isRecord(result) || !isOriginalRestoreOperation(row)) return ''
  const fileCount = receiptCount(result.fileCount)
  const directoryCount = receiptCount(result.directoryCount)
  const sizeBytes = receiptCount(result.sizeBytes)
  if (fileCount === null && directoryCount === null) return ''
  const parts: string[] = []
  if (fileCount !== null) parts.push(`文件 ${fileCount} 个`)
  if (directoryCount !== null) parts.push(`目录 ${directoryCount} 个`)
  if (sizeBytes !== null) parts.push(`${sizeBytes} 字节`)
  if (result.verified === true) parts.push('内容复读核验通过')
  return parts.join(' · ')
}

/** 失败回执的脱敏错误信息。 */
export function originalRestoreErrorMessage(row: OriginalRestoreRowLike): string {
  const error = row.error
  if (!isRecord(error)) return ''
  const message = typeof error.message === 'string' ? error.message : ''
  const code = typeof error.code === 'string' ? error.code : ''
  if (message && code) return `${message}（${code}）`
  return message || code
}

/** 失败回执中已定位的缺失或损坏项，限批次清单内相对路径，最多 20 项。 */
export function originalFailedPaths(row: OriginalRestoreRowLike): string[] {
  const failed = row.error?.failedPaths
  if (!Array.isArray(failed)) return []
  return failed
    .filter((item): item is string => typeof item === 'string' && isSafeRelativePath(item))
    .slice(0, ORIGINAL_RESTORE_MAX_FAILED_PATHS)
}

/** 列表单行的所选路径摘要：少量逐项展示，较多显示前几项与总数。 */
export function describeOriginalFiles(files: readonly unknown[] | null | undefined): string {
  if (!Array.isArray(files) || files.length === 0) return ''
  const paths = files.filter((item): item is string => typeof item === 'string')
  if (paths.length === 0) return ''
  if (paths.length <= 3) return paths.join('；')
  return `${paths.slice(0, 3).join('；')} 等 ${paths.length} 项`
}

export interface OriginalManifestState {
  loading: boolean
  manifest: OriginalManifest | null
  /** 清单缺失/截断/无效：不可按路径选择，应改用下载备份包或离线取回。 */
  unavailableReason: string
  /** 网络/服务错误：保留具体原因，可重试加载。 */
  loadError: string
  /** 当前加载状态所属的批次身份；reset 后为空字符串。 */
  batchId: string
}

export function createOriginalManifestState(): OriginalManifestState {
  return { loading: false, manifest: null, unavailableReason: '', loadError: '', batchId: '' }
}

/** 只有当前批次的清单已加载完成且有效时才可用于选择与提交。 */
export function originalManifestUsableForBatch(state: OriginalManifestState, batchId: string): boolean {
  return Boolean(batchId) && !state.loading && state.batchId === batchId && state.manifest !== null
}

/** 清单加载失败分类：清单类缺失/404 不可选（引导改用下载备份包），其余可重试。 */
export function describeManifestLoadError(error: unknown): { unavailable: boolean; message: string } {
  const fallback = '批次明文清单加载失败。'
  const base = messageOf(error, fallback)
  const code = isRecord(error) && typeof error.code === 'string' ? error.code : ''
  const status = isRecord(error) && typeof error.status === 'number' ? error.status : 0
  const unavailable = code.includes('MANIFEST') || status === 404
  if (unavailable) {
    return { unavailable: true, message: `${base}该批次暂不能按原文件路径选择，${MANIFEST_FALLBACK_ADVICE}` }
  }
  return { unavailable: false, message: base }
}

/**
 * 明文清单加载器：注入请求函数与状态对象。
 * 切换批次/恢复方式时先 reset() 使在途请求失效；过时的成功与错误结果一律丢弃。
 */
export function createOriginalManifestLoader(
  fetchManifest: (batchId: string) => Promise<unknown>,
  state: OriginalManifestState = createOriginalManifestState(),
) {
  let sequence = 0

  function reset(): void {
    sequence += 1
    state.loading = false
    state.manifest = null
    state.unavailableReason = ''
    state.loadError = ''
    state.batchId = ''
  }

  async function load(batchId: string): Promise<OriginalManifestParseResult | null> {
    if (typeof batchId !== 'string' || !batchId) {
      reset()
      return null
    }
    const current = ++sequence
    // 切换或重试批次时先清掉上批内容，等待中或失败时都不能继续展示或提交旧清单。
    state.batchId = batchId
    state.loading = true
    state.manifest = null
    state.unavailableReason = ''
    state.loadError = ''
    try {
      const payload = await fetchManifest(batchId)
      if (current !== sequence) return null
      const parsed = parseOriginalManifest(payload)
      if (parsed.ok) {
        state.manifest = parsed.manifest
      } else {
        state.manifest = null
        state.unavailableReason = parsed.rejection.message
      }
      return parsed
    } catch (error) {
      if (current !== sequence) return null
      state.manifest = null
      const detail = describeManifestLoadError(error)
      if (detail.unavailable) state.unavailableReason = detail.message
      else state.loadError = detail.message
      return null
    } finally {
      if (current === sequence) state.loading = false
    }
  }

  return { state, reset, load }
}

/** 预构建清单逐项标注映射，避免渲染每行线性扫描整份清单。 */
export function manifestListLabelMap(manifest: OriginalManifest | null): Map<string, string> {
  const labels = new Map<string, string>()
  if (!manifest) return labels
  const hasDescendants = new Set<string>()
  for (const entry of manifest.entries) {
    let slash = entry.path.lastIndexOf('/')
    while (slash > 0) {
      hasDescendants.add(entry.path.slice(0, slash))
      slash = entry.path.lastIndexOf('/', slash - 1)
    }
  }
  for (const entry of manifest.entries) {
    if (entry.type === 'file') labels.set(entry.path, formatBytes(entry.size))
    else labels.set(entry.path, hasDescendants.has(entry.path) ? '目录' : '空目录')
  }
  return labels
}

/** 清单条目单行标注：文件显示大小（零字节为 0 B），目录区分为空目录。 */
export function manifestListLabel(manifest: OriginalManifest | null, path: string): string {
  return manifestListLabelMap(manifest).get(path) ?? ''
}
