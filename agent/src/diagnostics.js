import path from 'node:path'
import { constants as fsConstants } from 'node:fs'
import { lstat, mkdir, open, rename } from 'node:fs/promises'

// 诊断日志只记录错误码与脱敏文本，绝不写入凭据、授权 URL、请求体或文件内容。
// 256 KiB 当前日志 + 256 KiB 单份归档；后续轮转自动覆盖旧归档，不无限增长。
const MAX_LOG_BYTES = 256 * 1024
const MAX_TEXT = 2000
const NO_FOLLOW = fsConstants.O_NOFOLLOW ?? 0

function safeText(value) {
  return String(value ?? '')
    .replace(/Bearer\s+\S+/gi, 'Bearer [REDACTED]')
    .replace(/(token|authorization|cookie|authKey|dataKey|secret)\s*[:=]\s*[^\s,;]+/gi, '$1=[REDACTED]')
    .slice(0, MAX_TEXT)
}

function errorFields(error) {
  return {
    code: safeText(error?.code || 'INTERNAL_ERROR'),
    message: safeText(error?.message || error),
    ...(error?.cause ? {
      causeCode: safeText(error.cause?.code || 'CAUSE_UNKNOWN'),
      causeMessage: safeText(error.cause?.message || error.cause),
    } : {}),
  }
}

/**
 * Best-effort diagnostic append. Failure to write diagnostics must never change
 * the provider result. The caller's spoolDir is already an absolute, validated
 * runtime path; no user-supplied filename is accepted.
 */
export async function writeAgentDiagnostic({ spoolDir, scope = 'provider', error }) {
  if (typeof spoolDir !== 'string' || !path.isAbsolute(spoolDir)) return
  const directory = path.dirname(spoolDir)
  const filePath = path.join(directory, 'diagnostics.log')
  const archivePath = `${filePath}.1`
  const entry = `${JSON.stringify({ time: new Date().toISOString(), scope: safeText(scope), ...errorFields(error) })}\n`
  try {
    await mkdir(directory, { recursive: true, mode: 0o700 })
    const existing = await lstat(filePath).catch(() => null)
    if (existing && (!existing.isFile() || existing.isSymbolicLink())) return
    if (existing && existing.size + Buffer.byteLength(entry) > MAX_LOG_BYTES) {
      await rename(filePath, archivePath).catch(() => {})
    }
    const handle = await open(filePath,
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_APPEND | NO_FOLLOW, 0o600)
    try { await handle.writeFile(entry, 'utf8') } finally { await handle.close() }
  } catch {
    // Diagnostics are best-effort; do not mask the original provider error.
  }
}

export const DIAGNOSTICS_LOG_NAME = 'diagnostics.log'
export const DIAGNOSTICS_MAX_BYTES = MAX_LOG_BYTES
