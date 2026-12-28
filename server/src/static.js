import fs from 'node:fs'
import path from 'node:path'
import { createReadStream } from 'node:fs'
import { ApiError } from './lib/errors.js'

const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.webp': 'image/webp', '.ico': 'image/x-icon', '.woff2': 'font/woff2',
}

export async function serveStatic(req, res, publicDir, rawUrl, frameAncestors = [], { allowSameOrigin = false } = {}) {
  if (!publicDir || !['GET', 'HEAD'].includes(req.method)) return false
  const root = fs.realpathSync.native(publicDir)
  let decoded
  try { decoded = decodeURIComponent(new URL(rawUrl, 'http://local').pathname) } catch { throw new ApiError(400, 'PATH_INVALID', 'URL 路径无效') }
  if (decoded.includes('\0') || decoded.includes('\\')) throw new ApiError(400, 'PATH_INVALID', 'URL 路径无效')
  const candidate = path.resolve(root, `.${decoded}`)
  if (candidate !== root && !candidate.startsWith(`${root}${path.sep}`)) throw new ApiError(403, 'PATH_FORBIDDEN', '拒绝路径穿越')
  let file = await safeFile(root, candidate)
  if (!file && !path.extname(decoded) && String(req.headers.accept || '').includes('text/html')) file = await safeFile(root, path.join(root, 'index.html'))
  if (!file) {
    if (decoded === '/' || !path.extname(decoded)) file = await safeFile(root, path.join(root, 'index.html'))
  }
  if (!file) return false
  const stat = fs.statSync(file)
  const hasWhitelist = frameAncestors.length > 0
  const contentSecurityPolicy = hasWhitelist
    ? `frame-ancestors 'self' ${frameAncestors.join(' ')}`
    : allowSameOrigin ? "frame-ancestors 'self'" : "frame-ancestors 'none'"
  const frameOptions = hasWhitelist ? {} : { 'X-Frame-Options': allowSameOrigin ? 'SAMEORIGIN' : 'DENY' }
  res.writeHead(200, {
    'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream',
    'Content-Length': stat.size,
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': contentSecurityPolicy,
    ...frameOptions,
    'Referrer-Policy': 'same-origin',
    'Cache-Control': path.basename(file) === 'index.html' ? 'no-cache' : 'public, max-age=3600',
  })
  if (req.method === 'HEAD') { res.end(); return true }
  await new Promise((resolve, reject) => {
    const stream = createReadStream(file)
    stream.on('error', reject)
    stream.on('end', resolve)
    stream.pipe(res)
  })
  return true
}

async function safeFile(root, candidate) {
  try {
    const real = fs.realpathSync.native(candidate)
    if (real !== root && !real.startsWith(`${root}${path.sep}`)) return null
    return fs.statSync(real).isFile() ? real : null
  } catch { return null }
}
