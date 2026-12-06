import { ApiError } from './errors.js'

export function success(res, requestId, data, status = 200, headers = {}) {
  sendJson(res, status, { code: 'OK', message: '操作成功', data, requestId }, headers)
}

export function errorResponse(res, requestId, error) {
  const status = error instanceof ApiError ? error.status : 500
  const code = error instanceof ApiError ? error.code : 'INTERNAL_ERROR'
  const message = error instanceof ApiError ? error.message : '服务器内部错误'
  const body = { code, message, error: { code, message }, requestId }
  if (error instanceof ApiError && error.details !== undefined) body.error.details = error.details
  sendJson(res, status, body)
}

export function sendJson(res, status, body, headers = {}) {
  const payload = JSON.stringify(body)
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    ...headers,
  })
  res.end(payload)
}

export async function readJson(req, maxBytes = 1024 * 1024) {
  const length = Number(req.headers['content-length'] || 0)
  if (length > maxBytes) throw new ApiError(413, 'BODY_TOO_LARGE', '请求体过大')
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > maxBytes) throw new ApiError(413, 'BODY_TOO_LARGE', '请求体过大')
    chunks.push(chunk)
  }
  if (!size) return {}
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')) } catch {
    throw new ApiError(400, 'INVALID_JSON', '请求体必须是有效 JSON')
  }
}

export function parseCookies(req) {
  const result = {}
  for (const item of String(req.headers.cookie || '').split(';')) {
    const separator = item.indexOf('=')
    if (separator < 0) continue
    const key = item.slice(0, separator).trim()
    try { result[key] = decodeURIComponent(item.slice(separator + 1).trim()) } catch { /* ignore malformed cookie */ }
  }
  return result
}

export function sessionCookie(token, secure, maxAgeSeconds) {
  return `control_session=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSeconds}${secure ? '; Secure' : ''}`
}

export function clearSessionCookie(secure) {
  return `control_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure ? '; Secure' : ''}`
}

export function assertSameOrigin(req, trustProxy = false) {
  const fetchSite = req.headers['sec-fetch-site']
  if (fetchSite && String(fetchSite).toLowerCase() !== 'same-origin') {
    throw new ApiError(403, 'CROSS_SITE_REQUEST', '拒绝跨站写请求')
  }
  const origin = req.headers.origin
  if (!origin) return
  const host = req.headers.host
  let parsed
  try { parsed = new URL(origin) } catch { throw new ApiError(403, 'INVALID_ORIGIN', 'Origin 无效') }
  const forwardedProtocol = trustProxy ? String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase() : ''
  const expectedProtocol = forwardedProtocol ? `${forwardedProtocol}:` : (req.socket.encrypted ? 'https:' : 'http:')
  if (!['http:', 'https:'].includes(expectedProtocol)) throw new ApiError(403, 'INVALID_ORIGIN', '转发协议无效')
  if (!host || parsed.host !== host || parsed.protocol !== expectedProtocol) {
    throw new ApiError(403, 'ORIGIN_MISMATCH', 'Origin 必须与当前服务同源')
  }
}

export function requestIp(req, trustProxy = false) {
  if (trustProxy) {
    const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()
    if (forwarded) return forwarded.slice(0, 200)
  }
  return req.socket.remoteAddress || ''
}

export function pathMatch(pathname, pattern) {
  const match = pathname.match(pattern)
  if (!match) return null
  try {
    return match.slice(1).map(decodeURIComponent)
  } catch {
    // Malformed percent-encoding must fail closed as a safe client error, not
    // escape as an uncaught URIError and become an anonymous 500.
    throw new ApiError(400, 'PATH_ENCODING_INVALID', '请求路径包含无效的百分号编码')
  }
}
