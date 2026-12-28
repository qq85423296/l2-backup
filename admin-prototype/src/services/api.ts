import { currentAppBase, joinAppPath, stripAppBase } from '../utils/app-path.ts'

export const AUTH_UNAUTHORIZED_EVENT = 'backup-center:unauthorized'

let csrfToken = ''
let sessionUserId: string | null = null
let sessionRevision = 0
let authenticatedSession: { csrfToken: string; userId: string } | null = null

export function setCsrfToken(token: string) {
  csrfToken = token
  sessionUserId = authenticatedSession?.csrfToken === token ? authenticatedSession.userId : null
}

export function clearCsrfToken() {
  csrfToken = ''
  sessionUserId = null
  sessionRevision += 1
}

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly requestId?: string
  readonly data?: unknown

  constructor(message: string, status = 0, code = 'REQUEST_FAILED', requestId?: string, data?: unknown) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.requestId = requestId
    this.data = data
  }
}

export interface ApiFetchOptions extends Omit<RequestInit, 'body'> {
  /** A value to serialize as the JSON request body. */
  json?: unknown
  /** A JSON string or a value to serialize as JSON. */
  body?: unknown
  /** Set to false for the pre-authentication login request. */
  csrf?: boolean
  /** Retry a mutation once after refreshing a rejected session CSRF token. */
  retryCsrf?: boolean
  /** 应用基路径覆盖（用于子路径部署回归）；缺省使用构建注入的应用基路径。 */
  baseUrl?: string
}

interface ApiEnvelope {
  code?: unknown
  message?: unknown
  data?: unknown
  requestId?: unknown
  error?: unknown
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function errorParts(payload: unknown) {
  const envelope = isRecord(payload) ? payload as ApiEnvelope : {}
  const nested = isRecord(envelope.error) ? envelope.error : {}
  const code = typeof envelope.code === 'string' && envelope.code !== 'OK'
    ? envelope.code
    : typeof nested.code === 'string' ? nested.code : undefined
  const message = typeof envelope.message === 'string'
    ? envelope.message
    : typeof nested.message === 'string' ? nested.message : undefined
  const requestId = typeof envelope.requestId === 'string' ? envelope.requestId : undefined
  return { code, message, requestId, data: envelope.data }
}

async function parsePayload(response: Response): Promise<unknown> {
  if (response.status === 204) return undefined
  const text = await response.text()
  if (!text) return undefined
  try {
    return JSON.parse(text) as unknown
  } catch {
    throw new ApiError('服务端返回了无效 JSON 响应。', response.status, 'INVALID_JSON_RESPONSE')
  }
}

function authenticatedSessionFrom(data: unknown) {
  if (!isRecord(data) || !isRecord(data.user) || typeof data.user.id !== 'string' || !data.user.id
    || typeof data.csrfToken !== 'string' || !data.csrfToken) return null
  return { csrfToken: data.csrfToken, userId: data.user.id }
}

let csrfRefresh: Promise<ReturnType<typeof authenticatedSessionFrom>> | null = null
async function refreshCsrfSession(baseUrl: string) {
  csrfRefresh ??= (async () => {
    try {
      const response = await fetch(joinAppPath(baseUrl, '/api/v1/auth/me'), {
        credentials: 'include', headers: { Accept: 'application/json' },
      })
      if (!response.ok) {
        if (response.status === 401) {
          clearCsrfToken()
          window.dispatchEvent(new CustomEvent(AUTH_UNAUTHORIZED_EVENT))
        }
        return null
      }
      const payload: unknown = await response.json()
      return isRecord(payload) && payload.code === 'OK' ? authenticatedSessionFrom(payload.data) : null
    } catch {
      return null
    } finally {
      csrfRefresh = null
    }
  })()
  return csrfRefresh
}

/**
 * Same-origin JSON API client. Successful calls return the envelope's data
 * directly; transport, HTTP and envelope failures all reject with ApiError.
 */
export async function apiFetch<T>(path: string, options: ApiFetchOptions = {}): Promise<T> {
  const base = options.baseUrl ?? currentAppBase()
  const target = new URL(joinAppPath(base, path), window.location.origin)
  if (target.origin !== window.location.origin) {
    throw new ApiError('API 请求只允许访问当前同源服务。', 0, 'CROSS_ORIGIN_REQUEST')
  }

  const {
    json,
    body: inputBody,
    csrf = true,
    retryCsrf = true,
    headers: inputHeaders,
    method: inputMethod = 'GET',
    ...requestInit
  } = options
  const method = inputMethod.toUpperCase()
  const requestUserId = sessionUserId
  const requestSessionRevision = sessionRevision
  const headers = new Headers(inputHeaders)
  headers.set('Accept', 'application/json')

  const hasBody = json !== undefined || inputBody !== undefined
  const requestPayload = json !== undefined ? json : inputBody
  let body: string | undefined
  if (hasBody) {
    body = typeof requestPayload === 'string' ? requestPayload : JSON.stringify(requestPayload)
    if (!headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  }

  if (csrf && !['GET', 'HEAD', 'OPTIONS'].includes(method) && csrfToken) {
    headers.set('X-CSRF-Token', csrfToken)
  }

  let response: Response
  try {
    response = await fetch(`${target.pathname}${target.search}`, {
      ...requestInit,
      method,
      headers,
      body,
      credentials: 'include',
    })
  } catch (error) {
    if (error instanceof ApiError) throw error
    throw new ApiError('无法连接认证或工作区服务，请检查网络后重试。', 0, 'NETWORK_ERROR')
  }

  const payload = await parsePayload(response)
  const parts = errorParts(payload)
  if (!response.ok) {
    if (retryCsrf && csrf && parts.code === 'CSRF_INVALID' && !['GET', 'HEAD', 'OPTIONS'].includes(method)) {
      const refreshedSession = await refreshCsrfSession(base)
      if (refreshedSession) {
        if (!requestUserId || refreshedSession.userId !== requestUserId
          || sessionUserId !== requestUserId || sessionRevision !== requestSessionRevision) {
          authenticatedSession = null
          clearCsrfToken()
          window.dispatchEvent(new CustomEvent(AUTH_UNAUTHORIZED_EVENT))
          throw new ApiError('登录会话已变化，请重新登录并确认操作。', 401, 'SESSION_CHANGED')
        }
        authenticatedSession = refreshedSession
        setCsrfToken(refreshedSession.csrfToken)
        return apiFetch<T>(path, { ...options, retryCsrf: false })
      }
    }
    const apiError = new ApiError(
      parts.message ?? `请求失败（HTTP ${response.status}）。`,
      response.status,
      parts.code ?? `HTTP_${response.status}`,
      parts.requestId,
      parts.data,
    )
    if (response.status === 401) window.dispatchEvent(new CustomEvent(AUTH_UNAUTHORIZED_EVENT))
    throw apiError
  }

  if (!isRecord(payload) || payload.code !== 'OK' || !('data' in payload)) {
    throw new ApiError(
      parts.message ?? '服务端响应不符合 API envelope 契约。',
      response.status,
      parts.code ?? 'INVALID_API_ENVELOPE',
      parts.requestId,
      parts.data,
    )
  }

  if (['/api/v1/auth/me', '/api/v1/auth/login'].includes(stripAppBase(base, target.pathname))) {
    authenticatedSession = authenticatedSessionFrom(payload.data)
  }
  return payload.data as T
}
