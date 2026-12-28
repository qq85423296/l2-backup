/**
 * 应用基路径工具（平台中立）。
 *
 * 公开核心支持把同一份前端构建部署在任意同源子路径下：构建时通过
 * `vite build --base /任意子路径/` 注入基路径，运行时统一从构建期
 * `import.meta.env.BASE_URL` 读取；默认独立根部署（base 为 `/`）时
 * 所有拼接结果与原行为完全一致。
 *
 * 约束：
 * - 静态资源引用由构建工具按 base 自动重写，本模块不处理；
 * - 路由、API、事件流、导出下载上传等应用内同源路径统一经本模块拼接，
 *   既不遗漏前缀（子路径下 404），也不产生双前缀；
 * - 外部绝对地址不参与拼接，由各调用方按自身契约校验协议与来源；
 * - 任何拼接结果仍是站内路径，不引入站外重定向或开放外域。
 */

/** 归一化基路径：仅接受以 `/` 开头的规范站内路径，结尾统一补 `/`。 */
export function normalizeAppBase(value: unknown): string {
  if (typeof value !== 'string') return '/'
  const path = value.trim()
  if (!path.startsWith('/') || path.includes('?') || path.includes('#')) return '/'
  const withoutTrailingSlash = path.endsWith('/') ? path.slice(0, -1) : path
  if (withoutTrailingSlash === '') return '/'
  const segments = withoutTrailingSlash.split('/')
  if (segments[0] !== '' || segments.slice(1).some(segment => segment === '' || segment === '.' || segment === '..')) {
    return '/'
  }
  return `${withoutTrailingSlash}/`
}

/** 构建注入的应用基路径；非构建环境（如 Node 单元测试）按独立根 `/` 处理。 */
export function currentAppBase(): string {
  try {
    return normalizeAppBase(import.meta.env.BASE_URL)
  } catch {
    return '/'
  }
}

/**
 * 以基路径拼接站内绝对路径（如 `/api/v1/...`）：
 * - 已带基路径前缀的输入原样返回，避免双前缀；
 * - 查询串与哈希保持不变；
 * - 非站内绝对路径（相对路径或外部绝对地址）原样返回，交由调用方校验。
 */
export function joinAppPath(base: unknown, path: string): string {
  const normalizedBase = normalizeAppBase(base)
  if (typeof path !== 'string' || !path.startsWith('/')) return path
  const trimmedBase = normalizedBase.slice(0, -1)
  if (!trimmedBase) return path
  const markerIndex = path.search(/[?#]/)
  const pathOnly = markerIndex === -1 ? path : path.slice(0, markerIndex)
  if (pathOnly === trimmedBase || pathOnly.startsWith(normalizedBase)) return path
  return `${normalizedBase}${path.slice(1)}`
}

/** 去除基路径前缀，还原应用内路由路径；未带前缀的输入原样返回。 */
export function stripAppBase(base: unknown, path: string): string {
  const normalizedBase = normalizeAppBase(base)
  if (typeof path !== 'string') return path
  const trimmedBase = normalizedBase.slice(0, -1)
  if (!trimmedBase) return path
  if (path === trimmedBase) return '/'
  if (path.startsWith(normalizedBase)) return path.slice(trimmedBase.length)
  return path
}

/** 运行时应用内同源路径（API、事件流、导出下载等）的统一拼接入口。 */
export function appPath(path: string, base: unknown = currentAppBase()): string {
  return joinAppPath(base, path)
}

/** 面向展示或安装命令的完整应用地址：站点源 + 基路径（无结尾斜杠）。 */
export function appRootUrl(origin: string, base: unknown = currentAppBase()): string {
  const normalizedBase = normalizeAppBase(base)
  return normalizedBase === '/' ? origin : `${origin}${normalizedBase.slice(0, -1)}`
}

/**
 * 登录后跳转白名单：仅接受同源、且去除基路径后位于工作台或管理端的地址，
 * 返回应用内路由路径（不含基路径，供路由跳转），杜绝开放外域与双前缀。
 */
export function safeWorkspaceRedirectPath(base: unknown, origin: string, value: unknown): string {
  const fallback = '/app/overview'
  if (typeof value !== 'string' || !value) return fallback
  let target: URL
  try {
    target = new URL(value, origin)
  } catch {
    return fallback
  }
  if (target.origin !== origin) return fallback
  const redirectPath = stripAppBase(base, target.pathname)
  const isWorkspacePath = redirectPath === '/app' || redirectPath.startsWith('/app/')
  const isAdminPath = redirectPath === '/admin' || redirectPath.startsWith('/admin/')
  if (!isWorkspacePath && !isAdminPath) return fallback
  return `${redirectPath}${target.search}${target.hash}`
}
