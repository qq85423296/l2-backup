export const isRealMode: boolean = import.meta.env.VITE_APP_MODE === 'real'

export const workspacePollingIntervalMs = 15_000

/** Only allow local workspace destinations after authentication. */
export function safeWorkspaceRedirect(value: unknown): string {
  const fallback = '/app/overview'
  if (typeof value !== 'string' || !value) return fallback

  try {
    const target = new URL(value, window.location.origin)
    const isWorkspacePath = target.pathname === '/app' || target.pathname.startsWith('/app/')
    const isAdminPath = target.pathname === '/admin' || target.pathname.startsWith('/admin/')
    if (target.origin !== window.location.origin || (!isWorkspacePath && !isAdminPath)) return fallback
    return `${target.pathname}${target.search}${target.hash}`
  } catch {
    return fallback
  }
}
