import type { SetupStatus } from '../types/setup'

/** Pure first-run routing policy, shared by the router and focused tests. */
export function resolveSetupRedirect(path: string, status: SetupStatus | null): '/setup' | '/login' | null {
  if (!status) return null
  if (status.needsSetup) return path === '/setup' ? null : '/setup'
  return path === '/setup' ? '/login' : null
}
