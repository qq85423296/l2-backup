import { currentAppBase, safeWorkspaceRedirectPath } from '../utils/app-path.ts'

export const isRealMode: boolean = import.meta.env.VITE_APP_MODE === 'real'

export const workspacePollingIntervalMs = 15_000

/** Only allow local workspace destinations after authentication. */
export function safeWorkspaceRedirect(value: unknown): string {
  return safeWorkspaceRedirectPath(currentAppBase(), window.location.origin, value)
}
