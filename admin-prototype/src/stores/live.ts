import { reactive } from 'vue'
import { isRealMode, workspacePollingIntervalMs } from '../config/runtime'
import {
  ApiError,
  apiFetch,
  clearCsrfToken,
  setCsrfToken,
} from '../services/api'
import {
  workspaceState,
  type ActivityItem,
  type AlertItem,
  type BackupTask,
  type BackupVersion,
  type RecoveryItem,
  type RetentionPolicy,
  type RunItem,
  type SessionItem,
  type StorageAccount,
  type WorkspaceNode,
} from './workspace'

export interface LiveUser {
  id: string
  name: string
  email: string
  role: string
}

export interface WorkspaceSnapshot {
  defaultBackupDirectory: string
  gateway?: WorkspaceSnapshotGateway | null
  profile: typeof workspaceState.profile
  nodes: WorkspaceNode[]
  accounts: StorageAccount[]
  tasks: BackupTask[]
  runs: RunItem[]
  versions: BackupVersion[]
  recovery: RecoveryItem[]
  retention: RetentionPolicy[]
  alerts: AlertItem[]
  sessions: SessionItem[]
  activities: ActivityItem[]
  channels: Array<(typeof workspaceState.channels)[number]>
  subscriptions: typeof workspaceState.subscriptions
}

interface WorkspaceSnapshotGateway {
  enabled: boolean
  localNodeId: string | null
  authorizedPaths: string[]
  storageAccountId: string | null
}

interface AuthenticatedResponse {
  user: LiveUser
  csrfToken: string
}

export const liveState = reactive({
  initialized: false,
  authenticated: false,
  user: null as LiveUser | null,
  authError: '',
  workspaceLoading: false,
  workspaceReady: false,
  workspaceError: '',
  lastSyncedAt: '',
  secretRevealPending: false,
  workspacePauseCount: 0,
})

export function pauseWorkspacePolling(): () => void {
  let active = true
  liveState.workspacePauseCount += 1
  return () => {
    if (!active) return
    active = false
    liveState.workspacePauseCount = Math.max(0, liveState.workspacePauseCount - 1)
  }
}

export function setSecretRevealPending(value: boolean) {
  liveState.secretRevealPending = value
}

let workspaceRequestSequence = 0
let sessionRequestSequence = 0
let sessionRequest: Promise<LiveUser | null> | null = null

export function liveErrorMessage(error: unknown, fallback = '请求未完成，请稍后重试。'): string {
  if (error instanceof ApiError || error instanceof Error) return error.message
  return fallback
}

/** Remove all prototype values before the first real workspace is rendered. */
export function resetWorkspaceState() {
  workspaceRequestSequence += 1
  workspaceState.defaultBackupDirectory = '/L2云备份'
  workspaceState.gateway = null
  Object.assign(workspaceState.profile, {
    name: '',
    email: '',
    organization: '',
    role: '',
    scope: '',
  })
  workspaceState.nodes = []
  workspaceState.accounts = []
  workspaceState.tasks = []
  workspaceState.runs = []
  workspaceState.versions = []
  workspaceState.recovery = []
  workspaceState.retention = []
  workspaceState.alerts = []
  workspaceState.sessions = []
  workspaceState.activities = []
  workspaceState.channels = []
  Object.assign(workspaceState.subscriptions, {
    success: false,
    failure: false,
    unknown: false,
    storage: false,
    recovery: false,
    quietStart: '',
    quietEnd: '',
  })
  liveState.workspaceLoading = false
  liveState.workspaceReady = false
  liveState.workspaceError = ''
  liveState.lastSyncedAt = ''
}

export function clearLiveSession() {
  sessionRequestSequence += 1
  sessionRequest = null
  liveState.initialized = false
  liveState.authenticated = false
  liveState.user = null
  liveState.authError = ''
  liveState.secretRevealPending = false
  clearCsrfToken()
  resetWorkspaceState()
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

const workspaceArrayFields = [
  'nodes',
  'accounts',
  'tasks',
  'runs',
  'versions',
  'recovery',
  'retention',
  'alerts',
  'sessions',
  'activities',
  'channels',
] as const

function assertWorkspaceSnapshot(snapshot: unknown): asserts snapshot is WorkspaceSnapshot {
  if (!isRecord(snapshot) || !isRecord(snapshot.profile) || !isRecord(snapshot.subscriptions)) {
    throw new ApiError('工作区快照缺少 profile 或 subscriptions。', 200, 'INVALID_WORKSPACE_SNAPSHOT')
  }
  if (typeof snapshot.defaultBackupDirectory !== 'string' || !snapshot.defaultBackupDirectory) {
    throw new ApiError('工作区快照缺少有效的 defaultBackupDirectory。', 200, 'INVALID_WORKSPACE_SNAPSHOT')
  }
  for (const field of workspaceArrayFields) {
    if (!Array.isArray(snapshot[field])) {
      throw new ApiError(`工作区快照字段 ${field} 必须是数组。`, 200, 'INVALID_WORKSPACE_SNAPSHOT')
    }
  }
}

function applyWorkspaceSnapshot(snapshot: WorkspaceSnapshot) {
  const roleLabels: Record<string, string> = {
    admin: '管理员',
    user: '普通用户',
  }
  workspaceState.defaultBackupDirectory = snapshot.defaultBackupDirectory
  workspaceState.gateway = snapshot.gateway && snapshot.gateway.enabled
    ? {
        enabled: true,
        localNodeId: snapshot.gateway.localNodeId ?? null,
        authorizedPaths: Array.isArray(snapshot.gateway.authorizedPaths) ? snapshot.gateway.authorizedPaths.slice() : [],
        storageAccountId: snapshot.gateway.storageAccountId ?? null,
      }
    : null
  Object.assign(workspaceState.profile, snapshot.profile, {
    role: roleLabels[snapshot.profile.role] ?? snapshot.profile.role,
  })
  workspaceState.nodes = snapshot.nodes.slice()
  workspaceState.accounts = snapshot.accounts.slice()
  workspaceState.tasks = snapshot.tasks.slice()
  workspaceState.runs = snapshot.runs.slice()
  workspaceState.versions = snapshot.versions.slice()
  workspaceState.recovery = snapshot.recovery.slice()
  workspaceState.retention = snapshot.retention.slice()
  workspaceState.alerts = snapshot.alerts.slice()
  workspaceState.sessions = snapshot.sessions.slice()
  workspaceState.activities = snapshot.activities.slice()
  workspaceState.channels = snapshot.channels.slice()
  Object.assign(workspaceState.subscriptions, snapshot.subscriptions)
}

/** Fetch and apply a real snapshot to the existing reactive workspaceState. */
export async function refreshWorkspace(): Promise<void> {
  if (!isRealMode) return

  const requestSequence = ++workspaceRequestSequence
  liveState.workspaceLoading = true
  liveState.workspaceError = ''
  try {
    const snapshot = await apiFetch<WorkspaceSnapshot>('/api/v1/workspace')
    assertWorkspaceSnapshot(snapshot)
    if (requestSequence !== workspaceRequestSequence) return
    applyWorkspaceSnapshot(snapshot)
    liveState.workspaceReady = true
    liveState.lastSyncedAt = new Date().toISOString()
  } catch (error) {
    if (requestSequence === workspaceRequestSequence) {
      liveState.workspaceError = liveErrorMessage(error, '真实工作区快照加载失败。')
    }
    throw error
  } finally {
    if (requestSequence === workspaceRequestSequence) liveState.workspaceLoading = false
  }
}

async function fetchLiveSession(requestSequence: number): Promise<LiveUser | null> {
  try {
    const result = await apiFetch<AuthenticatedResponse>('/api/v1/auth/me', { csrf: false })
    if (requestSequence !== sessionRequestSequence) return null
    setCsrfToken(result.csrfToken)
    liveState.user = result.user
    liveState.authenticated = true
    liveState.initialized = true
    liveState.authError = ''
    return result.user
  } catch (error) {
    if (requestSequence !== sessionRequestSequence) return null
    clearLiveSession()
    if (!(error instanceof ApiError && error.status === 401)) {
      liveState.authError = liveErrorMessage(error, '无法验证当前登录状态。')
    }
    return null
  }
}

/** Resolve /auth/me once per session; concurrent route guards share one call. */
export function ensureLiveSession(): Promise<LiveUser | null> {
  if (!isRealMode) return Promise.resolve(null)
  if (liveState.initialized) return Promise.resolve(liveState.user)
  if (sessionRequest) return sessionRequest

  const requestSequence = sessionRequestSequence
  const request = fetchLiveSession(requestSequence).finally(() => {
    if (sessionRequest === request) sessionRequest = null
  })
  sessionRequest = request
  return request
}

/** 邮箱 + 密码直接登录；成功响应即返回用户与 CSRF Token，不存在任何二次验证步骤。 */
export async function login(email: string, password: string): Promise<LiveUser> {
  liveState.authError = ''
  try {
    const result = await apiFetch<AuthenticatedResponse>('/api/v1/auth/login', {
      method: 'POST',
      json: { email, password },
      csrf: false,
    })
    if (!result.user || !result.csrfToken) {
      throw new ApiError('认证服务未返回有效的登录结果，请重试。', 200, 'INVALID_LOGIN_RESPONSE')
    }
    sessionRequestSequence += 1
    sessionRequest = null
    clearCsrfToken()
    setCsrfToken(result.csrfToken)
    resetWorkspaceState()
    liveState.user = result.user
    liveState.authenticated = true
    // The first protected navigation confirms the new cookie through /auth/me.
    liveState.initialized = false
    return result.user
  } catch (error) {
    liveState.authError = liveErrorMessage(error, '登录失败，请重试。')
    throw error
  }
}

export async function logoutLiveSession(): Promise<void> {
  try {
    await apiFetch<{ loggedOut: boolean }>('/api/v1/auth/logout', { method: 'POST' })
  } finally {
    clearLiveSession()
  }
}

/** Start non-overlapping workspace polling and return its cleanup function. */
export function startWorkspacePolling(intervalMs = workspacePollingIntervalMs): () => void {
  if (!isRealMode) return () => undefined

  let stopped = false
  let polling = false
  const timer = window.setInterval(() => {
    if (stopped || polling || liveState.secretRevealPending || liveState.workspacePauseCount > 0 || !liveState.authenticated) return
    polling = true
    void refreshWorkspace()
      .catch(() => undefined)
      .finally(() => { polling = false })
  }, intervalMs)

  return () => {
    stopped = true
    window.clearInterval(timer)
  }
}

// The shared store is initialized with DEMO values for the default mode.
// Clear them synchronously in Real mode, before any protected page can mount.
if (isRealMode) resetWorkspaceState()
