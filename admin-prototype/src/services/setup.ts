import { reactive } from 'vue'
import { ApiError, apiFetch } from './api'
import {
  parseSetupCompletion,
  parseSetupStatus,
  validateAdminSetup,
  type AdminSetupInput,
  type SetupCompletion,
  type SetupStatus,
} from '../types/setup'

export const setupState = reactive({
  status: null as SetupStatus | null,
  loading: false,
  error: '',
  completed: false,
})

let statusRequest: Promise<SetupStatus> | null = null

async function requestSetupStatus(): Promise<SetupStatus> {
  setupState.loading = true
  setupState.error = ''
  try {
    const status = parseSetupStatus(await apiFetch<unknown>('/api/setup/status', { csrf: false }))
    setupState.status = status
    setupState.completed = !status.needsSetup
    return status
  } catch (error) {
    setupState.error = '暂时无法完成环境检查，请确认服务已启动后重试。'
    throw error
  } finally {
    setupState.loading = false
  }
}

/** Concurrent guards and the setup page share one status request. */
export function getSetupStatus(force = false): Promise<SetupStatus> {
  if (!force && setupState.status) return Promise.resolve(setupState.status)
  if (statusRequest) return statusRequest

  const request = requestSetupStatus().finally(() => {
    if (statusRequest === request) statusRequest = null
  })
  statusRequest = request
  return request
}

function markSetupCompleted() {
  setupState.completed = true
  if (setupState.status) {
    setupState.status.needsSetup = false
    delete setupState.status.setupToken
  }
}

export async function completeSetup(input: AdminSetupInput): Promise<SetupCompletion> {
  if (Object.keys(validateAdminSetup(input)).length) {
    throw new ApiError('请检查管理员账号信息后重试。', 400, 'INVALID_ADMIN_SETUP')
  }
  const setupToken = setupState.status?.setupToken
  if (!setupToken || setupState.completed) {
    throw new ApiError('当前初始化页面已失效，请返回环境检查后重试。', 409, 'SETUP_STATE_UNAVAILABLE')
  }

  const result = parseSetupCompletion(await apiFetch<unknown>('/api/setup/complete', {
    method: 'POST',
    json: {
      setupToken,
      email: input.email.trim(),
      name: input.name.trim(),
      password: input.password,
      passwordConfirm: input.passwordConfirm,
    },
    csrf: false,
  }))
  markSetupCompleted()
  return result
}

/** Setup API messages are explicitly safe for display; never stringify payloads. */
export function setupErrorMessage(error: unknown, fallback: string): string {
  return error instanceof ApiError || error instanceof Error ? error.message : fallback
}
