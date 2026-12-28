export const setupCheckKeys = ['database', 'storage', 'agent', 'providers'] as const

export type SetupCheckKey = (typeof setupCheckKeys)[number]
export type SetupChecks = Record<SetupCheckKey, boolean>

/** Core services must pass. An empty node list is valid during first-run setup. */
export const requiredSetupCheckKeys = ['database', 'storage', 'providers'] as const

export interface SetupStatus {
  needsSetup: boolean
  setupToken?: string
  checks: SetupChecks
  authMode?: 'password' | 'gateway'
}

export interface AdminSetupInput {
  email: string
  name: string
  password: string
  passwordConfirm: string
}

export type AdminSetupErrors = Partial<Record<keyof AdminSetupInput, string>>

export interface SetupCompletion {
  completed: true
  loginUrl: '/login'
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

export function isSetupChecks(value: unknown): value is SetupChecks {
  return isRecord(value) && setupCheckKeys.every((key) => typeof value[key] === 'boolean')
}

export function parseSetupStatus(value: unknown): SetupStatus {
  if (!isRecord(value) || typeof value.needsSetup !== 'boolean' || !isSetupChecks(value.checks)) {
    throw new Error('初始化状态响应不完整，请重新检查。')
  }
  if (value.setupToken !== undefined && typeof value.setupToken !== 'string') {
    throw new Error('初始化状态响应不完整，请重新检查。')
  }
  if (value.authMode !== undefined && !['password', 'gateway'].includes(String(value.authMode))) {
    throw new Error('初始化状态响应不完整，请重新检查。')
  }
  if (value.needsSetup && !value.setupToken) {
    throw new Error('初始化状态暂不可用，请重新检查。')
  }

  return {
    needsSetup: value.needsSetup,
    ...(value.setupToken ? { setupToken: value.setupToken } : {}),
    ...(value.authMode === 'gateway' ? { authMode: 'gateway' as const } : {}),
    checks: {
      database: value.checks.database,
      storage: value.checks.storage,
      agent: value.checks.agent,
      providers: value.checks.providers,
    },
  }
}

export function parseSetupCompletion(value: unknown): SetupCompletion {
  if (!isRecord(value) || value.completed !== true) {
    throw new Error('初始化结果不完整，请稍后重试。')
  }
  if (value.loginUrl !== '/login') {
    throw new Error('初始化结果中的登录地址无效，请使用 /login 登录。')
  }

  return {
    completed: true,
    loginUrl: '/login',
  }
}

export function coreSetupChecksPass(checks: SetupChecks | null | undefined): boolean {
  return Boolean(checks && requiredSetupCheckKeys.every((key) => checks[key]))
}

export function validateAdminSetup(input: AdminSetupInput): AdminSetupErrors {
  const errors: AdminSetupErrors = {}
  const email = input.email.trim()
  const name = input.name.trim()

  if (!email) errors.email = '请输入管理员邮箱。'
  else if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    errors.email = '请输入有效的邮箱地址，例如 admin@example.com。'
  }

  if (!name) errors.name = '请输入管理员姓名。'
  else if (name.length > 64) errors.name = '管理员姓名不能超过 64 个字符。'

  if (!input.password) errors.password = '请设置登录密码。'
  else if (input.password.length < 6) errors.password = '密码至少需要 6 个字符。'
  else if (input.password.length > 1024) errors.password = '密码不能超过 1024 个字符。'

  if (!input.passwordConfirm) errors.passwordConfirm = '请再次输入登录密码。'
  else if (input.password !== input.passwordConfirm) errors.passwordConfirm = '两次输入的密码不一致，请重新确认。'

  return errors
}
