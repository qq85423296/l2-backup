export interface NodeInstallCommandInput {
  nodeId: string
  name: string
  allowRoot: string
  installDir: string
  dataDir: string
  token: string
}

export type NodeInstallPathField = 'allowRoot' | 'installDir' | 'dataDir'
export type NodeInstallPaths = Pick<NodeInstallCommandInput, NodeInstallPathField>
export type NodeInstallPathErrors = Partial<Record<NodeInstallPathField, string>>

export interface InstallationLogItem {
  time: string
  message: string
}

export interface InstallationLogsResult {
  items: InstallationLogItem[]
  registered: boolean
}

/** Quote one argument for a POSIX shell, including embedded single quotes. */
export function shellQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`
}

export function buildNodeInstallCommand(origin: string, input: NodeInstallCommandInput): string {
  const installerUrl = `${origin}/api/agent-installer/install.sh`
  return `curl -fsSL ${shellQuote(installerUrl)} | sudo bash -s -- --server ${shellQuote(origin)} --node-id ${shellQuote(input.nodeId)} --name ${shellQuote(input.name)} --allow-root ${shellQuote(input.allowRoot)} --install-dir ${shellQuote(input.installDir)} --data-dir ${shellQuote(input.dataDir)} --token ${shellQuote(input.token)}`
}

/** Require explicit, traversal-free POSIX paths before placing them in a command. */
export function validateNodeInstallPath(value: string): string {
  const path = value.trim()
  if (!path) return '请输入目录路径。'
  if (/[\u0000-\u001f\u007f\\]/.test(path)) return '路径不能包含控制字符或反斜杠。'
  if (!path.startsWith('/')) return '路径必须是以 / 开头的 POSIX 绝对路径。'
  if (path === '/') return '不能使用系统根目录 /。'
  if (path.split('/').some(segment => segment === '.' || segment === '..')) {
    return '路径不能包含 . 或 .. 路径段。'
  }
  return ''
}

export function validateNodeInstallPaths(paths: NodeInstallPaths): NodeInstallPathErrors {
  const errors: NodeInstallPathErrors = {}
  for (const field of ['allowRoot', 'installDir', 'dataDir'] as const) {
    const error = validateNodeInstallPath(paths[field])
    if (error) errors[field] = error
  }
  return errors
}

/** Logs are rendered with text interpolation; remove terminal control sequences too. */
export function sanitizeInstallationLogText(value: string): string {
  return value
    .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, '')
    .replace(/\u001b\][^\u0007]*(?:\u0007|\u001b\\)/g, '')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '')
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

export function parseInstallationLogs(value: unknown): InstallationLogsResult {
  if (!isRecord(value) || !Array.isArray(value.items) || typeof value.registered !== 'boolean') {
    throw new Error('安装日志响应缺少 items 或 registered。')
  }
  const items = value.items.map((item, index) => {
    const time = isRecord(item) && typeof item.time === 'string' ? item.time
      : isRecord(item) && typeof item.createdAt === 'string' ? item.createdAt : null
    if (!isRecord(item) || !time || typeof item.message !== 'string') {
      throw new Error(`安装日志第 ${index + 1} 条缺少有效的 time/createdAt 或 message。`)
    }
    return {
      time: sanitizeInstallationLogText(time),
      message: sanitizeInstallationLogText(item.message),
    }
  })
  return { items, registered: value.registered }
}
