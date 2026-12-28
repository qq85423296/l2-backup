import path from 'node:path'
import { fileURLToPath } from 'node:url'

const serverRoot = fileURLToPath(new URL('..', import.meta.url))

// 官方发布源与受信公钥默认值（公钥可公开；私钥仅保存在私有签名环境）。
// 任何部署开箱即可“检查更新”；环境变量仍可显式覆盖或置空以禁用。
const DEFAULT_UPDATE_FEED_URL = 'https://gitee.com/zhpjuyun/l2-backup/raw/main/releases/latest.json'
const DEFAULT_UPDATE_PUBLIC_KEY = 'pzVJw3DUczEz4Kai4pDzze4mqgD+q26TVwAJOPft41Y='

function booleanEnv(value, fallback = false, name = 'COOKIE_SECURE') {
  if (value === undefined || value === '') return fallback
  if (['1', 'true', 'yes', 'on'].includes(String(value).toLowerCase())) return true
  if (['0', 'false', 'no', 'off'].includes(String(value).toLowerCase())) return false
  throw new Error(`${name} 必须是 true 或 false`)
}

function integerEnv(value, fallback, name, min, max) {
  const number = value === undefined || value === '' ? fallback : Number(value)
  if (!Number.isSafeInteger(number) || number < min || number > max) throw new Error(`${name} 必须是 ${min}–${max} 的整数`)
  return number
}

function listEnv(value) {
  return String(value || '').split(',').map(item => item.trim()).filter(Boolean)
}

function githubUrlEnv(value) {
  const text = String(value || '').trim()
  if (!text) return ''
  let url
  try { url = new URL(text) } catch { throw new Error('UPDATE_GITHUB_URL 必须是有效 GitHub HTTPS URL') }
  if (url.protocol !== 'https:' || url.hostname !== 'github.com' || url.username || url.password || url.hash) {
    throw new Error('UPDATE_GITHUB_URL 只允许无凭据的 https://github.com/ 地址')
  }
  return url.href
}

function giteeUrlEnv(value) {
  const text = String(value || '').trim()
  if (!text) return ''
  let url
  try { url = new URL(text) } catch { throw new Error('UPDATE_GITEE_URL 必须是有效 Gitee HTTPS URL') }
  if (url.protocol !== 'https:' || url.hostname !== 'gitee.com' || url.username || url.password || url.hash) {
    throw new Error('UPDATE_GITEE_URL 只允许无凭据的 https://gitee.com/ 地址')
  }
  return url.href
}

function commandEnv(value, name) {
  const text = String(value || '').trim()
  if (!text) return []
  let parsed
  try { parsed = JSON.parse(text) } catch { throw new Error(`${name} 必须是绝对可执行文件及参数组成的 JSON 数组`) }
  if (!Array.isArray(parsed) || !parsed.length || parsed.length > 32
    || parsed.some(item => typeof item !== 'string' || !item || item.length > 4096 || item.includes('\0'))
    || !path.isAbsolute(parsed[0])) throw new Error(`${name} 必须是绝对可执行文件及参数组成的 JSON 数组`)
  return parsed
}

function updateInstallModeEnv(value) {
  const mode = String(value || 'source')
  if (!['source', 'systemd', 'container'].includes(mode)) throw new Error('UPDATE_INSTALL_MODE 仅支持 source、systemd 或 container')
  return mode
}

function gatewayHeaderEnv(value, fallback, name) {
  const header = String(value || fallback).trim().toLowerCase()
  if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(header)) throw new Error(`${name} 必须是有效的 HTTP Header 名称`)
  return header
}

export function loadConfig(env = process.env) {
  const production = env.NODE_ENV === 'production'
  const cookieSecure = booleanEnv(env.COOKIE_SECURE, production)
  const trustProxy = booleanEnv(env.TRUST_PROXY, false, 'TRUST_PROXY')
  const setupMode = booleanEnv(env.SETUP_MODE, false, 'SETUP_MODE')
  const gatewayMode = booleanEnv(env.L2_GATEWAY_MODE, false, 'L2_GATEWAY_MODE')
  if (production && !cookieSecure) throw new Error('生产环境必须设置 COOKIE_SECURE=true')
  const rawGatewaySocket = typeof env.L2_GATEWAY_SOCKET === 'string' ? env.L2_GATEWAY_SOCKET : ''
  const gatewaySocket = rawGatewaySocket.startsWith('\0') ? rawGatewaySocket : rawGatewaySocket.trim()
  const abstractGatewaySocket = gatewaySocket.startsWith('\0')
  if (gatewayMode) {
    if (abstractGatewaySocket) {
      if (gatewaySocket.length < 2 || gatewaySocket.length > 100 || gatewaySocket.includes('/')) {
        throw new Error('L2_GATEWAY_SOCKET 抽象套接字名称无效')
      }
    } else if (!gatewaySocket || !path.isAbsolute(gatewaySocket) || gatewaySocket.includes('\0')) {
      throw new Error('网关模式必须设置绝对路径 L2_GATEWAY_SOCKET')
    }
    if (setupMode) throw new Error('网关模式与首次初始化模式不能同时启用')
  } else if (gatewaySocket) {
    throw new Error('未启用 L2_GATEWAY_MODE 时不能配置 L2_GATEWAY_SOCKET')
  }
  const gatewayPrefix = String(env.L2_GATEWAY_PREFIX || '').trim().replace(/\/+$/, '')
  if (gatewayPrefix && (!gatewayPrefix.startsWith('/') || gatewayPrefix.includes('\0') || gatewayPrefix.includes('..'))) {
    throw new Error('L2_GATEWAY_PREFIX 必须是以 / 开头的安全路径前缀')
  }
  const rawGatewayApiSocket = typeof env.L2_GATEWAY_API_SOCKET === 'string' ? env.L2_GATEWAY_API_SOCKET : ''
  const gatewayApiSocket = rawGatewayApiSocket.startsWith('\0') ? rawGatewayApiSocket : rawGatewayApiSocket.trim()
  if (gatewayApiSocket && !gatewayApiSocket.startsWith('\0')
    && (!path.isAbsolute(gatewayApiSocket) || gatewayApiSocket.includes('\0'))) {
    throw new Error('L2_GATEWAY_API_SOCKET 必须是绝对路径')
  }
  const gatewaySource = String(env.L2_GATEWAY_SOURCE || 'gateway').trim()
  if (!/^[a-z][a-z0-9_-]{0,63}$/.test(gatewaySource)) throw new Error('L2_GATEWAY_SOURCE 格式无效')
  const gatewayFoldersRequest = String(env.L2_GATEWAY_FOLDERS_REQUEST || 'folders.list').trim()
  const gatewayAclRequest = String(env.L2_GATEWAY_ACL_REQUEST || 'acl.check').trim()
  for (const [value, name] of [[gatewayFoldersRequest, 'L2_GATEWAY_FOLDERS_REQUEST'], [gatewayAclRequest, 'L2_GATEWAY_ACL_REQUEST']]) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value)) throw new Error(`${name} 格式无效`)
  }
  const port = Number(env.PORT || 8080)
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('PORT 无效')
  const sourceRoots = String(env.BOOTSTRAP_SOURCE_ROOTS || '/srv/backup')
    .split(',').map(item => item.trim()).filter(Boolean)
  if (!sourceRoots.length || sourceRoots.some(root => !path.isAbsolute(root) || root.includes('\0'))) {
    throw new Error('BOOTSTRAP_SOURCE_ROOTS 必须是逗号分隔的绝对路径')
  }
  const repositoryRoot = env.BOOTSTRAP_REPOSITORY_ROOT || '/repository'
  if (!path.isAbsolute(repositoryRoot) || repositoryRoot.includes('\0')) throw new Error('BOOTSTRAP_REPOSITORY_ROOT 必须是绝对路径')
  const bootstrapNodeId = env.BOOTSTRAP_NODE_ID || 'mvp-agent'
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(bootstrapNodeId)) throw new Error('BOOTSTRAP_NODE_ID 必须是 1–64 位安全 ID 字符')
  const frameAncestors = String(env.CONTROL_FRAME_ANCESTORS || '').split(/\s+/).filter(Boolean)
  for (const origin of frameAncestors) {
    let parsed
    try { parsed = new URL(origin) } catch { throw new Error('CONTROL_FRAME_ANCESTORS 必须是有效的 HTTP(S) 来源') }
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.origin !== origin) {
      throw new Error('CONTROL_FRAME_ANCESTORS 只能包含不带路径、凭据或通配符的 HTTP(S) 来源')
    }
  }
  const dbPath = env.CONTROL_DB_PATH === ':memory:' ? ':memory:' : path.resolve(env.CONTROL_DB_PATH || path.join(serverRoot, 'data', 'control.db'))
  const dataDir = dbPath === ':memory:' ? path.join(serverRoot, 'data') : path.dirname(dbPath)
  // Runtime agent distribution archives the exact imported ZIP bytes in a private
  // directory that is never web-served and never inside the loader's plugin root.
  const pluginDir = path.resolve(env.L2_PLUGIN_DIR || path.resolve(dataDir, '..', 'plugins'))
  const pluginArchiveDir = path.resolve(env.L2_PLUGIN_ARCHIVE_DIR || path.join(path.dirname(pluginDir), 'plugin-archives'))
  return {
    production,
    host: env.HOST || '0.0.0.0',
    port,
    dbPath,
    pluginDir,
    pluginArchiveDir,
    pluginTrustedPublicKeys: env.PLUGIN_TRUSTED_PUBLIC_KEYS || '',
    pluginTrustedKeysPath: path.join(dataDir, 'plugin-trusted-public-keys.json'),
    installerArtifactDir: path.resolve(env.INSTALLER_ARTIFACT_DIR || path.join(serverRoot, 'assets', 'installers')),
    updateCoreRoot: path.resolve(env.UPDATE_CORE_ROOT || path.join(serverRoot, '..')),
    updateStateDir: path.resolve(env.UPDATE_STATE_DIR || path.join(dataDir, 'updates')),
    updateUpdaterPath: path.resolve(env.UPDATE_UPDATER_PATH || path.join(serverRoot, '..', 'scripts', 'apply-core-update.mjs')),
    updateFeedUrl: String(env.UPDATE_FEED_URL ?? DEFAULT_UPDATE_FEED_URL).trim(),
    updateTrustedFeeds: listEnv(env.UPDATE_TRUSTED_FEEDS),
    updateTrustedOrigins: listEnv(env.UPDATE_TRUSTED_ORIGINS),
    updatePublicKey: env.UPDATE_PUBLIC_KEY ?? DEFAULT_UPDATE_PUBLIC_KEY,
    updateGithubUrl: githubUrlEnv(env.UPDATE_GITHUB_URL),
    updateGiteeUrl: giteeUrlEnv(env.UPDATE_GITEE_URL || 'https://gitee.com/zhpjuyun/l2-backup'),
    updateHealthUrl: String(env.UPDATE_HEALTH_URL || '').trim(),
    updateInstallMode: updateInstallModeEnv(env.UPDATE_INSTALL_MODE),
    updateHostRequestDir: env.UPDATE_HOST_REQUEST_DIR ? path.resolve(env.UPDATE_HOST_REQUEST_DIR) : '',
    updateRestartCommand: commandEnv(env.UPDATE_RESTART_COMMAND_JSON, 'UPDATE_RESTART_COMMAND_JSON'),
    updateStopCommand: commandEnv(env.UPDATE_STOP_COMMAND_JSON, 'UPDATE_STOP_COMMAND_JSON'),
    updateMaxFeedBytes: integerEnv(env.UPDATE_MAX_FEED_BYTES, 256 * 1024, 'UPDATE_MAX_FEED_BYTES', 1024, 4 * 1024 * 1024),
    updateMaxPackageBytes: integerEnv(env.UPDATE_MAX_PACKAGE_BYTES, 64 * 1024 * 1024, 'UPDATE_MAX_PACKAGE_BYTES', 1024, 512 * 1024 * 1024),
    updateMaxUnpackedBytes: integerEnv(env.UPDATE_MAX_UNPACKED_BYTES, 128 * 1024 * 1024, 'UPDATE_MAX_UNPACKED_BYTES', 4096, 1024 * 1024 * 1024),
    updateMaxFiles: integerEnv(env.UPDATE_MAX_FILES, 4096, 'UPDATE_MAX_FILES', 1, 10000),
    updateTimeoutMs: integerEnv(env.UPDATE_TIMEOUT_MS, 20000, 'UPDATE_TIMEOUT_MS', 100, 120000),
    updateHealthTimeoutMs: integerEnv(env.UPDATE_HEALTH_TIMEOUT_MS, 90000, 'UPDATE_HEALTH_TIMEOUT_MS', 1, 600000),
    updateHealthIntervalMs: integerEnv(env.UPDATE_HEALTH_INTERVAL_MS, 1000, 'UPDATE_HEALTH_INTERVAL_MS', 1, 10000),
    publicDir: env.PUBLIC_DIR ? path.resolve(env.PUBLIC_DIR) : '',
    cookieSecure,
    trustProxy,
    setupMode,
    gatewayMode,
    gatewaySocket,
    gatewayPrefix,
    gatewayAppName: String(env.L2_GATEWAY_APP_NAME || 'l2-backup').trim().slice(0, 100) || 'l2-backup',
    gatewaySource,
    gatewayFoldersRequest,
    gatewayAclRequest,
    gatewayUidHeader: gatewayHeaderEnv(env.L2_GATEWAY_UID_HEADER, 'x-gateway-user-id', 'L2_GATEWAY_UID_HEADER'),
    gatewayUsernameHeader: gatewayHeaderEnv(env.L2_GATEWAY_USERNAME_HEADER, 'x-gateway-username', 'L2_GATEWAY_USERNAME_HEADER'),
    gatewayAdminHeader: gatewayHeaderEnv(env.L2_GATEWAY_ADMIN_HEADER, 'x-gateway-admin', 'L2_GATEWAY_ADMIN_HEADER'),
    gatewayApiSocket,
    gatewayApiTimeoutMs: integerEnv(env.L2_GATEWAY_API_TIMEOUT_MS, 10000, 'L2_GATEWAY_API_TIMEOUT_MS', 100, 120000),
    gatewayRefreshIntervalMs: integerEnv(env.L2_GATEWAY_REFRESH_INTERVAL_MS, 30000, 'L2_GATEWAY_REFRESH_INTERVAL_MS', 1000, 3600000),
    frameAncestors,
    adminEmail: String(env.ADMIN_EMAIL || 'admin@localhost').trim().toLowerCase(),
    adminPassword: env.ADMIN_PASSWORD || '',
    bootstrapAgentToken: env.BOOTSTRAP_AGENT_TOKEN || '',
    sourceRoots,
    repositoryRoot,
    bootstrapNodeId,
    sessionTtlMs: Number(env.SESSION_TTL_MS || 12 * 60 * 60 * 1000),
    schedulerIntervalMs: Number(env.SCHEDULER_INTERVAL_MS || 15000),
    smtpUrl: env.CONTROL_SMTP_URL || '',
    smtpFrom: env.CONTROL_SMTP_FROM || '',
    smtpAllowPlaintext: booleanEnv(env.CONTROL_SMTP_ALLOW_PLAINTEXT, false, 'CONTROL_SMTP_ALLOW_PLAINTEXT'),
    smtpTlsRejectUnauthorized: booleanEnv(env.CONTROL_SMTP_TLS_REJECT_UNAUTHORIZED, true, 'CONTROL_SMTP_TLS_REJECT_UNAUTHORIZED'),
    smtpTimeoutMs: Number(env.CONTROL_SMTP_TIMEOUT_MS || 10000),
    apprisePython: env.APPRISE_PYTHON || 'python3',
    controlBackupKey: env.CONTROL_BACKUP_KEY || '',
    controlBackupDir: env.CONTROL_BACKUP_DIR
      ? path.resolve(env.CONTROL_BACKUP_DIR)
      : path.join(path.dirname(path.resolve(env.CONTROL_DB_PATH || path.join(serverRoot, 'data', 'control.db'))), 'backups'),
  }
}
