import path from 'node:path';
import { existsSync, lstatSync, readFileSync } from 'node:fs';
import { AgentError } from './errors.js';
import { parseMasterKey } from './crypto.js';
import { assertRelativePath } from './paths.js';
import { listCloudDrivePluginIds } from './plugins/registry.js';
import { pluginEnvPrefix, readPluginLocalConfig } from './plugins/local-http.js';
import { DIRECT_AUTH_MODE } from './plugins/direct-runtime.js';

// Agent 版本来自包清单，禁止硬编码，侧栏诊断显示真实版本。
const AGENT_PACKAGE_VERSION = (() => {
  try {
    const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
    return typeof manifest.version === 'string' && manifest.version ? manifest.version : 'unknown';
  } catch {
    return 'unknown';
  }
})();

function required(value, name) {
  if (typeof value !== 'string' || value.trim() === '') throw new AgentError('INVALID_CONFIG', `缺少环境变量 ${name}`);
  return value;
}

function readEnrollmentToken(env, stateDir) {
  const file = env.AGENT_ENROLLMENT_TOKEN_FILE;
  if (!file) return env.AGENT_ENROLLMENT_TOKEN || '';
  if (typeof file !== 'string' || !path.isAbsolute(file) || file.includes('\0')) {
    throw new AgentError('INVALID_CONFIG', 'AGENT_ENROLLMENT_TOKEN_FILE 必须是绝对路径');
  }
  let stat;
  try { stat = lstatSync(file); } catch {
    // A one-time token file is only needed for the first enrollment. Existing
    // identity.json is the durable proof used after the temporary file is gone.
    if (existsSync(path.join(stateDir, 'identity.json'))) return '';
    throw new AgentError('INVALID_CONFIG', '注册令牌文件不存在或不可读');
  }
  if (!stat.isFile() || stat.isSymbolicLink() || (stat.mode & 0o077) !== 0) {
    throw new AgentError('INVALID_CONFIG', '注册令牌文件必须是权限 0600 的普通文件');
  }
  let token;
  try { token = readFileSync(file, 'utf8').trim(); } catch { throw new AgentError('INVALID_CONFIG', '注册令牌文件读取失败'); }
  if (!/^[A-Za-z0-9_-]{20,512}$/.test(token)) throw new AgentError('INVALID_CONFIG', '注册令牌文件内容无效');
  return token;
}

function parseRoots(value) {
  const input = required(value, 'AGENT_SOURCE_ROOTS').trim();
  if (input.startsWith('[')) {
    let parsed;
    try { parsed = JSON.parse(input); } catch (error) { throw new AgentError('INVALID_CONFIG', 'AGENT_SOURCE_ROOTS JSON 无效', { cause: error }); }
    if (!Array.isArray(parsed)) throw new AgentError('INVALID_CONFIG', 'AGENT_SOURCE_ROOTS 必须是数组或路径分隔符列表');
    return parsed;
  }
  return input.split(path.delimiter).filter(Boolean);
}

const DEFAULT_INCLUDE = ['**/*'];
const DEFAULT_WATCH_DEBOUNCE_MS = 1000;
const MAX_STABLE_WINDOW_MS = 86_400_000;
const MAX_WATCH_DEBOUNCE_MS = 3_600_000;
// 运行级自动重试总时限默认 30 分钟：从第一次可重试失败起累计已耗时与计划
// 退避；只约束重试窗口，不中断进行中的长文件操作。可用
// AGENT_BACKUP_RETRY_TOTAL_MS=0 显式关闭（次数与退避仍有限）。
export const DEFAULT_BACKUP_RETRY_TOTAL_MS = 30 * 60_000;

function normalizePatterns(value, fallback, name) {
  const patterns = value === undefined ? fallback : value;
  if (!Array.isArray(patterns) || patterns.length > 1000) {
    throw new AgentError('INVALID_CONFIG', `filters.${name} 必须是最多 1000 项的 glob 数组`);
  }
  return patterns.map((pattern) => {
    try {
      if (typeof pattern !== 'string' || pattern.length > 1024) throw new Error('pattern length');
      assertRelativePath(pattern, `filters.${name}`);
    } catch (error) {
      throw new AgentError('INVALID_CONFIG', `filters.${name} 包含不安全或无效的 POSIX glob`, { cause: error });
    }
    return pattern;
  });
}

/** Validate the optional task filter contract without adding watch-only keys to backups. */
export function normalizeFilters(filters = {}) {
  if (!filters || typeof filters !== 'object' || Array.isArray(filters)) {
    throw new AgentError('INVALID_CONFIG', 'filters 必须是对象');
  }
  const maxFileSizeBytes = filters.maxFileSizeBytes ?? null;
  if (maxFileSizeBytes !== null && (!Number.isSafeInteger(maxFileSizeBytes) || maxFileSizeBytes < 0)) {
    throw new AgentError('INVALID_CONFIG', 'filters.maxFileSizeBytes 必须是非负安全整数');
  }
  const stableWindowMs = filters.stableWindowMs ?? 0;
  if (!Number.isSafeInteger(stableWindowMs) || stableWindowMs < 0 || stableWindowMs > MAX_STABLE_WINDOW_MS) {
    throw new AgentError('INVALID_CONFIG', `filters.stableWindowMs 必须在 0..${MAX_STABLE_WINDOW_MS} 之间`);
  }
  const watchDebounceMs = filters.watchDebounceMs ?? DEFAULT_WATCH_DEBOUNCE_MS;
  if (!Number.isSafeInteger(watchDebounceMs) || watchDebounceMs < 1000 || watchDebounceMs > MAX_WATCH_DEBOUNCE_MS) {
    throw new AgentError('INVALID_CONFIG', `filters.watchDebounceMs 必须在 1000..${MAX_WATCH_DEBOUNCE_MS} 之间`);
  }
  if (filters.watchEnabled !== undefined && typeof filters.watchEnabled !== 'boolean') {
    throw new AgentError('INVALID_CONFIG', 'filters.watchEnabled 必须是布尔值');
  }
  return {
    include: normalizePatterns(filters.include, DEFAULT_INCLUDE, 'include'),
    exclude: normalizePatterns(filters.exclude, [], 'exclude'),
    maxFileSizeBytes,
    stableWindowMs,
    watchEnabled: filters.watchEnabled ?? false,
    watchDebounceMs,
  };
}

function compileSegment(segment) {
  const pattern = Array.from(segment);
  return (value) => {
    const input = Array.from(value);
    let patternIndex = 0;
    let inputIndex = 0;
    let starIndex = -1;
    let starInputIndex = 0;
    while (inputIndex < input.length) {
      if (patternIndex < pattern.length
        && (pattern[patternIndex] === '?' || pattern[patternIndex] === input[inputIndex])) {
        patternIndex += 1;
        inputIndex += 1;
      } else if (patternIndex < pattern.length && pattern[patternIndex] === '*') {
        starIndex = patternIndex;
        starInputIndex = inputIndex;
        patternIndex += 1;
      } else if (starIndex >= 0) {
        patternIndex = starIndex + 1;
        starInputIndex += 1;
        inputIndex = starInputIndex;
      } else {
        return false;
      }
    }
    while (patternIndex < pattern.length && pattern[patternIndex] === '*') patternIndex += 1;
    return patternIndex === pattern.length;
  };
}

/**
 * Compile a dependency-free, full-path glob. A ** segment crosses directories,
 * including zero directories; * and ? never cross '/'. Matching uses a bounded
 * dynamic-programming table rather than backtracking or user-supplied RegExp.
 */
export function compileGlob(pattern) {
  normalizePatterns([pattern], undefined, 'include');
  const segments = pattern.split('/').map((segment) => segment === '**' ? null : compileSegment(segment));
  return (relativePath) => {
    assertRelativePath(relativePath, 'glob 匹配路径');
    const parts = relativePath.split('/');
    let previous = Array.from({ length: parts.length + 1 }, (_, index) => index === parts.length);
    for (let patternIndex = segments.length - 1; patternIndex >= 0; patternIndex -= 1) {
      const current = Array(parts.length + 1).fill(false);
      if (segments[patternIndex] === null) {
        current[parts.length] = previous[parts.length];
        for (let pathIndex = parts.length - 1; pathIndex >= 0; pathIndex -= 1) {
          current[pathIndex] = previous[pathIndex] || current[pathIndex + 1];
        }
      } else {
        for (let pathIndex = parts.length - 1; pathIndex >= 0; pathIndex -= 1) {
          current[pathIndex] = previous[pathIndex + 1] && segments[patternIndex](parts[pathIndex]);
        }
      }
      previous = current;
    }
    return previous[0];
  };
}

export function matchesAnyGlob(patterns, relativePath) {
  return patterns.some((pattern) => compileGlob(pattern)(relativePath));
}

const LEGACY_PROVIDERS = ['local-fs'];
// External signed plugins initialize before this function is called. Resolve the
// allowlist at call time instead of freezing private built-ins at module import.
function providerIds(registry) {
  return [...LEGACY_PROVIDERS, ...(registry ? registry.ids() : listCloudDrivePluginIds())];
}

function directOptions(value) {
  if (value === undefined || value === '') return {};
  if (typeof value !== 'string' || value.length > 65_536) {
    throw new AgentError('INVALID_CONFIG', 'DIRECT_OPTIONS_JSON 必须是至多 64 KiB 的 JSON 对象');
  }
  let parsed;
  try { parsed = JSON.parse(value); } catch {
    throw new AgentError('INVALID_CONFIG', 'DIRECT_OPTIONS_JSON 不是有效 JSON');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new AgentError('INVALID_CONFIG', 'DIRECT_OPTIONS_JSON 必须是 JSON 对象');
  }
  const forbidden = new Set([
    'account', 'token', 'extra', 'credential', 'fetchImpl', 'now', 'spoolDir', 'socketPath', 'uid',
  ]);
  const visit = (record, depth = 0) => {
    if (depth > 16) throw new AgentError('INVALID_CONFIG', 'DIRECT_OPTIONS_JSON 结构过深');
    if (!record || typeof record !== 'object') return;
    for (const key of Object.keys(record)) {
      if (forbidden.has(key) || ['__proto__', 'prototype', 'constructor'].includes(key)) {
        throw new AgentError('INVALID_CONFIG', 'DIRECT_OPTIONS_JSON 包含禁止的传输或凭据字段');
      }
      visit(record[key], depth + 1);
    }
  };
  visit(parsed);
  return parsed;
}

function booleanEnv(value, fallback, name) {
  if (value === undefined || value === '') return fallback;
  if (['1', 'true', 'yes', 'on'].includes(String(value).toLowerCase())) return true;
  if (['0', 'false', 'no', 'off'].includes(String(value).toLowerCase())) return false;
  throw new AgentError('INVALID_CONFIG', `${name} 必须是布尔值`);
}

export function readDirectPluginOptions(provider, env = process.env) {
  const prefix = pluginEnvPrefix(provider);
  const configuredDirectOptions = directOptions(env[`${prefix}_DIRECT_OPTIONS_JSON`]);
  return configuredDirectOptions;
}

function readConfiguredPlugin(provider, env, stateDir) {
  const prefix = pluginEnvPrefix(provider);
  const authMode = env[`${prefix}_AUTH_MODE`] || 'local-app';
  if (!['local-app', DIRECT_AUTH_MODE].includes(authMode)) {
    throw new AgentError('INVALID_CONFIG', `${prefix}_AUTH_MODE 仅支持 local-app 或 ${DIRECT_AUTH_MODE}`);
  }
  if (authMode !== DIRECT_AUTH_MODE) return { id: provider, ...readPluginLocalConfig(provider, env) };
  const enabled = env[`${prefix}_ENABLED`] === 'true';
  const spoolDir = path.resolve(env.AGENT_SPOOL_DIR || path.join(stateDir, 'spool', provider));
  if (!path.isAbsolute(spoolDir)) throw new AgentError('INVALID_CONFIG', 'AGENT_SPOOL_DIR 必须是绝对路径');
  const configuredDirectOptions = readDirectPluginOptions(provider, env);
  return {
    id: provider,
    enabled,
    authMode: DIRECT_AUTH_MODE,
    spoolDir,
    directOptions: configuredDirectOptions,
  };
}

function defaultInstallDir() {
  // 运行入口形如 <INSTALL_DIR>/agent/src/index.js；推导失败时返回空串，
  // 卸载命令将如实报告缺少程序目录而不是猜测路径。
  const entry = process.argv[1];
  if (typeof entry === 'string' && entry.endsWith('/agent/src/index.js')) {
    const derived = path.resolve(entry, '../../..');
    if (path.isAbsolute(derived) && derived !== '/') return derived;
  }
  return '';
}

export function loadAgentConfig(env = process.env, { pluginRegistry } = {}) {
  const provider = (env.AGENT_PROVIDER || 'local-fs').trim();
  const providers = providerIds(pluginRegistry);
  if (!providers.includes(provider)) {
    throw new AgentError('INVALID_CONFIG', `AGENT_PROVIDER 只能是 ${providers.join(' 或 ')}`);
  }
  const stateDir = path.resolve(required(env.AGENT_STATE_DIR, 'AGENT_STATE_DIR'));
  // local-fs keeps the independent repository root. The cloud provider stages
  // sealed objects in a private spool and never needs a durable local repo.
  const repositoryRoot = env.AGENT_REPOSITORY_ROOT
    ? path.resolve(env.AGENT_REPOSITORY_ROOT)
    : provider === 'local-fs'
      ? path.resolve(required(env.AGENT_REPOSITORY_ROOT, 'AGENT_REPOSITORY_ROOT'))
      : '';
  const controlSocket = String(env.AGENT_CONTROL_SOCKET || '').trim();
  const rawControlSocket = typeof env.AGENT_CONTROL_SOCKET === 'string' ? env.AGENT_CONTROL_SOCKET : '';
  const effectiveControlSocket = rawControlSocket.startsWith('\0') ? rawControlSocket : controlSocket;
  if (effectiveControlSocket.startsWith('\0')) {
    if (effectiveControlSocket.length < 2 || effectiveControlSocket.length > 100 || effectiveControlSocket.includes('/')) {
      throw new AgentError('INVALID_CONFIG', 'AGENT_CONTROL_SOCKET 抽象套接字名称无效');
    }
  } else if (effectiveControlSocket && !path.isAbsolute(effectiveControlSocket)) {
    throw new AgentError('INVALID_CONFIG', 'AGENT_CONTROL_SOCKET 必须是绝对路径');
  }
  const plugin = LEGACY_PROVIDERS.includes(provider)
    ? null
    : readConfiguredPlugin(provider, env, stateDir);
  const config = {
    provider,
    plugin,
    controlUrl: required(env.CONTROL_URL || env.AGENT_CONTROL_URL, 'CONTROL_URL 或 AGENT_CONTROL_URL'),
    controlSocket: effectiveControlSocket,
    nodeId: required(env.AGENT_NODE_ID, 'AGENT_NODE_ID'),
    nodeName: env.AGENT_NODE_NAME || '',
    enrollmentToken: readEnrollmentToken(env, stateDir),
    stateDir,
    sourceRoots: parseRoots(env.AGENT_SOURCE_ROOTS),
    repositoryRoot,
    restoreRoot: path.resolve(required(env.AGENT_RESTORE_ROOT, 'AGENT_RESTORE_ROOT')),
    healthFile: env.AGENT_HEALTH_FILE ? path.resolve(env.AGENT_HEALTH_FILE) : path.join(stateDir, 'health.json'),
    masterKey: parseMasterKey(env.BACKUP_MASTER_KEY),
    agentVersion: AGENT_PACKAGE_VERSION,
    // 本机安装形态，远程自卸载使用；未配置时按状态目录与运行入口推导。
    dataDir: env.AGENT_DATA_DIR ? path.resolve(env.AGENT_DATA_DIR) : path.dirname(stateDir),
    installDir: env.AGENT_INSTALL_DIR ? path.resolve(env.AGENT_INSTALL_DIR) : defaultInstallDir(),
    serviceName: env.AGENT_SERVICE_NAME || 'l2-cloud-backup-agent.service',
    downloadRoot: env.AGENT_DOWNLOAD_ROOT ? path.resolve(env.AGENT_DOWNLOAD_ROOT) : '',
    metricsIntervalMs: Number(env.AGENT_METRICS_INTERVAL_MS || 15_000),
    pollIntervalMs: Number(env.AGENT_POLL_INTERVAL_MS || 5000),
    requestTimeoutMs: Number(env.AGENT_REQUEST_TIMEOUT_MS || 30_000),
    offlineLeaseHours: Number(env.AGENT_OFFLINE_LEASE_HOURS || 72),
    allowOfflineRuns: booleanEnv(env.AGENT_ALLOW_OFFLINE_RUNS, true, 'AGENT_ALLOW_OFFLINE_RUNS'),
    watchReconcileMs: Number(env.AGENT_WATCH_RECONCILE_MS || 60_000),
    maxBackupFiles: Number(env.AGENT_MAX_BACKUP_FILES || 100_000),
    maxBackupBytes: Number(env.AGENT_MAX_BACKUP_BYTES || 1024 * 1024 * 1024 * 1024),
    maxSpoolBytes: Number(env.AGENT_MAX_SPOOL_BYTES || 10 * 1024 * 1024 * 1024),
    spoolReservedBytes: Number(env.AGENT_SPOOL_RESERVED_BYTES || 64 * 1024 * 1024),
    backupRetryAttempts: env.AGENT_BACKUP_RETRY_ATTEMPTS === undefined || env.AGENT_BACKUP_RETRY_ATTEMPTS === ''
      ? 2 : Number(env.AGENT_BACKUP_RETRY_ATTEMPTS),
    backupRetryBaseMs: env.AGENT_BACKUP_RETRY_BASE_MS === undefined || env.AGENT_BACKUP_RETRY_BASE_MS === ''
      ? 30_000 : Number(env.AGENT_BACKUP_RETRY_BASE_MS),
    backupRetryTotalMs: env.AGENT_BACKUP_RETRY_TOTAL_MS === undefined || env.AGENT_BACKUP_RETRY_TOTAL_MS === ''
      ? DEFAULT_BACKUP_RETRY_TOTAL_MS : Number(env.AGENT_BACKUP_RETRY_TOTAL_MS),
  };
  for (const key of ['stateDir', 'restoreRoot']) {
    if (!path.isAbsolute(config[key])) throw new AgentError('INVALID_CONFIG', `${key} 必须是绝对路径`);
  }
  if (config.provider === 'local-fs' && !path.isAbsolute(config.repositoryRoot)) {
    throw new AgentError('INVALID_CONFIG', 'repositoryRoot 必须是绝对路径');
  }
  if (!Number.isFinite(config.pollIntervalMs) || config.pollIntervalMs < 100) config.pollIntervalMs = 5000;
  if (!Number.isFinite(config.requestTimeoutMs) || config.requestTimeoutMs < 100) config.requestTimeoutMs = 30_000;
  for (const key of ['maxBackupFiles', 'maxBackupBytes', 'maxSpoolBytes', 'spoolReservedBytes']) {
    if (!Number.isSafeInteger(config[key]) || config[key] < 1) throw new AgentError('INVALID_CONFIG', `${key} 必须是正整数`);
  }
  if (!Number.isFinite(config.offlineLeaseHours) || config.offlineLeaseHours <= 0 || config.offlineLeaseHours > 720) {
    throw new AgentError('INVALID_CONFIG', 'AGENT_OFFLINE_LEASE_HOURS 必须在 0–720 小时之间且不能为 0');
  }
  if (!Number.isSafeInteger(config.watchReconcileMs) || config.watchReconcileMs < 100 || config.watchReconcileMs > 3_600_000) {
    throw new AgentError('INVALID_CONFIG', 'AGENT_WATCH_RECONCILE_MS 必须在 100..3600000 之间');
  }
  if (!Number.isSafeInteger(config.backupRetryAttempts) || config.backupRetryAttempts < 0 || config.backupRetryAttempts > 10) {
    throw new AgentError('INVALID_CONFIG', 'AGENT_BACKUP_RETRY_ATTEMPTS 必须在 0..10 之间');
  }
  if (!Number.isFinite(config.backupRetryBaseMs) || config.backupRetryBaseMs < 0 || config.backupRetryBaseMs > 600_000) {
    throw new AgentError('INVALID_CONFIG', 'AGENT_BACKUP_RETRY_BASE_MS 必须在 0..600000 毫秒之间');
  }
  if (!Number.isSafeInteger(config.backupRetryTotalMs) || config.backupRetryTotalMs < 0 || config.backupRetryTotalMs > 86_400_000) {
    throw new AgentError('INVALID_CONFIG', 'AGENT_BACKUP_RETRY_TOTAL_MS 必须在 0..86400000 毫秒之间（0 表示关闭总时限）');
  }
  return config;
}
