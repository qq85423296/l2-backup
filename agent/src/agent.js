import path from 'node:path';
import os from 'node:os';
import { spawn } from 'node:child_process';
import { constants as fsConstants, existsSync, watch as fsWatch } from 'node:fs';
import { chmod, copyFile, lstat, mkdir, readdir, readFile, realpath, rm, rmdir } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { AgentError, publicError } from './errors.js';
import { ControlClient } from './control-client.js';
import { StateStore } from './state.js';
import {
  PUBLIC_VERSION_LIMITS,
  backupObjectsEvidence,
  boundJsonArrayPrefix,
  directBackup,
  directRestore,
  objectsEvidenceDigest,
  restoreOriginals,
  scanSourceInventory,
  sourceFingerprint,
} from './backup.js';
import { previewSources } from './scan-preview.js';
import { executeRecoveryEvidence } from './recovery-evidence.js';
import { LocalFsProvider } from './local-fs.js';
import { assertSchedulableProvider, openProvider } from './provider.js';
import { EXTERNAL_DOWNLOAD_MAX_BYTES, DEFAULT_EXTERNAL_ROOT_NAME_PATH } from './provider-boundary.js';
import { assertNoSymlinkComponents, assertRelativePath, canonicalSource, canonicalSourceRoots, safeJoin } from './paths.js';
import { assertDirectoryCapacity } from './capacity.js';
import { encryptionContext, unwrapDataKey } from './crypto.js';
import { atomicWriteFile, copyFileVerified, hashFile, pathLstat, sleep, writeJsonAtomic } from './fs-utils.js';
import { DEFAULT_BACKUP_RETRY_TOTAL_MS, normalizeFilters, readDirectPluginOptions } from './config.js';
import { providerSupports, supportsProviderCapability } from './provider-capabilities.js';
import { createResourceMetricsSampler, detectContainerEnvironment, normalizeHeartbeatMetrics } from './metrics.js';
import { completeManualUpload, prepareManualUpload } from './manual-upload.js';
import { cloudDrivePluginRegistry, DIRECT_AUTH_MODE } from './plugins/registry.js';
import { syncAgentPlugins } from './plugins/plugin-sync.js';

function normalizeCommand(raw) {
  const id = raw?.id || raw?.commandId || raw?.command_id;
  if (typeof id !== 'string' || id.length === 0 || id.length > 256) throw new AgentError('INVALID_COMMAND', '命令缺少有效 ID');
  if (typeof raw.type !== 'string') throw new AgentError('INVALID_COMMAND', `命令 ${id} 缺少类型`);
  return { id, type: raw.type, payload: raw.payload || {} };
}

function taskIdOf(task) {
  return task?.taskId || task?.id || '';
}

function sourcePathsOf(task, payload) {
  const sources = payload.sourcePaths || task?.sourcePaths || task?.sources;
  if (!Array.isArray(sources)) return [];
  return sources.map((source) => typeof source === 'string' ? source : source.root || source.path || source.sourcePath);
}

function filtersOf(task, payload = {}) {
  if (payload.filters !== undefined || task?.filters !== undefined) {
    return normalizeFilters(payload.filters ?? task.filters);
  }
  const sources = Array.isArray(task?.sources) ? task.sources : [];
  for (const source of sources) {
    if ((source.include !== undefined && !Array.isArray(source.include))
      || (source.exclude !== undefined && !Array.isArray(source.exclude))) {
      throw new AgentError('INVALID_CONFIG', 'sources[].include/exclude 必须是数组');
    }
  }
  const configuredWindow = Math.max(0, ...sources.map((source) => Number(source.stabilitySeconds || 0) * 1000));
  const firstInclude = sources[0]?.include;
  const firstExclude = sources[0]?.exclude || [];
  const sameInclude = sources.every((source) => JSON.stringify(source.include) === JSON.stringify(firstInclude));
  const sameExclude = sources.every((source) => JSON.stringify(source.exclude || []) === JSON.stringify(firstExclude));
  if (sources.length > 0 && (!sameInclude || !sameExclude)) {
    throw new AgentError('INVALID_CONFIG', 'sources[] 过滤规则不一致或部分缺失，拒绝合并放大范围；请使用统一 task.filters');
  }
  const include = sources.length > 0 && firstInclude !== undefined ? [...firstInclude] : undefined;
  const exclude = sources.length > 0 ? [...firstExclude] : undefined;
  return normalizeFilters({
    include,
    exclude,
    stableWindowMs: payload.stableWindowMs ?? task?.stableWindowMs ?? task?.stabilityMs ?? configuredWindow,
  });
}

export function resolveBackupEncryption(payload = {}, configuredTask = null, { requireExplicit = true } = {}) {
  const frozenTask = payload.taskSnapshot || payload.task || payload.accountSnapshot?.taskSnapshot || null;
  const task = frozenTask || configuredTask || {};
  const records = [
    ['payload.encrypted', payload],
    ['payload.run.encrypted', payload.run],
    ['payload.packageNaming.encrypted', payload.packageNaming],
    ['payload.accountSnapshot.packageNaming.encrypted', payload.accountSnapshot?.packageNaming],
    ['payload.task.encrypted', payload.task],
    ['payload.taskSnapshot.encrypted', payload.taskSnapshot],
    ['payload.accountSnapshot.taskSnapshot.encrypted', payload.accountSnapshot?.taskSnapshot],
    ['taskSnapshot.encrypted', task],
  ];
  const values = [];
  for (const [label, record] of records) {
    if (record?.encrypted === undefined) continue;
    if (typeof record.encrypted !== 'boolean') throw new AgentError('INVALID_CONFIG', `${label} 必须是 boolean`);
    values.push({ label, value: record.encrypted });
  }
  if (new Set(values.map((item) => item.value)).size > 1) {
    throw new AgentError('ACCOUNT_CONFIG_MISMATCH', '不可变任务/运行快照中的 encrypted 标志互相矛盾');
  }
  if (values.length > 0) return values[0].value;
  if (!requireExplicit) return true; // Legacy local-fs programmable commands only.

  const legacyRecords = [payload, payload.run, payload.packageNaming, payload.accountSnapshot, task];
  let legacy = false;
  for (const record of legacyRecords) {
    if (record?.encryptionLegacy === undefined) continue;
    if (typeof record.encryptionLegacy !== 'boolean') {
      throw new AgentError('INVALID_CONFIG', 'encryptionLegacy 必须是 boolean');
    }
    if (record.encryptionLegacy) legacy = true;
  }
  const rawVersion = task.configVersion ?? task.desiredVersion ?? task.appliedVersion ?? payload.configVersion;
  if (rawVersion !== undefined && rawVersion !== null && rawVersion !== '') {
    const match = /^v?(\d+)$/.exec(String(rawVersion));
    if (!match) throw new AgentError('INVALID_CONFIG', '旧任务 configVersion 无法解析，拒绝推断加密模式');
    if (Number(match[1]) >= 15) {
      throw new AgentError('INVALID_CONFIG', 'v15+ 任务缺少显式 encrypted，不得使用旧 AES 默认值');
    }
  }
  if (!legacy) {
    throw new AgentError('INVALID_CONFIG', '新任务必须显式提供 encrypted boolean；旧任务须由服务端标记 encryptionLegacy');
  }

  // Pre-v15 package was a display string, not a new-run authority. It is
  // consulted only after the server's explicit legacy marker and version gate.
  const packageText = typeof task.package === 'string' ? task.package.trim().toLowerCase() : '';
  if (/(?:aes-256|encrypted)/.test(packageText)) return true;
  if (packageText) return false;
  return true;
}

function discoveryConfigKey(task, filters) {
  return createHash('sha256').update(JSON.stringify({
    fingerprintVersion: 2,
    sourcePaths: sourcePathsOf(task, {}),
    subdirectory: task.subdirectory || '',
    filters,
  })).digest('hex');
}

function terminalAck(command) {
  const unknownFolderDelete = command.type === 'STORAGE_FOLDER_CREATE'
    && command.payload?.operation === 'DELETE' && command.result?.error?.code === 'UNKNOWN_OUTCOME';
  const unknownUpload = ['STORAGE_UPLOAD_PREPARE', 'STORAGE_UPLOAD_COMPLETE'].includes(command.type)
    && (command.result?.error?.code === 'UNKNOWN_OUTCOME'
      || command.result?.error?.code === 'UPLOAD_VERIFICATION_UNKNOWN'
      || String(command.result?.error?.sideEffectState || '').toLowerCase() === 'unknown');
  return {
    status: command.state === 'SUCCEEDED' ? 'COMPLETED' : unknownFolderDelete || unknownUpload ? 'UNKNOWN' : 'FAILED',
    message: command.message || (command.state === 'SUCCEEDED' ? '命令已完成' : '命令失败'),
    payload: command.result || {},
  };
}

function providerOperationOf(error) {
  if (!error?.operationRef || !error?.planHash) return null;
  return {
    phase: error.phase || null,
    runId: error.runId || null,
    operationRef: error.operationRef,
    planHash: error.planHash,
    expiresAt: error.expiresAt || null,
    sideEffectState: error.sideEffectState || 'UNKNOWN',
    summary: typeof error.details?.summary === 'string' ? error.details.summary.slice(0, 1000) : null,
  };
}

function isProviderWait(error) {
  return ['PROVIDER_CONFIRMATION_REQUIRED', 'PROVIDER_PLAN_EXPIRED', 'PROVIDER_OPERATION_RUNNING', 'UNKNOWN_OUTCOME', 'PROVIDER_PARTIAL', 'CONFIRMATION_TOKEN_LOST'].includes(error?.code);
}

/**
 * 运行级自动重试的不可重试错误码：鉴权/凭据/绑定、配置与命令契约、
 * 摘要与身份冲突、路径安全边界和限额类失败与暂态无关。即使内层插件
 * 误把这类错误标记为 retryable，外层也不得重新发起同一次备份运行。
 */
const NON_RETRYABLE_RUN_ERROR_CODES = new Set([
  // 鉴权、凭据与绑定身份
  'AUTH_REQUIRED', 'AUTH_EXPIRED', 'AUTH_SESSION_INVALID', 'PROVIDER_AUTH_REQUIRED',
  'CREDENTIAL_INVALID', 'ACCOUNT_CONFIG_MISMATCH', 'PROVIDER_PROFILE_MISMATCH', 'PROVIDER_MISMATCH',
  'IDENTITY_MISMATCH', 'INVALID_IDENTITY', 'INVALID_MASTER_KEY', 'KEY_UNWRAP_FAILED',
  // 配置、命令与格式契约
  'INVALID_CONFIG', 'INVALID_COMMAND', 'INVALID_FORMAT', 'INVALID_VERSION_ID',
  'CAPABILITY_UNAVAILABLE', 'PROVIDER_DISABLED', 'LIMIT_EXCEEDED', 'CAPACITY_EXCEEDED',
  // 摘要、身份与路径冲突（校验类）
  'CHECKSUM_MISMATCH', 'CHECKSUM_INVALID', 'OBJECT_DECODE_FAILED', 'RUN_ID_CONFLICT',
  'ENCRYPTION_MODE_MISMATCH', 'OBJECT_CONFLICT', 'OBJECT_NAME_CONFLICT', 'PATH_CONFLICT',
  'UNSAFE_PATH', 'SYMLINK_NOT_ALLOWED', 'SOURCE_OUTSIDE_WHITELIST', 'UNSAFE_SOURCE_ROOT',
  'UNSAFE_SOURCE_OVERLAP', 'PATH_FORBIDDEN', 'TARGET_FORBIDDEN', 'SOURCE_CHANGED',
  'TARGET_EXISTS', 'ALREADY_RUNNING', 'NO_ELIGIBLE_FILES',
  'CANCELLED',
]);

/**
 * 运行成功摘要：对象计数按实际加密模式表述。明文批次不得声称加密，
 * 加密批次保留“加密对象”字样；过滤与跳过统计如实附加，不输出内部数据。
 */
export function backupRunSuccessSummary(summary, encrypted) {
  const objectLabel = encrypted === false ? '个对象' : '个加密对象';
  const filterStats = summary.filterStats || {};
  const excludedFiles = (filterStats.excludedIncludeCount || 0) + (filterStats.excludedExcludeCount || 0);
  const excludedDirectories = filterStats.excludedDirectoryCount || 0;
  return `${summary.fileCount} 个文件，${summary.sizeBytes} 字节，${summary.objectCount} ${objectLabel}；一致性 ${summary.consistency}`
    + (excludedFiles + excludedDirectories > 0
      ? `；过滤排除 ${excludedFiles} 个文件、${excludedDirectories} 个目录` : '')
    + (filterStats.oversizedFileCount > 0
      ? `；跳过 ${filterStats.oversizedFileCount} 个超限文件（${filterStats.oversizedBytes} 字节）` : '')
    + (filterStats.unstableFileCount > 0
      ? `；跳过 ${filterStats.unstableFileCount} 个未稳定文件` : '');
}

function isPermanentAckError(error) {
  const code = String(error?.code || '');
  return code === 'COMMAND_NOT_FOUND'
    || code.endsWith('_ACK_MISMATCH') || code.endsWith('_ACK_INVALID') || code.endsWith('_ACK_ORPHAN');
}

function isOfflineError(error) {
  return error?.code === 'CONTROL_UNREACHABLE';
}

/**
 * 事件批量投递预算：与中心 events:batch 契约对齐（每批最多 500 条、
 * 请求体 6 MiB）。字节预算留出 nodeId/batchId/JSON 包络余量，保证拼批
 * 后仍在服务端安全限制内，不放宽任何中心限制。
 */
const EVENT_BATCH_MAX_EVENTS = 500;
const EVENT_BATCH_MAX_BYTES = 4 * 1024 * 1024;
/** 中心 Agent API 请求体硬上限（app.js readJson 6 MiB），不得放宽。 */
const CONTROL_REQUEST_MAX_BYTES = 6 * 1024 * 1024;

/**
 * includeObjects 展开读取加密清单的明文上限：与写入侧
 * backup.js / local-fs.js 的 MAX_MANIFEST_BYTES（64 MiB）一致。
 * 读取侧此前误用 16 MiB，导致 16–64 MiB 的合法批次无法整批还原。
 */
const RESTORE_EXPANSION_MAX_MANIFEST_BYTES = 64 * 1024 * 1024;

/**
 * 只下载回执预算：中心 DOWNLOAD_ACK 校验 files ≤10000 条，且命令 ACK
 * 请求体同样受 6 MiB 限制；超预算时按稳定顺序保留前缀并携带
 * filesTruncated/filesTotal 截断标记，不得把部分回执报作全量。
 */
const RESTORE_RECEIPT_MAX_FILES = 10_000;
const RESTORE_RECEIPT_MAX_BYTES = 3 * 1024 * 1024;
const RESTORE_RECEIPT_MISSING_LIMIT = 200;

function jsonBytes(value) {
  return Buffer.byteLength(JSON.stringify(value));
}

/**
 * 旧版 Agent 可能把无预算的终态事件写入 Outbox。只有在事件“绝无可能
 * 已被中心持久化”时才允许发送前重建有界副本：对象/清单条目超 10000
 * （中心逐事件校验必拒、不入库），或单事件连包络超 6 MiB（请求体必拒）。
 * 除此之外（如 2.5 MiB、<1 万条的事件）必须原样重放——它可能已被中心
 * 接收而仅 ACK 丢失，改动内容会撞相同序号不同内容的冲突。重建只针对
 * 版本证据载荷按 PUBLIC_VERSION_LIMITS 截断并如实置标记；持久化事件
 * 不被改写，重建确定性保证重试复用同一批次内容。
 */
function deliverableEvent(event, nodeId) {
  const { runId, sequence, type, occurredAt, payload } = event;
  const wire = { runId, sequence, type, occurredAt, payload };
  if (type !== 'SUCCEEDED' || !payload || typeof payload !== 'object' || Array.isArray(payload)) return wire;
  const manifest = Array.isArray(payload.manifest) ? payload.manifest : null;
  const objects = Array.isArray(payload.objects) ? payload.objects : null;
  // 单独成批时的完整请求体（batchId 为固定长度 sha256 十六进制）。
  const singleBodyBytes = jsonBytes({
    nodeId,
    batchId: `outbox-v1-${'0'.repeat(64)}`,
    events: [wire],
  });
  const needsRebuild = (manifest !== null && manifest.length > PUBLIC_VERSION_LIMITS.manifestMaxEntries)
    || (objects !== null && objects.length > PUBLIC_VERSION_LIMITS.objectsMaxEntries)
    || singleBodyBytes > CONTROL_REQUEST_MAX_BYTES;
  if (!needsRebuild) return wire;
  const next = { ...payload };
  // 缩减前先保留真实完整证据：objectsTotal/objectsDigest/objectsBytes
  // 一律按原始全量数组重新计算并覆盖，截断的前缀不得冒充全量，控制面
 // 仍可凭完整证据核验整批完成。
  if (objects !== null) {
    const evidence = backupObjectsEvidence(objects);
    next.objectsTotal = evidence.total;
    next.objectsDigest = evidence.digest;
    if (Number.isSafeInteger(evidence.bytes)) next.objectsBytes = evidence.bytes;
    else delete next.objectsBytes;
  }
  if (manifest !== null) {
    next.manifest = boundJsonArrayPrefix(manifest, PUBLIC_VERSION_LIMITS.manifestMaxEntries, PUBLIC_VERSION_LIMITS.manifestMaxBytes);
    if (next.manifest.length !== manifest.length) next.manifestTruncated = true;
  }
  if (objects !== null) {
    next.objects = boundJsonArrayPrefix(objects, PUBLIC_VERSION_LIMITS.objectsMaxEntries, PUBLIC_VERSION_LIMITS.objectsMaxBytes);
    if (next.objects.length !== objects.length) next.objectsTruncated = true;
  }
  return { ...wire, payload: next };
}

/** 与 backup.js descriptorEncryption 同一判定：旧包一律 AES，新包须显式。 */
function descriptorEncryptionOf(descriptor) {
  const hasAlgorithm = Object.hasOwn(descriptor || {}, 'encryption');
  const hasFlag = Object.hasOwn(descriptor || {}, 'encrypted');
  if (!hasAlgorithm && !hasFlag) return 'AES-256-GCM';
  if (!hasAlgorithm || !hasFlag || typeof descriptor.encrypted !== 'boolean'
    || !['none', 'AES-256-GCM'].includes(descriptor.encryption)
    || descriptor.encrypted !== (descriptor.encryption === 'AES-256-GCM')) {
    throw new AgentError('INVALID_FORMAT', '批次描述符加密标志无效');
  }
  return descriptor.encryption;
}

/** 沙箱化文件系统探针超时：病态挂载不得阻塞心跳或命令主循环。 */
export function withTimeout(ms, promise, code = 'OPERATION_TIMEOUT') {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new AgentError(code, `操作超过 ${ms}ms 未完成`)), ms);
    timer.unref?.();
    promise.then((value) => {
      clearTimeout(timer);
      resolve(value);
    }, (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

function requiredCommandText(value, name, maximum = 200) {
  if (typeof value !== 'string' || !value || value.length > maximum || /[\r\n\0]/.test(value)) {
    throw new AgentError('INVALID_COMMAND', `${name} 缺失或格式无效`);
  }
  return value;
}

function optionalCommandText(value, name, maximum = 128) {
  if (value === undefined || value === null || value === '') return null;
  return requiredCommandText(value, name, maximum);
}

/**
 * 只下载恢复的批次身份：versionId 与 runId 同时声明时必须一致（中心终态
 * 元数据同样要求 runId === versionId），矛盾命令直接拒绝，不得静默取其
 * 一；仅声明其一时互为同义，兼容旧批次命令。相对目录只允许缺省或合法
 * 相对字符串：数字、布尔、对象（含 null）等非法类型不得按空串静默处理
 * ——那会在打开任何目标前就选错目录，必须直接拒绝；合法字符串也不回退
 * 当前任务配置，避免任务改目录后误读旧批次位置。返回值原样传给有状态
 * 插件，不展开任意用户 payload。
 */
function restoreDownloadIdentity(payload = {}) {
  const declaredVersionId = optionalCommandText(payload.versionId, 'versionId');
  const declaredRunId = optionalCommandText(payload.runId, 'runId');
  if (declaredVersionId !== null && declaredRunId !== null && declaredVersionId !== declaredRunId) {
    throw new AgentError('INVALID_COMMAND', 'versionId 与 runId 身份矛盾，拒绝执行仅下载恢复');
  }
  const versionId = declaredVersionId ?? declaredRunId;
  if (versionId === null) throw new AgentError('INVALID_COMMAND', 'versionId 缺失或格式无效');
  if (payload.subdirectory !== undefined && typeof payload.subdirectory !== 'string') {
    throw new AgentError('INVALID_COMMAND', 'subdirectory 必须是字符串或缺省，拒绝执行仅下载恢复');
  }
  const subdirectory = safeSourceRelative(payload.subdirectory ?? '');
  return { versionId, runId: declaredRunId ?? versionId, subdirectory };
}

function optionalAuthGeneration(config) {
  const generation = config?.authGeneration;
  if (generation !== undefined && (!Number.isSafeInteger(generation) || generation < 0)) {
    throw new AgentError('INVALID_COMMAND', '存储授权代次必须是非负整数');
  }
  return generation;
}

function safeDownloadId(value) {
  requiredCommandText(value, 'downloadId', 128);
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(value)) {
    throw new AgentError('UNSAFE_PATH', 'downloadId 必须是安全的单路径段');
  }
  return value;
}

function safeDownloadFileName(value) {
  if (typeof value !== 'string' || !value || value.length > 255
    || value === '.' || value === '..' || value.startsWith('.')
    || value.includes('/') || value.includes('\\') || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new AgentError('UNSAFE_PATH', '下载落盘文件名必须是安全的单路径段');
  }
  return value;
}

/** includeObjects 展开时允许保留对象目录结构（如 objects/ab/cd/x.bin）。 */
function safeDownloadEntryName(value) {
  if (typeof value !== 'string' || !value || value.length > 512
    || /[\u0000-\u001f\u007f]/.test(value) || value.includes('\\') || value.startsWith('/')) {
    throw new AgentError('UNSAFE_PATH', '下载落盘名称必须是安全的相对路径');
  }
  const relative = assertRelativePath(value, '下载落盘名称');
  if (relative.split('/').length > 8) throw new AgentError('UNSAFE_PATH', '下载落盘名称层级过深');
  return relative;
}

function safeDownloadTargetPath(value) {
  if (typeof value !== 'string' || !value || value.length > 256) {
    throw new AgentError('UNSAFE_PATH', '恢复下载目标必须是安全的相对路径');
  }
  const relative = assertRelativePath(value, '恢复下载目标目录');
  if (relative.split('/').length > 8) throw new AgentError('UNSAFE_PATH', '恢复下载目标目录层级过深');
  return relative;
}

function normalizeRestoreDownloadFiles(value, { allowRelativeNames = false } = {}) {
  if (!Array.isArray(value) || value.length === 0 || value.length > 500) {
    throw new AgentError('INVALID_COMMAND', '恢复下载 files 必须是 1–500 个文件条目');
  }
  const files = value.map((file) => {
    if (!file || typeof file !== 'object' || Array.isArray(file)) {
      throw new AgentError('INVALID_COMMAND', '恢复下载文件条目无效');
    }
    const name = allowRelativeNames ? safeDownloadEntryName(file.name) : safeDownloadFileName(file.name);
    let filePath = '';
    try {
      filePath = assertRelativePath(String(file.path || ''), '恢复下载文件路径');
    } catch (error) {
      throw new AgentError('INVALID_COMMAND', '恢复下载文件路径必须是安全的相对路径');
    }
    if (file.sizeBytes !== undefined && file.sizeBytes !== null
      && (!Number.isSafeInteger(file.sizeBytes) || file.sizeBytes < 0)) {
      throw new AgentError('INVALID_COMMAND', '恢复下载文件大小无效');
    }
    if (file.sha256 !== undefined && file.sha256 !== null
      && !/^sha256:[a-f0-9]{64}$/.test(file.sha256)) {
      throw new AgentError('INVALID_COMMAND', '恢复下载文件摘要格式无效');
    }
    return {
      name,
      path: filePath,
      ...(file.sizeBytes !== undefined && file.sizeBytes !== null ? { sizeBytes: file.sizeBytes } : {}),
      ...(file.sha256 !== undefined && file.sha256 !== null ? { sha256: file.sha256 } : {}),
    };
  });
  if (new Set(files.map((file) => file.name)).size !== files.length) {
    throw new AgentError('OBJECT_NAME_CONFLICT', '恢复下载 files 含重复落盘文件名');
  }
  return files;
}

/**
 * 只下载回执按条数与字节预算保留稳定前缀（与中心 DOWNLOAD_ACK 的
 * files ≤10000 条及命令 ACK 6 MiB 请求体上限对齐）。超预算时携带
 * filesTruncated/filesTotal 截断标记，并按与备份时 backupObjectsEvidence
 * 相同的规范化投影计算全量对象证据摘要，供控制面核验整批完成，
 * 不把部分回执报作全量。
 */
function boundRestoreReceipt(files) {
  const bounded = [];
  let bytes = 2;
  for (const file of files) {
    const entryBytes = jsonBytes(file);
    const separator = bounded.length > 0 ? 1 : 0;
    if (bounded.length >= RESTORE_RECEIPT_MAX_FILES || bytes + separator + entryBytes > RESTORE_RECEIPT_MAX_BYTES) {
      break;
    }
    bounded.push(file);
    bytes += separator + entryBytes;
  }
  if (bounded.length === files.length) return { files: bounded };
  return {
    files: bounded,
    filesTruncated: true,
    filesTotal: files.length,
    filesOmitted: files.length - bounded.length,
    filesDigest: objectsEvidenceDigest(files
      .filter((file) => file.name !== 'descriptor.json')
      .map((file) => [
        file.repositoryPath ?? file.name,
        Number.isSafeInteger(file.sizeBytes) ? file.sizeBytes : null,
        /^sha256:[a-f0-9]{64}$/.test(file.sha256 || '') ? file.sha256 : null,
      ])),
  };
}

function safeUploadError(error, fallbackCode) {
  const code = typeof error?.code === 'string' && /^[A-Z][A-Z0-9_]{1,99}$/.test(error.code) ? error.code : fallbackCode;
  const message = String(error?.message || '手动上传失败').replace(/https?:\/\/\S+/gi, '[REDACTED_URL]').slice(0, 1000);
  return publicError(new AgentError(code, message, {
    retryable: error?.retryable === true,
    ...(typeof error?.sideEffectState === 'string' ? { sideEffectState: error.sideEffectState } : {}),
  }));
}

function safeAuthPageUrl(value) {
  if (typeof value !== 'string' || !value || value.length > 4096) {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', '云盘授权回执缺少有效授权地址');
  }
  let parsed;
  try { parsed = new URL(value); } catch (error) {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', '云盘授权地址格式无效', { cause: error });
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', '云盘授权地址必须是安全的 HTTPS 地址');
  }
  return value;
}

function safeDirectDownloadUrl(value) {
  if (typeof value !== 'string' || !value || value.length > 8192 || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', '直链下载地址无效');
  }
  let parsed;
  try { parsed = new URL(value); } catch (error) {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', '直链下载地址格式无效', { cause: error });
  }
  if (parsed.protocol !== 'https:' || !parsed.hostname || parsed.username || parsed.password) {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', '直链下载地址必须是无 userinfo 的 HTTPS 上游地址');
  }
  return value;
}

function safeWorkspaceFailure(error) {
  const failure = publicError(error);
  failure.message = String(failure.message || '')
    .replace(/https?:\/\/\S+/gi, '[REDACTED_URL]')
    .replace(/\b(token|authorization|credential|password|secret)(\s*[:=]\s*)\S+/gi, '$1$2[REDACTED]')
    .slice(0, 1000);
  return failure;
}

function workspaceBytes(value, label) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', `${label} 必须是非负安全整数`);
  }
  return value;
}

function safeQrImageDataUri(value) {
  if (value === undefined || value === null || value === '') return null
  if (typeof value !== 'string' || value.length > 350_000) {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', '云盘二维码图片数据过大或格式无效')
  }
  const match = /^data:image\/png;base64,([A-Za-z0-9+/]+={0,2})$/.exec(value)
  if (!match || match[1].length % 4 !== 0) {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', '云盘二维码必须是本次授权返回的 PNG 图片')
  }
  const bytes = Buffer.from(match[1], 'base64')
  if (bytes.length < 100 || bytes.length > 256 * 1024 || bytes.subarray(0, 8).toString('hex') !== '89504e470d0a1a0a') {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', '云盘二维码 PNG 内容无效')
  }
  return value
}

function cloudRootBindingMatches(account, current, provider) {
  if ((current?.namePath || '') !== (provider?.dedicatedRootNamePath || '')) return false;
  if (account?.namePath !== undefined) {
    return typeof account.namePath === 'string' && account.namePath.length > 0
      && account.namePath === current?.namePath;
  }
  if (account?.rootRef !== provider?.dedicatedRootRef) return false;
  const currentRootRef = current?.rootRef ?? current?.dedicatedRootRef;
  return current?.namePath ? true : account?.rootRef === currentRootRef;
}

/** 有状态云盘 Provider 当前绑定的固定备份根；未绑定时返回空串。 */
function selectedWorkspaceRoot(provider) {
  return provider?.dedicatedRootNamePath || '';
}

function cloudAccountInput(payload = {}, task = null) {
  const accountSnapshot = payload.accountSnapshot || {};
  const account = task?.account || payload.account || accountSnapshot.account || accountSnapshot;
  return {
    accountId: payload.accountId || payload.targetAccountId || task?.targetAccountId
      || account.accountId || account.id || accountSnapshot.accountId || accountSnapshot.id,
    credential: payload.credential || account.credential || accountSnapshot.credential,
    credentialVersion: payload.credentialVersion ?? account.credentialVersion ?? accountSnapshot.credentialVersion ?? null,
    rootRef: payload.rootRef || account.rootRef || accountSnapshot.rootRef,
    namePath: payload.namePath || payload.config?.namePath || account.namePath || accountSnapshot.namePath,
    authGeneration: payload.authGeneration ?? payload.config?.authGeneration ?? account.authGeneration ?? accountSnapshot.authGeneration,
    config: payload.config || accountSnapshot.config || account.config || {},
  };
}

function cloudPackageNaming(provider, payload = {}, task = null, fallbackNodeName) {
  const snapshot = task || payload.taskSnapshot || payload.task || {};
  const accountSnapshot = payload.accountSnapshot || {};
  const nested = payload.packageNaming || snapshot.packageNaming || accountSnapshot.packageNaming || {};
  return {
    nodeName: payload.nodeName ?? nested.nodeName ?? snapshot.nodeName ?? fallbackNodeName ?? provider?.nodeName,
    accountName: payload.accountName ?? payload.storageAccountName ?? nested.accountName ?? nested.storageAccountName
      ?? snapshot.accountName ?? snapshot.storageAccountName
      ?? snapshot.account?.accountName ?? snapshot.account?.storageAccountName
      ?? accountSnapshot.accountName ?? accountSnapshot.storageAccountName
      ?? accountSnapshot.account?.accountName ?? accountSnapshot.account?.storageAccountName
      ?? payload.account?.accountName ?? payload.account?.storageAccountName,
    taskName: payload.taskName ?? nested.taskName ?? snapshot.taskName ?? snapshot.name,
  };
}

async function useCloudAccount(provider, payload, task = null) {
  if (!supportsProviderCapability(provider, 'accountBrowse', 'useAccount')) return null;
  provider.clearPackageNaming?.();
  const input = cloudAccountInput(payload, task);
  if (!input.accountId) return null;
  const account = await provider.useAccount(input);
  const naming = cloudPackageNaming(provider, payload, task);
  const packageContext = task || payload.taskSnapshot || payload.task || payload.packageNaming;
  if (packageContext && Object.values(naming).some((value) => value !== undefined && value !== null && value !== '')
    && typeof provider.usePackageNaming === 'function') {
    // Partial coordinates intentionally throw instead of silently reusing a
    // previous task path or treating an unknown ZIP location as absent.
    provider.usePackageNaming(naming);
  }
  return account;
}

function localRepositoryRoot(config, payload = {}, task = null) {
  const account = task?.account || payload.account || {};
  return payload.rootRef || account.rootRef || config.repositoryRoot;
}

/**
 * 解析命令显式声明的存储 Provider（任务坐标优先，其次命令负载）。
 * `local-fs` 是唯一内置本地 Provider；显式非本地 ID 一律视为云盘意图，
 * 但只有在与当前绑定 Provider 一致且具备所需能力时才允许执行。
 */
function explicitStorageProvider(task, payload = {}) {
  const explicit = task?.provider || payload.provider || null;
  return typeof explicit === 'string' && explicit !== '' ? explicit : null;
}

function boundStorageProvider(provider, config = {}) {
  return provider?.id || provider?.type || config?.provider || null;
}

/** 备份/恢复是否应走当前绑定的云盘 Provider（无品牌分支）。 */
function usesBoundCloudProvider(task, payload, provider, config, method) {
  const explicit = explicitStorageProvider(task, payload);
  if (explicit === 'local-fs') return false;
  if (explicit !== null) {
    return explicit === boundStorageProvider(provider, config)
      && supportsProviderCapability(provider, 'backupDraft', method);
  }
  return supportsProviderCapability(provider, 'backupDraft', method);
}

/**
 * 显式非本地 Provider 必须与当前绑定一致且具备能力，否则 fail closed：
 * 禁止静默回退到本地仓库，也禁止把未知插件的任务跑在当前绑定的云盘上。
 */
function assertBoundCloudProvider(task, payload, provider, config, method, action) {
  const explicit = explicitStorageProvider(task, payload);
  if (explicit === null || explicit === 'local-fs') return;
  if (explicit !== boundStorageProvider(provider, config)) {
    throw new AgentError('CAPABILITY_UNAVAILABLE', `当前 Agent 未绑定任务要求的存储 Provider: ${explicit}`);
  }
  if (!supportsProviderCapability(provider, 'backupDraft', method)) {
    throw new AgentError('CAPABILITY_UNAVAILABLE', `当前存储 Provider 缺少${action}能力`);
  }
}

function safeSourceRelative(value = '') {
  if (value === '') return '';
  if (typeof value !== 'string' || value.length > 1024) throw new AgentError('UNSAFE_PATH', '来源目录相对路径无效');
  return assertRelativePath(value, '来源目录相对路径', { allowEmpty: true });
}

// 主机名在进程生命周期内不变；启动时读取一次避免每拍心跳重复解析。
const hostname = (() => {
  try { return String(os.hostname?.() || '').slice(0, 255); } catch { return ''; }
})();

export class BackupAgent {
  constructor({
    config, stateStore, controlClient, provider, confirmProviderPlan, watchImpl = fsWatch,
    now = () => Date.now(), pluginRegistry = cloudDrivePluginRegistry, directFetchImpl, directOptions = {},
    pluginSyncImpl = syncAgentPlugins, pluginSyncDir = null,
    directOptionsEnv = process.env,
  }) {
    this.config = config;
    this.provider = provider || null;
    this.confirmProviderPlan = confirmProviderPlan;
    this.state = stateStore || new StateStore(config.stateDir);
    this.control = controlClient || new ControlClient({
      baseUrl: config.controlUrl,
      getToken: () => this.state.getIdentity()?.agentToken,
      timeoutMs: config.requestTimeoutMs,
      socketPath: config.controlSocket || '',
    });
    this.running = false;
    this.initialized = false;
    this.healthFile = config.healthFile || path.join(config.stateDir, 'health.json');
    this.confirmedCommandAcks = new Set();
    this.waitingCommandAcks = new Set();
    this.allowOfflineAcks = false;
    this.watchImpl = watchImpl;
    this.now = now;
    this.pluginRegistry = pluginRegistry;
    this.pluginSyncImpl = pluginSyncImpl;
    this.pluginSyncDir = pluginSyncDir;
    // 最近一次插件声明同步的中文摘要；仅进入 health.json，绝不包含令牌。
    this.latestPluginSync = null;
    this.directFetchImpl = directFetchImpl;
    this.directOptions = directOptions;
    this.directOptionsEnv = directOptionsEnv;
    // Direct QR state and not-yet-ACKed credentials are process-local only.
    // Neither map is written to StateStore or included in health/log output.
    this.directAuthSessions = new Map();
    this.directCredentialUpdates = new Map();
    this.controlOnline = false;
    this.heartbeatInFlight = null;
    this.keepAliveTimer = null;
    this.keepAlivePromise = null;
    this.activeRunControllers = new Map();
    this.discoveryWatchers = new Map();
    this.discoveryChain = Promise.resolve();
    this.stoppingDiscovery = false;
    // 资源采样：状态保存在进程内，心跳只携带最新值；采样失败不阻断心跳。
    this.metricsSampler = createResourceMetricsSampler();
    this.latestMetrics = null;
    this.metricsSampledAtMs = 0;
    this.downloadRootVerified = null;
  }

  directMode() {
    return this.config.plugin?.authMode === DIRECT_AUTH_MODE;
  }

  async openDirectCredential(credential, providerId = this.config.provider) {
    // 当前默认是 local-fs 时，config.plugin 通常没有云盘 spoolDir。切换外部
    // Provider 必须同时派生独立的绝对暂存目录，不能让旧插件收到空路径。
    const spoolDir = path.resolve(this.config.plugin?.spoolDir
      || path.join(this.config.stateDir, 'spool', providerId));
    const directOptions = providerId === this.config.provider
      ? (this.config.plugin?.directOptions || {})
      : readDirectPluginOptions(providerId, this.directOptionsEnv);
    return openProvider({
      ...this.config,
      provider: providerId,
      plugin: { ...(this.config.plugin || {}), id: providerId, authMode: DIRECT_AUTH_MODE, spoolDir, directOptions },
      credential,
    }, {
      pluginRegistry: this.pluginRegistry,
      fetchImpl: this.directFetchImpl,
      directOptions: this.directOptions,
      now: this.now,
    });
  }

  async providerForCommand(payload = {}, task = null) {
    const requested = payload.provider || task?.provider || this.config.provider;
    if (requested === this.config.provider) {
      if (this.directMode?.() !== true) return this.provider || openProvider(this.config);
      const input = cloudAccountInput(payload, task);
      if (input.credential !== undefined) {
        return this.openDirectCredential(input.credential, requested);
      }
      if (this.provider?.type === 'plugin' && this.provider.id === requested
        && this.provider.capabilities?.authMode === DIRECT_AUTH_MODE) return this.provider;
      throw new AgentError('AUTH_REQUIRED', '直接云盘命令需要保险库提供的有效凭据');
    }
    if (this.pluginRegistry?.hasDirectProvider?.(requested)) {
      const input = cloudAccountInput(payload, task);
      if (input.credential === undefined) throw new AgentError('AUTH_REQUIRED', '直接云盘命令需要保险库提供的有效凭据');
      return this.openDirectCredential(input.credential, requested);
    }
    throw new AgentError('ACCOUNT_CONFIG_MISMATCH', '直接云盘命令与当前 Agent Provider 绑定不一致');
  }

  async credentialUpdateForAck(command) {
    if (this.directCredentialUpdates?.has(command.id)) return this.directCredentialUpdates.get(command.id);
    if (this.directMode?.() === true && command.type === 'CLOUD_AUTH' && command.state === 'SUCCEEDED'
      && command.result?.authRequired === false) {
      // A process crash must never turn a durable command result into a
      // credential-less vault success. Require a new explicit authorization.
      throw new AgentError('AUTH_SESSION_INVALID', '直接授权成功凭据不在当前 Agent 内存中，请重新授权');
    }
    const provider = this.provider;
    if (!supportsProviderCapability(provider, 'accountAuth')) return null;
    if (command.type === 'CLOUD_AUTH' && command.state === 'SUCCEEDED' && command.result?.authRequired === false
      && typeof provider.authenticationCredential === 'function') {
      return {
        accountId: command.payload.accountId,
        authGeneration: command.payload.authGeneration,
        baseCredentialVersion: command.payload.credentialVersion ?? null,
        credential: await provider.authenticationCredential(),
      };
    }
    if (typeof provider.peekCredentialUpdate !== 'function') return null;
    const { accountId } = cloudAccountInput(command.payload, command.payload.task || command.payload.taskSnapshot || null);
    return accountId ? provider.peekCredentialUpdate(accountId) : null;
  }

  async ackStoredCommand(command) {
    const credentialUpdate = await this.credentialUpdateForAck(command);
    try {
      const response = await this.control.ackCommand(command.id, {
        nodeId: this.config.nodeId,
        ...terminalAck(command),
        ...(credentialUpdate ? { credentialUpdate } : {}),
      });
      this.provider?.acknowledgeCredentialUpdate?.(credentialUpdate);
      this.directCredentialUpdates?.delete(command.id);
      this.confirmedCommandAcks.add(command.id);
      return response;
    } catch (error) {
      // A protocol mismatch is not a transient network failure. Retrying it on
      // every poll can starve heartbeats and all unrelated work. Suppress only
      // this command for the rest of the process; an operator/deploy fix can
      // still restart the Agent to reconcile it explicitly.
      if (isPermanentAckError(error)) {
        this.directCredentialUpdates?.delete(command.id);
        this.confirmedCommandAcks.add(command.id);
        return { accepted: false, permanent: true };
      }
      if (!this.allowOfflineAcks || !isOfflineError(error)) throw error;
      return { offline: true };
    }
  }

  async ackWaitingCommand(command) {
    try {
      const response = await this.control.ackCommand(command.id, {
        nodeId: this.config.nodeId,
        status: 'ACCEPTED',
        message: command.message || '等待存储 Provider 操作继续',
        payload: {
          commandId: command.id,
          runId: command.runId,
          waitState: command.state,
          waitCommand: command.waitCommand,
          resumeCommand: command.resumeCommand,
          pendingProviderOperation: command.pendingProviderOperation,
        },
      });
      this.waitingCommandAcks.add(`${command.id}:${command.updatedAt}`);
      return response;
    } catch (error) {
      if (!this.allowOfflineAcks || !isOfflineError(error)) throw error;
      return { offline: true };
    }
  }

  async writeHealth(status, error) {
    const payload = {
      updatedAt: new Date().toISOString(),
      status,
      nodeId: this.config.nodeId,
      ...(this.latestPluginSync ? { pluginSync: this.latestPluginSync } : {}),
      ...(this.discoveryWatchers.size > 0 ? {
        discovery: [...this.discoveryWatchers.values()].map((watcher) => ({
          taskId: watcher.taskId,
          mode: watcher.mode,
          fallbackReason: watcher.fallbackReason || null,
          eventCount: watcher.eventCount,
          lastScanAt: watcher.lastScanAt || null,
          lastError: watcher.lastError || null,
        })),
      } : {}),
      ...(error ? { error: publicError(error) } : {}),
    };
    await writeJsonAtomic(this.healthFile, payload);
  }

  async init() {
    if (this.initialized) return;
    await this.state.init();
    await canonicalSourceRoots(this.config.sourceRoots);
    if (!this.provider) {
      if ((this.config.provider || 'local-fs') === 'local-fs') {
        assertSchedulableProvider(this.config);
        this.provider = await LocalFsProvider.open(this.config.repositoryRoot);
      } else if (this.directMode?.() !== true || this.config.credential !== undefined || this.config.plugin?.credential !== undefined) {
        // Direct-mode providers may initialize only after vault credential delivery.
        this.provider = await openProvider(this.config);
      }
    }
    if (supportsProviderCapability(this.provider, 'accountAuth', 'initializeAgentBinding')) {
      await this.provider.initializeAgentBinding({ config: this.config, state: this.state, nodeName: this.config.nodeName });
    }
    await this.provider?.ensureSpool?.();
    const identity = this.state.getIdentity();
    if (identity && identity.nodeId !== this.config.nodeId) {
      throw new AgentError('IDENTITY_MISMATCH', 'AGENT_NODE_ID 与持久化节点身份不一致');
    }
    this.initialized = true;
  }

  async enroll() {
    if (this.state.getIdentity()) return;
    if (!this.config.enrollmentToken) throw new AgentError('AUTH_REQUIRED', '首次注册需要 AGENT_ENROLLMENT_TOKEN');
    const enrollmentNonce = await this.state.prepareEnrollment({
      nodeId: this.config.nodeId,
      controlUrl: new URL(this.config.controlUrl).origin,
      tokenHash: createHash('sha256').update(this.config.enrollmentToken).digest('hex'),
    });
    const response = await this.control.enroll({
      nodeId: this.config.nodeId,
      enrollmentToken: this.config.enrollmentToken,
      enrollmentNonce,
    });
    if (!response?.agentToken || response.node?.id !== this.config.nodeId) {
      throw new AgentError('INVALID_CONTROL_RESPONSE', '注册响应节点或 agentToken 无效');
    }
    const identity = {
      nodeId: this.config.nodeId,
      agentToken: response.agentToken,
      protocolVersion: response.selectedProtocolVersion || '1.0',
      configVersion: response.configVersion || 0,
      node: { id: response.node.id, name: response.node.name || '' },
      enrolledAt: new Date().toISOString(),
    };
    // The one-time enrollment token is deliberately never persisted or logged.
    await this.state.saveIdentity(identity);
  }

  /**
   * 采样真实 CPU/内存/磁盘/网络指标；单次失败只省略对应子项，绝不抛出。
   * 指标在采样周期内复用，心跳节奏不受采样成本影响。
   */
  async refreshMetrics() {
    const nowMs = this.now();
    if (this.latestMetrics !== null
      && nowMs - this.metricsSampledAtMs < (this.config.metricsIntervalMs || 15_000)) {
      return this.latestMetrics;
    }
    const sampled = await this.metricsSampler.sample();
    if (sampled) {
      try {
        this.latestMetrics = normalizeHeartbeatMetrics(sampled);
      } catch {
        this.latestMetrics = null;
      }
      this.metricsSampledAtMs = nowMs;
    }
    return this.latestMetrics;
  }

  /**
   * 返回本节点可写的备份下载根目录（真实路径），不可用或未配置返回空串。
   * 结果缓存 60 秒；目录必须可创建、非符号链接且可写才上报。所有文件系统
   * 操作都带超时：病态文件系统（挂起、不可达 NFS）绝不能阻塞心跳主循环。
   */
  async reportedDownloadRoot() {
    const configured = this.config.downloadRoot;
    if (!configured) return '';
    const nowMs = this.now();
    if (this.downloadRootVerified && nowMs - this.downloadRootVerified.verifiedAtMs < 60_000) {
      return this.downloadRootVerified.path;
    }
    let reported = '';
    try {
      const probed = await withTimeout(10_000, (async () => {
        await mkdir(configured, { recursive: true, mode: 0o700 });
        const real = await realpath(configured);
        await assertNoSymlinkComponents(real);
        const probe = path.join(real, `.download-root-probe-${process.pid}`);
        await atomicWriteFile(probe, `${nowMs}\n`);
        await rm(probe, { force: true });
        return real;
      })(), 'DOWNLOAD_ROOT_PROBE_TIMEOUT');
      reported = probed;
    } catch {
      reported = '';
    }
    this.downloadRootVerified = { path: reported, verifiedAtMs: nowMs };
    return reported;
  }

  async heartbeat() {
    // 主循环与长任务保活定时器共享同一个在途请求，避免重复上报和重复采样。
    if (this.heartbeatInFlight) return this.heartbeatInFlight;
    const pending = this.performHeartbeat();
    this.heartbeatInFlight = pending;
    try { return await pending; } finally {
      if (this.heartbeatInFlight === pending) this.heartbeatInFlight = null;
    }
  }

  async performHeartbeat() {
    const state = this.state.snapshot();
    // Report the configured Provider even before credentials are loaded. The
    // control plane uses these coordinates to select an Agent for CLOUD_AUTH;
    // falling back to local-fs makes an eligible cloud Agent invisible.
    const providerType = this.provider?.type || this.config.provider || (this.directMode?.() === true ? 'plugin' : 'local-fs');
    const providerStatus = this.provider == null && this.directMode?.() === true
      || providerType === 'local-fs'
      || supportsProviderCapability(this.provider, 'accountAuth')
      ? '可用' : '待授权';
    const metrics = await this.refreshMetrics();
    const downloadRoot = await this.reportedDownloadRoot();
    const response = await this.control.heartbeat({
      nodeId: this.config.nodeId,
      protocolVersion: '1.0',
      agentVersion: this.config.agentVersion,
      hostname,
      provider: {
        type: providerType,
        status: providerStatus,
      },
      configVersion: state.configVersion,
      appliedVersion: state.appliedVersion,
      ...(metrics ? { metrics } : {}),
      ...(downloadRoot ? { downloadRoot } : {}),
    });
    this.applyHeartbeatCancellations(response);
    await this.writeHealth('OK');
    return response;
  }

  applyHeartbeatCancellations(response) {
    const cancelled = Array.isArray(response?.cancelledRuns) ? response.cancelledRuns : [];
    for (const item of cancelled) {
      const runId = typeof item === 'string' ? item : item?.runId;
      const controller = typeof runId === 'string' ? this.activeRunControllers.get(runId) : null;
      if (controller && !controller.signal.aborted) {
        controller.abort(new AgentError('CANCELLED', '控制面要求取消正在执行的备份'));
      }
    }
    return cancelled.length;
  }

  /**
   * 按心跳响应携带的 pluginSync 声明同步外部插件。同步模块自行完成下载
   * 校验、原子安装与注册表热重载，必须在 syncConfig 之前执行，使同一
   * 周期内携带新 Provider 的任务先拿到已加载的插件再校验绑定。插件同步
   * 失败只进入健康状态与错误日志，绝不打断主循环，也绝不改变当前
   * Provider 绑定（不允许借同步失败悄悄降级 Provider）。
   */
  async syncDeclaredPlugins(heartbeatResponse) {
    const pluginDir = this.pluginSyncDir || process.env.L2_PLUGIN_DIR || '';
    if (!pluginDir) {
      // 未配置插件目录的 Agent 不参与插件分发：没有可安装落点，跳过而非报错。
      this.latestPluginSync = null;
      return null;
    }
    let result;
    try {
      result = await this.pluginSyncImpl({
        pluginDir,
        nodeId: this.config.nodeId,
        controlUrl: this.config.controlUrl,
        getToken: () => this.state.getIdentity()?.agentToken,
        declaration: heartbeatResponse?.pluginSync,
        ...(this.pluginRegistry ? { registry: this.pluginRegistry } : {}),
        ...(this.config.agentVersion ? { coreVersion: this.config.agentVersion } : {}),
      });
    } catch (error) {
      // 契约上同步模块永不抛出；此兜底只防实现退化拖垮心跳主循环。
      const safe = publicError(error);
      result = { ok: false, state: '同步未完成', code: safe.code, message: safe.message, results: [] };
    }
    const failures = (Array.isArray(result?.results) ? result.results : [])
      .filter((item) => item?.action === '失败' || item?.action === '离线保留');
    this.latestPluginSync = {
      state: typeof result?.state === 'string' && result.state ? result.state : '同步未完成',
      ok: result?.ok === true,
      updatedAt: new Date().toISOString(),
      ...(typeof result?.code === 'string' ? { code: result.code } : {}),
      ...(typeof result?.message === 'string' ? { message: result.message } : {}),
      ...(failures.length > 0 ? { failures: failures.slice(0, 32) } : {}),
    };
    if (result?.ok !== true) {
      console.error(JSON.stringify({
        level: 'error',
        code: typeof result?.code === 'string' ? result.code : 'PLUGIN_SYNC_FAILED',
        message: (typeof result?.message === 'string' && result.message) || '插件同步未完成，已保留当前插件状态',
      }));
    }
    return result;
  }

  async validateConfig(config) {
    if (!config || !Number.isSafeInteger(config.configVersion) || config.configVersion < 0 || !Array.isArray(config.tasks)) {
      throw new AgentError('INVALID_CONFIG', 'config/pull 响应缺少 configVersion/tasks');
    }
    if (config.nodeId && config.nodeId !== this.config.nodeId) throw new AgentError('INVALID_CONFIG', '配置目标节点不匹配');
    if (config.validUntil && (!Number.isFinite(Date.parse(config.validUntil)) || Date.parse(config.validUntil) <= Date.now())) {
      throw new AgentError('CONFIG_EXPIRED', '配置有效期无效或已经过期');
    }
    const roots = await canonicalSourceRoots(this.config.sourceRoots);
    const errors = new Map();
    for (const task of config.tasks) {
      const id = taskIdOf(task);
      try {
        if (!id) throw new AgentError('INVALID_CONFIG', '任务缺少 taskId/id');
        const sources = sourcePathsOf(task, {});
        if (sources.length === 0) throw new AgentError('INVALID_CONFIG', '任务没有 sourcePaths/sources');
        for (const source of sources) await canonicalSource(source, roots);
        const taskFilters = filtersOf(task, {});
        const targets = task.targets || [];
        if (task.provider && task.provider !== 'local-fs') {
          // 有状态旧绑定仍做完整的账号坐标校验；direct/stateful 外部插件则允许
          // 同一个 Agent 承载多个 Provider，执行命令时再用保险库凭据打开实例。
          // 配置阶段不打开云盘、不要求把任务 Provider 写成全局 AGENT_PROVIDER。
          // 暂停和手动测试任务也必须过同一道纯元数据能力校验，避免启用后绕过。
          const bound = task.provider === this.config.provider
            && supportsProviderCapability(this.provider, 'accountAuth', 'validateTaskBinding');
          const registeredDirect = this.pluginRegistry?.hasStatefulProvider?.(task.provider) === true
            && providerSupports(task.provider, 'accountAuth', { registry: this.pluginRegistry })
            && providerSupports(task.provider, 'backupDraft', { registry: this.pluginRegistry });
          if (!bound && !registeredDirect) {
            throw new AgentError('CAPABILITY_UNAVAILABLE', '当前 Agent 未安装或该存储插件未声明任务所需的授权与备份能力');
          }
          const boundExternal = bound
            && this.pluginRegistry?.externalRegistration?.(task.provider)?.source === 'external';
          if (boundExternal && !registeredDirect) {
            throw new AgentError('CAPABILITY_UNAVAILABLE', '绑定的外部存储插件未声明完整的有状态授权与备份生命周期');
          }
          if (taskFilters.watchEnabled === true) {
            throw new AgentError('CAPABILITY_UNAVAILABLE', '云盘任务禁止 watch 自动写入');
          }
          if (bound) {
            this.provider.validateTaskBinding({
              task, state: this.state, config: this.config,
            });
          }
          for (const target of targets) {
            if (target.provider && target.provider !== task.provider) {
              throw new AgentError('CAPABILITY_UNAVAILABLE', '云盘任务不能混用其他目标 Provider');
            }
          }
        } else {
          if (task.provider === 'local-fs' && !localRepositoryRoot(this.config, {}, task)) {
            throw new AgentError('INVALID_CONFIG', 'local-fs 任务缺少存储账号根目录');
          }
          for (const target of targets) {
            if (target.provider && target.provider !== 'local-fs') throw new AgentError('CAPABILITY_UNAVAILABLE', 'MVP 仅支持 local-fs');
          }
        }
        if (task.subdirectory) assertRelativePath(task.subdirectory, 'subdirectory');
      } catch (error) {
        errors.set(id || `index:${config.tasks.indexOf(task)}`, publicError(error));
      }
    }
    return errors;
  }

  async syncConfig() {
    const config = await this.control.pullConfig(this.config.nodeId);
    const current = this.state.snapshot().appliedVersion;
    let errors;
    try {
      errors = await this.validateConfig(config);
      if (config.configVersion < current) throw new AgentError('CONFIG_ROLLBACK', '拒绝配置版本静默回滚');
    } catch (error) {
      const reason = publicError(error);
      for (const task of config?.tasks || []) {
        await this.control.ackConfig({
          nodeId: this.config.nodeId,
          taskId: taskIdOf(task),
          configVersion: Number.isSafeInteger(task.configVersion) ? task.configVersion : config.configVersion,
          status: 'REJECTED',
          reason: `${reason.code}: ${reason.message}`,
        });
      }
      return { applied: false, reason };
    }
    if (errors.size === 0) await this.state.applyConfig(config);
    for (const task of config.tasks) {
      const id = taskIdOf(task);
      const error = errors.get(id);
      await this.control.ackConfig({
        nodeId: this.config.nodeId,
        taskId: id,
        configVersion: Number.isSafeInteger(task.configVersion) ? task.configVersion : config.configVersion,
        status: errors.size === 0 ? 'APPLIED' : 'REJECTED',
        ...(errors.size > 0 ? { reason: error ? `${error.code}: ${error.message}` : 'CONFIG_TRANSACTION_REJECTED: 同批次其他任务无效，未部分应用' } : {}),
      });
    }
    return { applied: errors.size === 0, configVersion: config.configVersion };
  }

  async flushOutbox() {
    // Terminal command ACKs are an independent durable-outbox responsibility.
    // A RESTORE has no run events, and a delivered command may never be pulled
    // again, so event flushing alone cannot guarantee terminal ACK delivery.
    const terminalCommands = Object.values(this.state.snapshot().commands)
      .filter((command) => ['SUCCEEDED', 'FAILED'].includes(command.state))
      .sort((a, b) => a.receivedAt.localeCompare(b.receivedAt));
    let commandAcks = 0;
    for (const command of terminalCommands) {
      if (this.confirmedCommandAcks.has(command.id)) continue;
      await this.ackStoredCommand(command);
      commandAcks += 1;
    }
    const waitingCommands = Object.values(this.state.snapshot().commands)
      .filter((command) => ['WAITING_CONFIRMATION', 'WAITING_PROVIDER'].includes(command.state))
      .sort((a, b) => a.receivedAt.localeCompare(b.receivedAt));
    for (const command of waitingCommands) {
      const key = `${command.id}:${command.updatedAt}`;
      if (this.waitingCommandAcks.has(key)) continue;
      await this.ackWaitingCommand(command);
      commandAcks += 1;
    }
    const pending = this.state.pendingOutbox(EVENT_BATCH_MAX_EVENTS);
    if (pending.length === 0) return { accepted: 0, pending: 0, commandAcks };
    // 事件按 Outbox 顺序拆成多个批次：每批同时满足中心 events<=500 条与
    // 请求体 <=6 MiB（字节预算留出 JSON 包络余量）。拆分只依赖剩余列表
    // 的内容与顺序，重试得到相同批次与 batchId；部分确认后剩余列表变化，
    // 下一轮自然换新 batchId，避免与旧批内容冲突。
    const items = pending.map((event) => ({ key: event.eventKey, event: deliverableEvent(event, this.config.nodeId) }));
    const batches = [];
    let current = [];
    let currentBytes = 0;
    for (const item of items) {
      const eventBytes = jsonBytes(item.event);
      if (current.length > 0
        && (current.length >= EVENT_BATCH_MAX_EVENTS || currentBytes + eventBytes > EVENT_BATCH_MAX_BYTES)) {
        batches.push(current);
        current = [];
        currentBytes = 0;
      }
      current.push(item);
      currentBytes += eventBytes;
    }
    if (current.length > 0) batches.push(current);
    let accepted = 0;
    let firstFailure = null;
    for (const batch of batches) {
      const events = batch.map((item) => item.event);
      // 逐事件确认只允许命中“当前已发送子批次”内的事件（兼容仅回 eventKey
      // 的响应坐标）；响应声称接受尚未发送的后批事件时忽略之，绝不删除
      // 未投递事件。
      const keysByEvent = new Map();
      for (const item of batch) {
        keysByEvent.set(`${item.event.runId}:${item.event.sequence}`, item.key);
        keysByEvent.set(item.key, item.key);
      }
      // A retry of the same complete list must reuse its batch ID. After a partial
      // ACK the list changes, so a new ID avoids BATCH_ID_CONFLICT on the old one.
      const batchId = `outbox-v1-${createHash('sha256').update(JSON.stringify(events)).digest('hex')}`;
      let response;
      try {
        response = await this.control.sendEvents(this.config.nodeId, batchId, events);
      } catch (error) {
        // 断网立即中止本轮，由调用方按离线模式处理；单批协议失败只跳过
        // 该批，不阻塞其余批次（事件按 runId+sequence 幂等，乱序由中心合并）。
        if (isOfflineError(error)) throw error;
        firstFailure ??= error;
        continue;
      }
      const itemResults = response?.results || response?.eventResults || response?.items;
      if (!Array.isArray(itemResults)) {
        firstFailure ??= new AgentError('INVALID_CONTROL_RESPONSE', '事件响应缺少逐事件持久确认，保留全部 Outbox');
        continue;
      }
      const acceptedKeys = [];
      for (const result of itemResults) {
        if (!['ACCEPTED', 'DUPLICATE'].includes(result?.status)) continue;
        const key = (typeof result.eventKey === 'string' && keysByEvent.has(result.eventKey))
          ? keysByEvent.get(result.eventKey)
          : keysByEvent.get(`${result.runId}:${result.sequence}`);
        if (key && !acceptedKeys.includes(key)) acceptedKeys.push(key);
      }
      if (acceptedKeys.length > 0) await this.state.acknowledgeOutbox(acceptedKeys);
      accepted += acceptedKeys.length;
    }
    if (firstFailure) throw firstFailure;
    return { accepted, pending: this.state.snapshot().outbox.length, commandAcks };
  }

  findTask(payload) {
    if (payload.task) return payload.task;
    if (payload.taskSnapshot) return payload.taskSnapshot;
    const tasks = this.state.snapshot().config?.tasks || [];
    return tasks.find((task) => taskIdOf(task) === payload.taskId) || null;
  }

  async reportRunProgress(runId, stage, message, details = {}) {
    try {
      await this.state.recordRunEvent(runId, 'PROGRESS', { stage, message, ...details });
      await this.flushOutbox();
    } catch {
      // 进度上报失败保留在 outbox，不阻断实际文件处理或上传。
    }
  }

  async executeBackup(command, { confirmPlan, replanExpired = false } = {}) {
    const payload = command.payload;
    const task = this.findTask(payload);
    const taskId = payload.taskId || taskIdOf(task);
    const runId = command.runId || payload.runId || payload.run?.id || command.id;
    const requestedProvider = explicitStorageProvider(task, payload);
    const externallyRegistered = requestedProvider
      && this.pluginRegistry?.externalRegistration?.(requestedProvider)?.source === 'external';
    const taskProviderCapable = requestedProvider
      && this.pluginRegistry?.hasStatefulProvider?.(requestedProvider) === true
      && providerSupports(requestedProvider, 'accountAuth', { registry: this.pluginRegistry })
      && providerSupports(requestedProvider, 'backupDraft', { registry: this.pluginRegistry });
    const needsTaskProvider = requestedProvider && requestedProvider !== 'local-fs'
      && taskProviderCapable
      && (requestedProvider !== boundStorageProvider(this.provider, this.config)
        || !supportsProviderCapability(this.provider, 'accountAuth', 'validateTaskBinding')
        || !supportsProviderCapability(this.provider, 'backupDraft', 'createBackupDraft'));
    const failPreflight = async (error) => {
      // 所有执行前错误都结束本次运行并 ACK，禁止已领取命令永久停留在
      // RECEIVED/ACCEPTED；沿用正常失败事件让中心结束对应 run。
      await this.state.beginCommand(command.id, runId, { taskId });
      const failure = publicError(error);
      const stored = await this.state.finishCommand(command.id, {
        succeeded: false,
        result: { commandId: command.id, runId, error: failure },
        message: `${failure.code}: ${failure.message}`,
        runId,
        eventPayload: { commandId: command.id, taskId, versionId: runId, error: failure },
      });
      await this.ackStoredCommand(stored);
    };
    // 不修改 this.provider：不同任务/账号可以并存，每次执行只使用自己的
    // Provider 和当次保险库凭据，避免全局切换串号。
    let provider = this.provider;
    let naming;
    let usesCloudBackup;
    let encrypted;
    try {
      if (requestedProvider && requestedProvider !== 'local-fs'
        && externallyRegistered && !taskProviderCapable) {
        throw new AgentError('CAPABILITY_UNAVAILABLE', '外部存储插件未声明完整的有状态授权与备份生命周期');
      }
      if (needsTaskProvider) {
        provider = await this.providerForCommand({ ...payload, provider: requestedProvider }, task);
      }
      naming = cloudPackageNaming(provider, payload, task, this.config.nodeName);
      // 显式 local-fs 任务与云盘绑定隔离；显式未知/未绑定 Provider 在写入前 fail closed。
      usesCloudBackup = usesBoundCloudProvider(task, payload, provider, this.config, 'createBackupDraft');
      encrypted = resolveBackupEncryption(payload, task, { requireExplicit: usesCloudBackup });
    } catch (error) {
      await failPreflight(error);
      return;
    }
    const { accountName, taskName, nodeName: packageNodeName } = naming;
    await this.state.beginCommand(command.id, runId, { taskId });
    const abortController = new AbortController();
    this.activeRunControllers.set(runId, abortController);
    let outcome;
    try {
      assertBoundCloudProvider(task, payload, provider, this.config, 'createBackupDraft', '云盘备份');
      if (task?.provider && task.provider !== 'local-fs') {
        if (!supportsProviderCapability(provider, 'accountAuth', 'validateTaskBinding')) {
          throw new AgentError('CAPABILITY_UNAVAILABLE', '显式云盘任务不能回退到其他 Provider');
        }
        if (payload.offline === true) {
          throw new AgentError('CAPABILITY_UNAVAILABLE', '离线云盘写入被拒绝');
        }
        const manualRun = payload.manualTest === true
          || ['manual', 'manualTest', 'run_now', 'on_demand'].includes(payload.trigger);
        const scheduledRun = (payload.scheduled === true || payload.trigger === 'scheduled') && task.manualOnly !== true;
        if (!manualRun && !scheduledRun) {
          throw new AgentError('CAPABILITY_UNAVAILABLE', '云盘备份需要普通手动或在线 scheduled 执行坐标');
        }
        await useCloudAccount(provider, payload, task);
        if (typeof provider.usePackageNaming === 'function') {
          provider.usePackageNaming({
            nodeName: packageNodeName,
            accountName,
            taskName,
          });
        }
        provider.validateTaskBinding({
          task, payload, state: this.state, config: this.config,
        });
      }
      const sourcePaths = sourcePathsOf(task, payload);
      if (sourcePaths.length === 0) throw new AgentError('INVALID_COMMAND', '备份命令未提供可用源路径');
      const filters = filtersOf(task, payload);
      if (task?.provider && task.provider !== 'local-fs' && filters.watchEnabled === true) {
        throw new AgentError('CAPABILITY_UNAVAILABLE', '云盘任务禁止 watch 自动写入');
      }
      const backupRequest = {
        runId,
        taskId,
        nodeId: this.config.nodeId,
        ...(packageNodeName !== undefined ? { nodeName: packageNodeName } : {}),
        ...(accountName !== undefined ? { storageAccountName: accountName } : {}),
        ...(taskName !== undefined ? { taskName } : {}),
        sourcePaths,
        sourceRoots: this.config.sourceRoots,
        repositoryRoot: usesCloudBackup ? this.config.repositoryRoot : localRepositoryRoot(this.config, payload, task),
        provider: usesCloudBackup ? provider : undefined,
        confirmPlan: confirmPlan || this.confirmProviderPlan,
        onProgress: (stage, message, details) => this.reportRunProgress(runId, stage, message, details),
        replanExpired,
        encrypted,
        masterKey: this.config.masterKey,
        subdirectory: payload.subdirectory ?? task?.subdirectory ?? '',
        stabilityMs: payload.stabilityMs,
        stableWindowMs: filters.stableWindowMs,
        filters,
        excludedRoots: [this.state.dir, this.config.restoreRoot, this.config.downloadRoot],
        maxFiles: this.config.maxBackupFiles,
        maxBytes: this.config.maxBackupBytes,
        signal: abortController.signal,
      };
      const retryBudget = Number.isSafeInteger(this.config.backupRetryAttempts)
        && this.config.backupRetryAttempts >= 0 ? this.config.backupRetryAttempts : 0;
      const retryBaseMs = Number.isFinite(this.config.backupRetryBaseMs)
        && this.config.backupRetryBaseMs >= 0 ? this.config.backupRetryBaseMs : 0;
      // 总重试时限：从第一次可重试失败起累计已耗时与计划退避，只在两次
      // 尝试之间判定，进行中的长文件操作不会被强行中断；0 为显式关闭。
      const retryTotalMs = Number.isSafeInteger(this.config.backupRetryTotalMs)
        ? Math.max(0, this.config.backupRetryTotalMs) : DEFAULT_BACKUP_RETRY_TOTAL_MS;
      const retryClock = () => {
        const value = Number(this.now());
        return Number.isFinite(value) ? value : 0;
      };
      const maxAttempts = 1 + retryBudget;
      let result;
      let retryWindowStartMs = null;
      for (let attempt = 1; ; attempt += 1) {
        if (abortController.signal.aborted) throw new AgentError('CANCELLED', '备份已按请求取消');
        try {
          result = await directBackup(backupRequest);
          break;
        } catch (error) {
          // 不重试：等待类（人工确认/核查原操作）、不可重试错误、内层插件
          // 已耗尽自身重试预算（retryBudgetExhausted=true，内层约定外层
          // 不得重新发起同一次上传）或达到次数上限。
          if (isProviderWait(error) || error?.retryable !== true
            || error?.retryBudgetExhausted === true
            || NON_RETRYABLE_RUN_ERROR_CODES.has(String(error?.code || ''))
            || attempt >= maxAttempts) throw error;
          if (retryWindowStartMs === null) retryWindowStartMs = retryClock();
          const delayMs = Math.min(300_000, retryBaseMs * (2 ** (attempt - 1)));
          if (retryTotalMs > 0 && retryClock() - retryWindowStartMs + delayMs > retryTotalMs) {
            await this.reportRunProgress(
              runId,
              '自动重试时限已用尽',
              `重试窗口累计超过总时限 ${Math.round(retryTotalMs / 1000)} 秒，停止重试并按最后一次失败如实上报`,
              { attempt, maxAttempts, retryTotalMs, error: publicError(error).code },
            );
            throw error;
          }
          await this.reportRunProgress(
            runId,
            `自动重试 ${attempt}/${maxAttempts - 1}`,
            `第 ${attempt} 次执行失败，${Math.round(delayMs / 1000)} 秒后自动重试`,
            { attempt: attempt + 1, maxAttempts, error: publicError(error).code },
          );
          if (delayMs > 0) await sleep(delayMs);
          if (abortController.signal.aborted) throw new AgentError('CANCELLED', '备份已按请求取消');
          // 复核：进度上报与退避等待本身也消耗时间，窗口可能已经超限；
          // 超窗后不得再多发一次尝试，进行中的长文件操作不受影响。
          if (retryTotalMs > 0 && retryClock() - retryWindowStartMs > retryTotalMs) {
            await this.reportRunProgress(
              runId,
              '自动重试时限已用尽',
              `退避等待后重试窗口已超过总时限 ${Math.round(retryTotalMs / 1000)} 秒，不再发起下一次尝试`,
              { attempt: attempt + 1, maxAttempts, retryTotalMs, error: publicError(error).code },
            );
            throw error;
          }
        }
      }
      const configuredTask = (this.state.snapshot().config?.tasks || [])
        .find((candidate) => taskIdOf(candidate) === taskId);
      const wholeConfiguredTask = configuredTask
        && payload.filters === undefined
        && JSON.stringify(sourcePaths) === JSON.stringify(sourcePathsOf(configuredTask, {}))
        && (payload.subdirectory ?? task?.subdirectory ?? '') === (configuredTask.subdirectory || '');
      const configuredFilters = wholeConfiguredTask ? filtersOf(configuredTask, {}) : null;
      const discoveryBaseline = configuredFilters?.watchEnabled && result.summary.sourceFingerprint
        ? {
          taskId,
          configKey: discoveryConfigKey(configuredTask, configuredFilters),
          fingerprint: result.summary.sourceFingerprint,
          observedAt: result.createdAt,
          reason: 'backup',
        }
        : null;
      outcome = {
        succeeded: true,
        result: { ...result, commandId: command.id },
        discoveryBaseline,
        message: '备份版本已完成逐文件强核验',
        runId,
        eventPayload: {
          commandId: command.id,
          taskId,
          versionId: result.versionId,
          createdAt: result.createdAt,
          sizeBytes: result.sizeBytes,
          fileCount: result.fileCount,
          verification: '强核验',
          verificationLevel: result.verificationLevel,
          manifestDigest: result.manifestDigest,
          manifest: result.manifest,
          manifestTruncated: result.manifestTruncated,
          objects: result.objects || [],
          objectsTruncated: result.objectsTruncated === true,
          ...(Number.isSafeInteger(result.objectsTotal) ? { objectsTotal: result.objectsTotal } : {}),
          ...(result.objectsDigest ? { objectsDigest: result.objectsDigest } : {}),
          ...(Number.isSafeInteger(result.objectsBytes) ? { objectsBytes: result.objectsBytes } : {}),
          summary: backupRunSuccessSummary(result.summary, encrypted),
          summaryDetails: result.summary,
        },
      };
    } catch (error) {
      const failure = publicError(error);
      const pendingProviderOperation = providerOperationOf(error);
      if (isProviderWait(error) && pendingProviderOperation) {
        this.activeRunControllers.delete(runId);
        const waitState = ['PROVIDER_CONFIRMATION_REQUIRED', 'PROVIDER_PLAN_EXPIRED'].includes(error.code)
          ? 'WAITING_CONFIRMATION' : 'WAITING_PROVIDER';
        const waiting = await this.state.waitCommand(command.id, {
          state: waitState,
          result: { commandId: command.id, runId, status: waitState, error: failure },
          message: waitState === 'WAITING_CONFIRMATION' ? '等待人工确认云盘写入计划' : '等待核查原云盘操作，未重新提交',
          runId,
          pendingProviderOperation,
          waitCommand: error.code === 'PROVIDER_PLAN_EXPIRED' ? 'REPLAN_PROVIDER_PLAN'
            : waitState === 'WAITING_CONFIRMATION' ? 'CONFIRM_PROVIDER_PLAN' : 'QUERY_PROVIDER_OPERATION',
          resumeCommand: { commandId: command.id, type: command.type },
          eventPayload: { commandId: command.id, taskId, versionId: runId, stage: waitState, error: failure },
        });
        await this.ackWaitingCommand(waiting);
        return;
      }
      outcome = {
        succeeded: false,
        result: { commandId: command.id, runId, error: failure },
        message: `${failure.code}: ${failure.message}`,
        runId,
        eventPayload: { commandId: command.id, taskId, versionId: runId, error: failure },
      };
    }
    const stored = await this.state.finishCommand(command.id, outcome);
    this.activeRunControllers.delete(runId);
    await this.ackStoredCommand(stored);
  }

  async executeScanPreview(command) {
    await this.state.beginCommand(command.id);
    let outcome;
    try {
      const task = this.findTask(command.payload);
      const filters = filtersOf(task, command.payload);
      const result = await previewSources({
        sourcePaths: command.payload.sourcePaths,
        sourceRoots: this.config.sourceRoots,
        excludedRoots: [this.state.dir, this.config.restoreRoot, this.config.repositoryRoot, this.config.downloadRoot].filter(Boolean),
        maxFiles: command.payload.maxFiles ?? 10_000,
        maxBytes: command.payload.maxBytes ?? 1024 * 1024 * 1024 * 1024,
        filters,
        stableWindowMs: filters.stableWindowMs,
      });
      outcome = {
        succeeded: true,
        result: { ...result, commandId: command.id, previewId: command.payload.previewId || null },
        message: `扫描预览完成：${result.fileCount} 个文件，${result.totalBytes} 字节；跳过 ${result.skipped.oversizedFileCount} 个超限文件、${result.skipped.unstableFileCount} 个未稳定文件；未创建备份`,
      };
    } catch (error) {
      const failure = publicError(error);
      outcome = {
        succeeded: false,
        result: { commandId: command.id, error: failure },
        message: `${failure.code}: ${failure.message}`,
      };
    }
    const stored = await this.state.finishCommand(command.id, outcome);
    await this.ackStoredCommand(stored);
  }

  async executeStorageBrowse(command) {
    await this.state.beginCommand(command.id);
    const payload = command.payload || {};
    const coordinates = {
      browseId: payload.browseId || null,
      accountId: payload.accountId || null,
      provider: payload.provider || this.provider?.type || this.config.provider || null,
      path: payload.path || '',
      cursor: payload.cursor ?? null,
      rootRef: payload.rootRef || null,
      authGeneration: Number.isSafeInteger(payload.config?.authGeneration) ? payload.config.authGeneration : null,
      ...(typeof payload.config?.namePath === 'string' ? { namePath: payload.config.namePath } : {}),
    };
    let outcome;
    try {
      optionalAuthGeneration(payload.config);
      if (typeof payload.browseId !== 'string' || !payload.browseId
        || typeof payload.accountId !== 'string' || !payload.accountId) {
        throw new AgentError('INVALID_COMMAND', '目录浏览缺少 browseId/accountId');
      }
      let provider;
      if ((payload.provider || this.provider?.type || this.config.provider) === 'local-fs') {
        if (!payload.rootRef) throw new AgentError('INVALID_COMMAND', 'local-fs 目录浏览缺少 rootRef');
        provider = await LocalFsProvider.open(payload.rootRef);
      } else {
        // 目录浏览也必须服从命令显式指定的外部 Provider。directMode=false
        // 时复用 this.provider 会把云盘命令误送到 local-fs，导致根目录误报。
        provider = this.directMode?.() === true || (payload.provider && payload.provider !== 'local-fs')
          ? await this.providerForCommand(payload)
          : this.provider || await openProvider(this.config);
        await useCloudAccount(provider, payload);
      }
      let result;
      if (provider.type === 'plugin') {
        if (payload.provider && payload.provider !== provider.id) {
          throw new AgentError('ACCOUNT_CONFIG_MISMATCH', '目录浏览插件与当前 Agent 本地绑定不一致');
        }
        const listed = await provider.listDirectory({ path: payload.path || '/', cursor: payload.cursor });
        result = {
          entries: listed.items,
          nextCursor: listed.nextCursor,
          truncated: listed.truncated,
        };
      } else {
        if (typeof provider.browseDirectory !== 'function') {
          throw new AgentError('CAPABILITY_UNAVAILABLE', '当前 Provider 不支持只读目录浏览');
        }
        result = await provider.browseDirectory(payload);
      }
      outcome = {
        succeeded: true,
        result: { ...coordinates, ...result },
        message: `目录浏览完成：${result.entries.length} 项${result.truncated ? '，仍有后续分页' : ''}`,
      };
    } catch (error) {
      const failure = publicError(error);
      outcome = {
        succeeded: false,
        result: { ...coordinates, entries: [], nextCursor: null, truncated: false, error: failure },
        message: `${failure.code}: ${failure.message}`,
      };
    }
    const stored = await this.state.finishCommand(command.id, outcome);
    await this.ackStoredCommand(stored);
  }

  async executeSourceBrowse(command) {
    await this.state.beginCommand(command.id);
    const payload = command.payload || {};
    const requestedSourceRoot = payload.sourceRoot ?? payload.root;
    const coordinates = {
      browseId: typeof payload.browseId === 'string' ? payload.browseId : null,
      nodeId: this.config.nodeId,
      sourceRoot: typeof requestedSourceRoot === 'string' ? requestedSourceRoot : null,
      path: typeof payload.path === 'string' ? payload.path : '',
      cursor: payload.cursor ?? null,
    };
    let outcome;
    try {
      requiredCommandText(payload.browseId, 'browseId', 128);
      requiredCommandText(requestedSourceRoot, 'sourceRoot', 1024);
      const roots = await canonicalSourceRoots(this.config.sourceRoots);
      const { source } = await canonicalSource(requestedSourceRoot, roots);
      if (!roots.includes(source)) throw new AgentError('SOURCE_OUTSIDE_WHITELIST', 'sourceRoot 必须是节点已授权的完整来源根');
      const relative = safeSourceRelative(payload.path ?? '');
      const candidate = path.resolve(source, relative || '.');
      if (candidate !== source && !candidate.startsWith(`${source}${path.sep}`)) {
        throw new AgentError('PATH_FORBIDDEN', '来源目录浏览超出授权根');
      }
      await assertNoSymlinkComponents(candidate);
      const directory = await realpath(candidate).catch(() => {
        throw new AgentError('SOURCE_NOT_FOUND', '来源目录不存在或不可读取');
      });
      if (directory !== source && !directory.startsWith(`${source}${path.sep}`)) {
        throw new AgentError('PATH_FORBIDDEN', '来源目录符号链接超出授权根');
      }
      const stat = await lstat(directory);
      if (!stat.isDirectory() || stat.isSymbolicLink()) throw new AgentError('NOT_DIRECTORY', '来源浏览目标不是目录');
      const generation = `${stat.dev}:${stat.ino}:${stat.mtimeMs}:${stat.ctimeMs}`;
      let after = '';
      if (payload.cursor !== null && payload.cursor !== undefined && payload.cursor !== '') {
        let decoded;
        try { decoded = JSON.parse(Buffer.from(String(payload.cursor), 'base64url').toString('utf8')); } catch {
          throw new AgentError('CURSOR_INVALID', '来源目录游标格式无效');
        }
        if (decoded.sourceRoot !== source || decoded.path !== relative || typeof decoded.after !== 'string') {
          throw new AgentError('CURSOR_INVALID', '来源目录游标与来源根或路径不匹配');
        }
        if (decoded.generation !== generation) throw new AgentError('CURSOR_STALE', '来源目录已变化，请重新浏览');
        after = decoded.after;
      }
      const names = (await readdir(directory)).sort((left, right) => Buffer.from(left).compare(Buffer.from(right)));
      const entries = [];
      for (const name of names) {
        const item = await lstat(path.join(directory, name));
        if (item.isSymbolicLink()) continue;
        if (item.isDirectory()) {
          entries.push({
            name,
            type: 'directory',
            path: relative ? `${relative}/${name}` : name,
            modifiedAt: item.mtime.toISOString(),
          });
        } else if (payload.includeFiles === true && item.isFile()) {
          entries.push({
            name,
            type: 'file',
            path: relative ? `${relative}/${name}` : name,
            sizeBytes: item.size,
            modifiedAt: item.mtime.toISOString(),
          });
        }
      }
      const remaining = after ? entries.filter((item) => Buffer.from(item.name).compare(Buffer.from(after)) > 0) : entries;
      const page = remaining.slice(0, 100);
      const truncated = remaining.length > page.length;
      const nextCursor = truncated && page.length ? Buffer.from(JSON.stringify({
        sourceRoot: source, path: relative, generation, after: page.at(-1).name,
      })).toString('base64url') : null;
      outcome = {
        succeeded: true,
        result: { ...coordinates, sourceRoot: source, path: relative, entries: page, nextCursor, truncated },
        message: `来源目录浏览完成：${page.length} 项`,
      };
    } catch (error) {
      const failure = publicError(error);
      outcome = {
        succeeded: false,
        result: { ...coordinates, entries: [], nextCursor: null, truncated: false, error: failure },
        message: `${failure.code}: ${failure.message}`,
      };
    }
    const stored = await this.state.finishCommand(command.id, outcome);
    await this.ackStoredCommand(stored);
  }

  async executeStorageFolderCreate(command) {
    await this.state.beginCommand(command.id);
    const payload = command.payload || {};
    const deleting = payload.operation === 'DELETE';
    const coordinates = {
      folderId: typeof payload.folderId === 'string' ? payload.folderId : null,
      accountId: typeof payload.accountId === 'string' ? payload.accountId : null,
      provider: typeof payload.provider === 'string' ? payload.provider : this.provider?.type || null,
      parentPath: typeof payload.parentPath === 'string' ? payload.parentPath : null,
      name: typeof payload.name === 'string' ? payload.name : null,
      rootRef: typeof payload.rootRef === 'string' ? payload.rootRef : null,
      authGeneration: Number.isSafeInteger(payload.config?.authGeneration) ? payload.config.authGeneration : null,
      ...(typeof payload.config?.namePath === 'string' ? { namePath: payload.config.namePath } : {}),
    };
    let outcome;
    try {
      if (payload.operation !== undefined && !['CREATE', 'DELETE'].includes(payload.operation)) {
        throw new AgentError('INVALID_COMMAND', '云盘目录命令 operation 无效');
      }
      requiredCommandText(payload.folderId, 'folderId', 128);
      requiredCommandText(payload.accountId, 'accountId', 200);
      requiredCommandText(payload.rootRef, 'rootRef', 512);
      requiredCommandText(payload.name, 'name', 255);
      if (deleting) {
        requiredCommandText(payload.provider, 'provider', 32);
        if (payload.provider !== (this.provider?.id || this.provider?.type || this.config.provider)) {
          throw new AgentError('PROVIDER_MISMATCH', '目录删除请求 Provider 与当前 Agent 不一致');
        }
        if (typeof payload.parentPath !== 'string') throw new AgentError('INVALID_COMMAND', '目录删除缺少 parentPath');
      }
      const provider = this.provider || await openProvider(this.config);
      await useCloudAccount(provider, payload);
      const method = deleting ? 'deleteFolder' : 'createFolder';
      if (!supportsProviderCapability(provider, 'accountBrowse', method)) {
        throw new AgentError('CAPABILITY_UNAVAILABLE', deleting ? '当前 Provider 不支持云盘空目录删除' : '当前 Provider 不支持云盘目录创建');
      }
      optionalAuthGeneration(payload.config);
      const result = await provider[method](payload);
      if (deleting) {
        const expectedPath = payload.parentPath ? `${payload.parentPath}/${payload.name}` : payload.name;
        if (result?.deletedPath !== expectedPath || typeof result.deleted !== 'boolean') {
          throw new AgentError('PROVIDER_PROTOCOL_ERROR', '云盘目录删除结果缺少原路径或明确的 deleted 布尔值');
        }
        outcome = {
          succeeded: true,
          result: { ...coordinates, deletedPath: result.deletedPath, deleted: result.deleted },
          message: result.deleted ? '云盘空目录已删除' : '云盘目录已不存在',
        };
      } else {
        outcome = {
          succeeded: true,
          result: { ...coordinates, ...result, createdPath: result.path },
          message: result.created ? '云盘目录已创建' : '云盘目录已存在',
        };
      }
    } catch (error) {
      const failure = publicError(error);
      outcome = {
        succeeded: false,
        result: { ...coordinates, error: failure },
        message: `${failure.code}: ${failure.message}`,
      };
    }
    const stored = await this.state.finishCommand(command.id, outcome);
    await this.ackStoredCommand(stored);
  }

  async executeDirectCloudAuth(command) {
    await this.state.beginCommand(command.id);
    const payload = command.payload || {};
    const coordinates = {
      authId: typeof payload.authId === 'string' ? payload.authId : null,
      accountId: typeof payload.accountId === 'string' ? payload.accountId : null,
      provider: typeof payload.provider === 'string' ? payload.provider : this.config.provider,
      profile: typeof payload.profile === 'string' ? payload.profile : null,
      authGeneration: Number.isSafeInteger(payload.authGeneration) && payload.authGeneration > 0 ? payload.authGeneration : null,
    };
    let outcome;
    let issuedCredential = null;
    try {
      requiredCommandText(payload.authId, 'authId');
      requiredCommandText(payload.accountId, 'accountId');
      if (!Number.isSafeInteger(payload.authGeneration) || payload.authGeneration < 1) {
        throw new AgentError('INVALID_COMMAND', '授权命令必须携带 Server 期望的新 authGeneration');
      }
      const id = payload.provider || this.config.provider;
      if (id !== this.config.provider || this.config.plugin?.id !== id) {
        throw new AgentError('ACCOUNT_CONFIG_MISMATCH', '直接授权 Provider 与当前 Agent 绑定不一致');
      }
      if (!this.pluginRegistry.hasDirectAuthorization(id)) {
        throw new AgentError('CAPABILITY_UNAVAILABLE', `云盘插件 ${id} 不支持官方直接授权`);
      }
      let record = this.directAuthSessions.get(payload.authId);
      if (record && (record.provider !== id || record.accountId !== payload.accountId)) {
        throw new AgentError('ACCOUNT_CONFIG_MISMATCH', '直接授权会话与账号或 Provider 不一致');
      }
      if (record && record.authGeneration !== payload.authGeneration) {
        throw new AgentError('ACCOUNT_CONFIG_MISMATCH', '直接授权会话的授权代次已变化');
      }
      if (!record || payload.forceReauth === true) {
        if (payload.forceReauth === true) this.directAuthSessions.delete(payload.authId);
        const auth = this.pluginRegistry.createDirectAuthorization(id, {
          ...this.config.plugin.directOptions,
          ...this.directOptions,
          fetchImpl: this.directFetchImpl,
          now: this.now,
        });
        const begun = await auth.begin();
        record = {
          auth,
          provider: id,
          accountId: payload.accountId,
          authGeneration: payload.authGeneration,
          session: begun.session,
          expiresAt: begun.expiresAt,
          authPageUrl: begun.authPageUrl,
          qrImageDataUri: begun.qrImageDataUri,
        };
        this.directAuthSessions.set(payload.authId, record);
      }
      const now = Number(this.now());
      if (!Number.isFinite(now) || record.expiresAt <= now) {
        this.directAuthSessions.delete(payload.authId);
        throw new AgentError('AUTH_EXPIRED', '直接授权会话已过期，请重新发起');
      }
      const result = await record.auth.poll(record.session);
      record.session = result.session;
      if (result.status === 'EXPIRED') {
        this.directAuthSessions.delete(payload.authId);
        throw new AgentError('AUTH_EXPIRED', '直接授权会话已过期，请重新发起');
      }
      if (result.status === 'AUTH_REQUIRED') {
        outcome = {
          succeeded: true,
          result: {
            ...coordinates,
            authRequired: true,
            ...(record.authPageUrl !== undefined ? { authPageUrl: safeAuthPageUrl(record.authPageUrl) } : {}),
            qrImageDataUri: safeQrImageDataUri(record.qrImageDataUri),
          },
          message: '等待用户完成官方云盘授权',
        };
      } else if (result.status === 'SUCCEEDED') {
        const selected = await this.openDirectCredential(result.credential);
        const root = selected.capabilities?.ensureDirectory === false
          ? { path: DEFAULT_EXTERNAL_ROOT_NAME_PATH }
          : await selected.ensureDirectory(DEFAULT_EXTERNAL_ROOT_NAME_PATH);
        this.provider = selected;
        this.directAuthSessions.delete(payload.authId);
        issuedCredential = result.credential;
        outcome = {
          succeeded: true,
          result: {
            ...coordinates, authRequired: false, rootRef: root.path, namePath: root.path,
          },
          message: '官方云盘授权与固定备份根已核验',
        };
      } else {
        throw new AgentError('PROVIDER_PROTOCOL_ERROR', '官方直接授权返回了不可继续的状态');
      }
    } catch (error) {
      const safe = error instanceof AgentError ? error : new AgentError('CLOUD_AUTH_FAILED', '官方云盘授权处理失败');
      const failure = publicError(safe);
      outcome = {
        succeeded: false,
        result: { ...coordinates, error: failure },
        message: `${failure.code}: ${failure.message}`,
      };
    }
    const stored = await this.state.finishCommand(command.id, outcome);
    if (issuedCredential) {
      this.directCredentialUpdates.set(command.id, {
        accountId: payload.accountId,
        authGeneration: payload.authGeneration,
        baseCredentialVersion: payload.credentialVersion ?? null,
        credential: issuedCredential,
      });
    }
    await this.ackStoredCommand(stored);
  }

  async executeCloudAuth(command) {
    if (this.directMode?.() === true) return this.executeDirectCloudAuth(command);
    await this.state.beginCommand(command.id);
    const payload = command.payload || {};
    const coordinates = {
      authId: typeof payload.authId === 'string' ? payload.authId : null,
      accountId: typeof payload.accountId === 'string' ? payload.accountId : null,
      profile: typeof payload.profile === 'string' ? payload.profile : null,
      authGeneration: Number.isSafeInteger(payload.authGeneration) && payload.authGeneration > 0 ? payload.authGeneration : null,
    };
    let outcome;
    try {
      requiredCommandText(payload.authId, 'authId');
      requiredCommandText(payload.accountId, 'accountId');
      requiredCommandText(payload.profile, 'profile', 64);
      if (!Number.isSafeInteger(payload.authGeneration) || payload.authGeneration < 1) {
        throw new AgentError('INVALID_COMMAND', '授权命令必须携带 Server 期望的新 authGeneration');
      }
      const provider = this.provider || await openProvider(this.config);
      if (!supportsProviderCapability(provider, 'accountAuth', 'applyAuthResult')) {
        throw new AgentError('CAPABILITY_UNAVAILABLE', '当前 Provider 不支持云盘账号授权');
      }
      const result = await provider.authenticate({
        authId: payload.authId,
        authGeneration: payload.authGeneration,
        forceReauth: payload.forceReauth === true,
      });
      const applied = await provider.applyAuthResult({
        result, payload, state: this.state, config: this.config,
      });
      if (applied?.authRequired === true) {
        outcome = {
          succeeded: true,
          result: {
            ...coordinates,
            authRequired: true,
            authPageUrl: safeAuthPageUrl(applied.authPageUrl),
            ...(applied.qrImageDataUri !== undefined ? { qrImageDataUri: safeQrImageDataUri(applied.qrImageDataUri) } : {}),
          },
          message: '等待用户完成云盘账号授权',
        };
      } else {
        outcome = {
          succeeded: true,
          result: { ...coordinates, authRequired: false, rootRef: applied.rootRef, namePath: applied.namePath },
          message: '云盘授权与固定备份根已核验',
        };
      }
    } catch (error) {
      const safe = error instanceof AgentError ? error : new AgentError('CLOUD_AUTH_FAILED', '云盘授权处理失败', { cause: error });
      const failure = publicError(safe);
      outcome = {
        succeeded: false,
        result: { ...coordinates, error: failure },
        message: `${failure.code}: ${failure.message}`,
      };
    }
    const stored = await this.state.finishCommand(command.id, outcome);
    await this.ackStoredCommand(stored);
  }

  async executeBackupDelete(command) {
    await this.state.beginCommand(command.id);
    const payload = command.payload || {};
    const versionId = typeof payload.versionId === 'string' ? payload.versionId : null;
    const coordinates = {
      deletionId: typeof payload.deletionId === 'string' ? payload.deletionId : null,
      versionId,
      runId: typeof payload.runId === 'string' ? payload.runId : versionId,
      accountId: typeof payload.accountId === 'string' ? payload.accountId : null,
      provider: typeof payload.provider === 'string' ? payload.provider : null,
      rootRef: typeof payload.rootRef === 'string' ? payload.rootRef : null,
      authGeneration: Number.isSafeInteger(payload.config?.authGeneration) ? payload.config.authGeneration : null,
      ...(typeof payload.config?.namePath === 'string' ? { namePath: payload.config.namePath } : {}),
      ...(payload.taskId !== undefined ? { taskId: payload.taskId } : {}),
    };
    let outcome;
    try {
      requiredCommandText(payload.deletionId, 'deletionId', 128);
      requiredCommandText(payload.versionId, 'versionId', 128);
      requiredCommandText(payload.accountId, 'accountId', 200);
      requiredCommandText(payload.provider, 'provider', 32);
      requiredCommandText(payload.rootRef, 'rootRef', 512);
      if (payload.offline === true) throw new AgentError('CAPABILITY_UNAVAILABLE', '离线排队删除被拒绝');
      let selected;
      if ((payload.provider || this.provider?.type || this.config.provider) === 'local-fs') {
        if (!payload.rootRef) throw new AgentError('INVALID_COMMAND', 'local-fs 删除缺少 rootRef');
        selected = await LocalFsProvider.open(payload.rootRef);
      } else {
        selected = this.provider || await openProvider(this.config);
        await useCloudAccount(selected, payload, this.findTask(payload));
      }
      if (payload.provider !== selected?.type) throw new AgentError('PROVIDER_MISMATCH', '删除请求 Provider 与当前 Agent 不一致');
      if (selected.type === 'local-fs' && payload.rootRef !== selected.root) {
        selected = await LocalFsProvider.open(payload.rootRef);
      }
      if (typeof selected?.deleteVersion !== 'function') throw new AgentError('CAPABILITY_UNAVAILABLE', '当前 Provider 不支持版本删除');
      if (selected.type !== 'local-fs') {
        if (!payload.config || typeof payload.config !== 'object' || !payload.config.profile) {
          throw new AgentError('INVALID_COMMAND', '云盘删除缺少账号绑定配置');
        }
        optionalAuthGeneration(payload.config);
      }
      const result = await selected.deleteVersion({
        versionId: payload.versionId,
        rootRef: payload.rootRef,
        accountId: payload.accountId,
        subdirectory: payload.subdirectory ?? '',
        ...(selected.type === 'local-fs' ? { masterKey: this.config.masterKey } : {}),
        ...(payload.createdAt ?? payload.backupSet?.createdAt ?? this.findTask(payload)?.createdAt) !== undefined
          ? { createdAt: payload.createdAt ?? payload.backupSet?.createdAt ?? this.findTask(payload)?.createdAt } : {},
        config: payload.config || {},
        ...(payload.legacyPackageNamingUnverified !== undefined
          ? { legacyPackageNamingUnverified: payload.legacyPackageNamingUnverified } : {}),
        ...(payload.legacyPackageIdentity !== undefined
          ? { legacyPackageIdentity: payload.legacyPackageIdentity } : {}),
      });
      if (result?.remoteDeleted !== true || !Number.isSafeInteger(result?.removed) || result.removed < 0) {
        throw new AgentError('PROVIDER_PROTOCOL_ERROR', '版本删除结果无效');
      }
      outcome = {
        succeeded: true,
        result: { ...coordinates, remoteDeleted: true, removed: result.removed },
        message: result.removed === 0 ? '版本已不存在，删除幂等完成' : '版本已删除',
      };
    } catch (error) {
      const failure = publicError(error);
      outcome = {
        succeeded: false,
        result: { ...coordinates, error: failure },
        message: `${failure.code}: ${failure.message}`,
      };
    }
    const stored = await this.state.finishCommand(command.id, outcome);
    await this.ackStoredCommand(stored);
  }

  async executeStoragePreview(command) {
    await this.state.beginCommand(command.id);
    const payload = command.payload || {};
    const coordinates = {
      previewId: typeof payload.previewId === 'string' ? payload.previewId : null,
      accountId: typeof payload.accountId === 'string' ? payload.accountId : null,
      provider: this.provider?.id || this.provider?.type || this.config.provider || null,
      path: typeof payload.path === 'string' ? payload.path : null,
      rootRef: typeof payload.rootRef === 'string' ? payload.rootRef : null,
      authGeneration: Number.isSafeInteger(payload.config?.authGeneration) ? payload.config.authGeneration : null,
      ...(typeof payload.config?.namePath === 'string' ? { namePath: payload.config.namePath } : {}),
    };
    let outcome;
    try {
      requiredCommandText(payload.previewId, 'previewId', 128);
      requiredCommandText(payload.accountId, 'accountId', 200);
      requiredCommandText(payload.path, 'path', 1024);
      if (payload.provider !== undefined && payload.provider !== coordinates.provider) {
        throw new AgentError('PROVIDER_MISMATCH', '预览请求 Provider 与当前 Agent 不一致');
      }
      const selected = this.directMode?.() === true
        ? await this.providerForCommand(payload)
        : this.provider || await openProvider(this.config);
      await useCloudAccount(selected, payload);
      if (typeof selected?.previewFile !== 'function') throw new AgentError('CAPABILITY_UNAVAILABLE', '当前 Provider 不支持文件预览');
      const rawResult = await selected.previewFile(payload);
      if (!rawResult || !['text', 'image', 'binary', 'content'].includes(rawResult.kind)) {
        throw new AgentError('PROVIDER_PROTOCOL_ERROR', '文件预览结果无效');
      }
      const result = rawResult.kind === 'content'
        ? {
          kind: 'content', contentType: rawResult.contentType, sizeBytes: rawResult.sizeBytes,
          data: Buffer.from(rawResult.data).toString('base64'), encoding: 'base64',
        }
        : rawResult;
      outcome = {
        succeeded: true,
        result: { ...coordinates, ...result },
        message: result.kind === 'binary' ? '文件元数据预览完成' : '文件预览完成',
      };
    } catch (error) {
      const failure = publicError(error);
      outcome = {
        succeeded: false,
        result: { ...coordinates, error: failure },
        message: `${failure.code}: ${failure.message}`,
      };
    }
    const stored = await this.state.finishCommand(command.id, outcome);
    await this.ackStoredCommand(stored);
  }

  async executeStorageUpload(command) {
    await this.state.beginCommand(command.id);
    const payload = command.payload || {};
    const preparing = command.type === 'STORAGE_UPLOAD_PREPARE';
    const coordinates = {
      uploadId: typeof payload.uploadId === 'string' ? payload.uploadId : null,
      accountId: typeof payload.accountId === 'string' ? payload.accountId : null,
      provider: typeof payload.provider === 'string' ? payload.provider : this.provider?.type || null,
      parentPath: typeof payload.parentPath === 'string' ? payload.parentPath : '',
      name: typeof payload.name === 'string' ? payload.name : null,
      path: typeof payload.path === 'string' ? payload.path : null,
      sizeBytes: Number.isSafeInteger(payload.sizeBytes) ? payload.sizeBytes : null,
      sha256: typeof payload.sha256 === 'string' ? payload.sha256 : null,
      rootRef: typeof payload.rootRef === 'string' ? payload.rootRef : null,
      authGeneration: Number.isSafeInteger(payload.config?.authGeneration) ? payload.config.authGeneration : null,
      ...(typeof payload.config?.namePath === 'string' ? { namePath: payload.config.namePath } : {}),
    };
    let outcome;
    try {
      requiredCommandText(payload.uploadId, 'uploadId', 128);
      requiredCommandText(payload.accountId, 'accountId', 200);
      if (payload.provider !== (this.provider?.id || this.provider?.type || this.config.provider)) {
        throw new AgentError('PROVIDER_MISMATCH', '手动直传请求 Provider 与当前 Agent 不一致');
      }
      const provider = this.provider || await openProvider(this.config);
      await useCloudAccount(provider, payload);
      const result = preparing
        ? await prepareManualUpload(provider, payload)
        : await completeManualUpload(provider, payload);
      outcome = {
        succeeded: true,
        result: { ...coordinates, ...result },
        message: preparing ? '手动文件直传会话已创建，等待浏览器上传' : '手动文件已完成远端摘要和路径核验',
      };
    } catch (error) {
      const failure = safeUploadError(error, preparing ? 'UPLOAD_PREPARE_FAILED' : 'UPLOAD_COMPLETE_FAILED');
      outcome = {
        succeeded: false,
        result: { ...coordinates, error: failure },
        message: `${failure.code}: ${failure.message}`,
      };
    }
    const stored = await this.state.finishCommand(command.id, outcome);
    await this.ackStoredCommand(stored);
  }

  async executeCloudWorkspaceCommand(command) {
    await this.state.beginCommand(command.id);
    const payload = command.payload || {};
    const key = {
      STORAGE_QUOTA: 'quotaId',
      STORAGE_RECYCLE_LIST: 'recycleId',
      STORAGE_DOWNLOAD_URL: 'downloadId',
    }[command.type];
    const coordinates = {
      ...(key ? { [key]: typeof payload[key] === 'string' ? payload[key] : null } : {}),
      accountId: typeof payload.accountId === 'string' ? payload.accountId : null,
      provider: typeof payload.provider === 'string' ? payload.provider : this.provider?.type || this.config.provider || null,
      rootRef: typeof payload.rootRef === 'string' ? payload.rootRef : null,
      authGeneration: Number.isSafeInteger(payload.config?.authGeneration) ? payload.config.authGeneration : null,
      ...(typeof payload.config?.namePath === 'string' ? { namePath: payload.config.namePath } : {}),
      ...(command.type === 'STORAGE_RECYCLE_LIST' ? { cursor: typeof payload.cursor === 'string' ? payload.cursor : null } : {}),
      ...(command.type === 'STORAGE_DOWNLOAD_URL'
        ? { path: typeof payload.path === 'string' ? payload.path : null } : {}),
    };
    let outcome;
    try {
      if (!key) throw new AgentError('INVALID_COMMAND', '未知云工作区命令');
      requiredCommandText(payload[key], key, 128);
      requiredCommandText(payload.accountId, 'accountId', 200);
      requiredCommandText(payload.provider, 'provider', 64);
      requiredCommandText(payload.rootRef, 'rootRef', 512);
      requiredCommandText(payload.config?.profile, 'config.profile', 64);
      requiredCommandText(payload.config?.dedicatedRootRef, 'config.dedicatedRootRef', 512);
      requiredCommandText(payload.config?.namePath, 'config.namePath', 1024);
      // 外部直连插件必须显式声明能力；有状态云盘 Provider 通过当前绑定服务。
      const directWorkspace = this.pluginRegistry?.hasDirectProvider?.(payload.provider) === true
        || (payload.provider !== 'local-fs' && payload.provider !== (this.provider?.id || this.provider?.type));
      if (payload.config.profile !== 'default'
        || payload.config.dedicatedRootRef !== payload.rootRef
        || !Number.isSafeInteger(payload.config?.authGeneration) || payload.config.authGeneration < 1) {
        throw new AgentError('INVALID_COMMAND', '云工作区命令缺少匹配的根目录或有效授权代次');
      }
      const namePath = payload.config.namePath;
      if (namePath === '/' || !path.posix.isAbsolute(namePath)
        || namePath.includes('\\') || /[\r\n\0]/.test(namePath) || path.posix.normalize(namePath) !== namePath) {
        throw new AgentError('INVALID_COMMAND', '云工作区缺少安全、固定的备份名称路径');
      }
      if (namePath
        !== (selectedWorkspaceRoot(this.provider) || DEFAULT_EXTERNAL_ROOT_NAME_PATH)) {
        throw new AgentError('INVALID_COMMAND', '云盘工作区必须绑定所选固定备份根');
      }
      if (command.type === 'STORAGE_DOWNLOAD_URL') {
        safeDownloadId(payload.downloadId);
        requiredCommandText(payload.path, 'path', 1024);
      }
      if (command.type === 'STORAGE_RECYCLE_LIST' && payload.cursor !== null && payload.cursor !== undefined
        && (typeof payload.cursor !== 'string' || payload.cursor.length > 4096 || /[\r\n\0]/.test(payload.cursor))) {
        throw new AgentError('CURSOR_INVALID', '回收站游标无效');
      }
      const selected = directWorkspace
        ? await this.providerForCommand(payload)
        : this.provider || await openProvider(this.config);
      await useCloudAccount(selected, payload);
      if (directWorkspace) {
        // 有状态云盘 Provider 的 type 是其实际存储类型，不是旧式
        // socket 插件的 type='plugin'。工作区身份应由插件 ID 与
        // 官方直连授权模式共同判定；继续拒绝任何 ID 或授权模式错配。
        const legacyDirect = selected?.type === 'plugin' && selected.id === payload.provider
          && selected.capabilities?.authMode === DIRECT_AUTH_MODE
        const statefulDirect = selected?.id === payload.provider
          && selected.capabilities?.authMode === DIRECT_AUTH_MODE
        if (!legacyDirect && !statefulDirect) {
          throw new AgentError('PROVIDER_MISMATCH', '当前 Agent 与官方直连工作区 Provider 不一致');
        }
        if (selected.status !== 'READY' || selected.capabilities?.runtimeAuthorized !== true) {
          throw new AgentError('AUTH_REQUIRED', '官方直连云盘账号尚未通过 READY 验证');
        }
      } else if (selected?.type === 'plugin' || selected?.type === 'local-fs'
        || !supportsProviderCapability(selected, 'accountBrowse')) {
        throw new AgentError('PROVIDER_MISMATCH', '当前 Agent 不是支持该工作区命令的云盘 Provider');
      }

      let result;
      if (command.type === 'STORAGE_QUOTA') {
        if (typeof selected.storageQuota !== 'function') throw new AgentError('CAPABILITY_UNAVAILABLE', '当前 Provider 不支持配额核查');
        const quota = await selected.storageQuota(payload);
        const totalBytes = workspaceBytes(quota?.totalBytes, 'totalBytes');
        const usedBytes = workspaceBytes(quota?.usedBytes, 'usedBytes');
        const freeBytes = workspaceBytes(quota?.freeBytes, 'freeBytes');
        if (usedBytes > totalBytes || freeBytes > totalBytes || quota?.source !== 'upstream') {
          throw new AgentError('PROVIDER_PROTOCOL_ERROR', '上游配额来源或数值关系无效');
        }
        const usedPercent = totalBytes === 0 ? 0 : Math.round((usedBytes / totalBytes) * 10000) / 100;
        if (typeof quota.usedPercent !== 'number' || Math.abs(quota.usedPercent - usedPercent) > 0.001) {
          throw new AgentError('PROVIDER_PROTOCOL_ERROR', '上游配额使用百分比无效');
        }
        result = { totalBytes, usedBytes, freeBytes, usedPercent, source: 'upstream' };
      } else if (command.type === 'STORAGE_RECYCLE_LIST') {
        if (typeof selected.listRecycleBin !== 'function') throw new AgentError('CAPABILITY_UNAVAILABLE', '当前 Provider 不支持回收站查询');
        const page = await selected.listRecycleBin(payload);
        if (!Array.isArray(page?.items) || page.items.length > 100) {
          throw new AgentError('PROVIDER_PROTOCOL_ERROR', '回收站分页项目无效');
        }
        const items = page.items.map((item) => {
          if (!item || !['file', 'directory'].includes(item.type)
            || typeof item.name !== 'string' || !item.name || item.name.length > 255
            || item.name.includes('/') || item.name.includes('\\') || /[\u0000-\u001f\u007f]/.test(item.name)
            || typeof item.path !== 'string' || item.path.length > 1024 || /[\u0000-\u001f\u007f]/.test(item.path)
            || (item.deletedAt !== null && (typeof item.deletedAt !== 'string' || !Number.isFinite(Date.parse(item.deletedAt))))) {
            throw new AgentError('PROVIDER_PROTOCOL_ERROR', '回收站项目格式无效');
          }
          return {
            name: item.name, path: item.path, sizeBytes: workspaceBytes(item.sizeBytes, '回收站文件大小'),
            deletedAt: item.deletedAt === null ? null : new Date(item.deletedAt).toISOString(), type: item.type,
          };
        });
        const nextCursor = page.nextCursor ?? null;
        if ((nextCursor !== null && (typeof nextCursor !== 'string' || !nextCursor || nextCursor.length > 4096
          || !/^[A-Za-z0-9_-]+$/.test(nextCursor))) || typeof page.truncated !== 'boolean'
          || page.truncated !== Boolean(nextCursor)) {
          throw new AgentError('PROVIDER_PROTOCOL_ERROR', '回收站下一页坐标无效');
        }
        result = { items, nextCursor, truncated: page.truncated };
      } else {
        if (typeof selected.createDirectDownloadUrl !== 'function') {
          throw new AgentError('CAPABILITY_UNAVAILABLE', '当前 Provider 不支持直链下载');
        }
        const download = await selected.createDirectDownloadUrl(payload);
        const url = safeDirectDownloadUrl(download?.url);
        const expiresMs = Date.parse(download?.expiresAt || '');
        const now = Number(this.now());
        if (!Number.isFinite(expiresMs) || !Number.isFinite(now) || expiresMs <= now || expiresMs > now + 300_000) {
          throw new AgentError('PROVIDER_PROTOCOL_ERROR', '直链下载必须携带未来的短有效期');
        }
        if (typeof download.name !== 'string' || download.name !== path.posix.basename(payload.path)) {
          throw new AgentError('PROVIDER_PROTOCOL_ERROR', '直链文件名与请求路径不一致');
        }
        result = {
          url, expiresAt: new Date(expiresMs).toISOString(), name: download.name,
          sizeBytes: workspaceBytes(download.sizeBytes, '下载文件大小'), status: 'SUCCEEDED',
        };
      }
      outcome = {
        succeeded: true,
        result: { ...coordinates, ...result },
        message: command.type === 'STORAGE_QUOTA' ? '云盘上游配额核查完成'
          : command.type === 'STORAGE_RECYCLE_LIST' ? `云盘回收站查询完成：${result.items.length} 项`
            : '云盘短期直接下载地址已生成，未暂存文件内容',
      };
    } catch (error) {
      const failure = safeWorkspaceFailure(error);
      outcome = {
        succeeded: false,
        result: { ...coordinates, error: failure },
        message: `${failure.code}: ${failure.message}`,
      };
    }
    const stored = await this.state.finishCommand(command.id, outcome);
    await this.ackStoredCommand(stored);
  }

  async executeStorageDownload(command) {
    await this.state.beginCommand(command.id);
    const payload = command.payload || {};
    const coordinates = {
      downloadId: typeof payload.downloadId === 'string' ? payload.downloadId : null,
      accountId: typeof payload.accountId === 'string' ? payload.accountId : null,
      path: typeof payload.path === 'string' ? payload.path : null,
      rootRef: typeof payload.rootRef === 'string' ? payload.rootRef : null,
      authGeneration: Number.isSafeInteger(payload.config?.authGeneration) ? payload.config.authGeneration : null,
      ...(typeof payload.config?.namePath === 'string' ? { namePath: payload.config.namePath } : {}),
    };
    let artifact;
    let destinationDirectory;
    let destinationFile;
    let createdDirectory = false;
    let createdFile = false;
    let outcome;
    try {
      safeDownloadId(payload.downloadId);
      requiredCommandText(payload.accountId, 'accountId');
      requiredCommandText(payload.path, 'path', 512);
      if (!payload.config?.profile || !payload.config?.dedicatedRootRef) {
        throw new AgentError('INVALID_COMMAND', '备份文件下载缺少 profile/dedicatedRootRef 绑定');
      }
      optionalAuthGeneration(payload.config);
      const provider = this.provider || await openProvider(this.config);
      await useCloudAccount(provider, payload, this.findTask(payload));
      if (!supportsProviderCapability(provider, 'recoveryDownload', 'downloadBackupArtifact')) {
        throw new AgentError('CAPABILITY_UNAVAILABLE', '当前 Provider 不支持云盘备份文件下载');
      }
      // 预下载限额前置下发：64 MiB 上限必须在插件开始下载前传入，
      // 不能只在下载完成后检查（超额包已占满暂存）。Agent 最后强制覆盖
      // 用户字段——命令携带的任何 maxArtifactBytes（含恶意放大值）一律无效。
      artifact = await provider.downloadBackupArtifact({
        ...payload,
        maxArtifactBytes: EXTERNAL_DOWNLOAD_MAX_BYTES,
      });
      // 兼容忽略预下载上限的旧插件：返回值大小检查保留为最终防线。
      if (artifact.sizeBytes > EXTERNAL_DOWNLOAD_MAX_BYTES) {
        throw new AgentError('LIMIT_EXCEEDED', '单个云盘备份文件超过 64 MiB 下载上限');
      }

      if (typeof this.config.restoreRoot !== 'string' || !path.isAbsolute(this.config.restoreRoot)) {
        throw new AgentError('INVALID_CONFIG', 'AGENT_RESTORE_ROOT 必须是绝对路径');
      }
      await mkdir(this.config.restoreRoot, { recursive: true, mode: 0o700 });
      const restoreRoot = await realpath(this.config.restoreRoot);
      await assertNoSymlinkComponents(restoreRoot);
      const downloadsRoot = safeJoin(restoreRoot, 'cloud-downloads', '云盘下载目录');
      await mkdir(downloadsRoot, { recursive: true, mode: 0o700 });
      await assertNoSymlinkComponents(downloadsRoot);
      await chmod(downloadsRoot, 0o700);

      destinationDirectory = safeJoin(restoreRoot, `cloud-downloads/${payload.downloadId}`, '云盘下载目录');
      destinationFile = safeJoin(restoreRoot, `cloud-downloads/${payload.downloadId}/${artifact.name}`, '云盘下载文件');
      const directoryStat = await pathLstat(destinationDirectory);
      const existing = await pathLstat(destinationFile);
      if (directoryStat) {
        if (!directoryStat.isDirectory() || directoryStat.isSymbolicLink() || (directoryStat.mode & 0o777) !== 0o700) {
          throw new AgentError('TARGET_EXISTS', '云盘下载暂存目录类型或权限不安全，拒绝覆盖');
        }
        const entries = await readdir(destinationDirectory);
        if (existing) {
          if (entries.length !== 1 || entries[0] !== artifact.name) {
            throw new AgentError('TARGET_EXISTS', '云盘下载暂存目录包含未知文件，拒绝覆盖');
          }
        } else if (entries.length > 0) {
          throw new AgentError('TARGET_EXISTS', '云盘下载暂存目录已存在且包含其他文件，拒绝覆盖');
        }
        // An empty, private directory may be left by a crash before copyFile.
        // Reusing it cannot overwrite a file; copyFile still uses COPYFILE_EXCL.
      } else {
        await mkdir(destinationDirectory, { mode: 0o700 });
        createdDirectory = true;
      }
      await assertNoSymlinkComponents(destinationDirectory);

      if (existing) {
        if (!existing.isFile() || existing.isSymbolicLink() || (existing.mode & 0o777) !== 0o600) {
          throw new AgentError('TARGET_EXISTS', '云盘下载目标已存在且类型或权限不安全，拒绝覆盖');
        }
        const current = await hashFile(destinationFile);
        if (current.digest !== artifact.sha256 || current.size !== artifact.sizeBytes) {
          throw new AgentError('TARGET_EXISTS', '云盘下载目标已存在且内容不同，拒绝覆盖');
        }
      } else {
        await copyFile(artifact.temporaryFile, destinationFile, fsConstants.COPYFILE_EXCL);
        createdFile = true;
        await chmod(destinationFile, 0o600);
        const staged = await pathLstat(destinationFile);
        if (!staged?.isFile() || staged.isSymbolicLink() || (staged.mode & 0o777) !== 0o600) {
          throw new AgentError('UNSAFE_PATH', '云盘下载暂存文件类型或权限不安全');
        }
        const copied = await hashFile(destinationFile);
        if (copied.digest !== artifact.sha256 || copied.size !== artifact.sizeBytes) {
          throw new AgentError('CHECKSUM_MISMATCH', '云盘下载暂存副本 SHA-256 或大小不匹配');
        }
      }
      outcome = {
        succeeded: true,
        result: {
          ...coordinates,
          name: artifact.name,
          sizeBytes: artifact.sizeBytes,
          sha256: artifact.sha256,
          targetPath: `cloud-downloads/${payload.downloadId}/${artifact.name}`,
        },
        message: '云盘加密文件已下载到独立暂存目录并完成摘要核验',
      };
    } catch (error) {
      if (createdFile && destinationFile) await rm(destinationFile, { force: true }).catch(() => {});
      if (createdDirectory && destinationDirectory) await rmdir(destinationDirectory).catch(() => {});
      const safe = error instanceof AgentError ? error : new AgentError('DOWNLOAD_STAGING_FAILED', '云盘备份文件暂存失败', { cause: error });
      const failure = publicError(safe);
      outcome = {
        succeeded: false,
        result: { ...coordinates, error: failure },
        message: `${failure.code}: ${failure.message}`,
      };
    } finally {
      await artifact?.cleanup();
    }
    const stored = await this.state.finishCommand(command.id, outcome);
    await this.ackStoredCommand(stored);
  }

  async executeEvidenceCommand(command) {
    await this.state.beginCommand(command.id);
    const payload = command.payload || {};
    let outcome;
    try {
      if (typeof payload.evidenceId !== 'string' || typeof payload.restoreJobId !== 'string') {
        throw new AgentError('INVALID_COMMAND', '恢复验证缺少 evidenceId/restoreJobId');
      }
      const restore = Object.values(this.state.snapshot().commands).find((item) => item.type === 'RESTORE'
        && item.payload?.restoreJobId === payload.restoreJobId);
      if (!restore || restore.state !== 'SUCCEEDED' || restore.payload.targetPath !== payload.targetPath) {
        throw new AgentError('RESTORE_SCOPE_MISMATCH', '恢复验证必须绑定同一条已完成暂存恢复命令');
      }
      const evidence = await executeRecoveryEvidence({
        restoreRoot: this.config.restoreRoot,
        targetPath: payload.targetPath,
        evidenceType: payload.evidenceType,
        input: payload.input,
      });
      outcome = {
        succeeded: true,
        result: {
          commandId: command.id, evidenceId: payload.evidenceId, restoreJobId: payload.restoreJobId,
          result: evidence.result, report: evidence.report, finishedAt: new Date().toISOString(),
        },
        message: evidence.result === 'PASS' ? '恢复业务技术验证通过，人工复核结论保持不变' : '恢复业务技术验证未通过，人工复核结论保持不变',
      };
    } catch (error) {
      const failure = publicError(error);
      outcome = {
        succeeded: false,
        result: {
          commandId: command.id, evidenceId: payload.evidenceId || null, restoreJobId: payload.restoreJobId || null,
          result: 'ERROR', error: failure, finishedAt: new Date().toISOString(),
        },
        message: `${failure.code}: ${failure.message}`,
      };
    }
    const stored = await this.state.finishCommand(command.id, outcome);
    await this.ackStoredCommand(stored);
  }

  async executeRestore(command) {
    await this.state.beginCommand(command.id);
    const payload = command.payload;
    let outcome;
    try {
      const versionId = payload.versionId || payload.backupSet?.versionId || payload.backupSetId;
      const task = this.findTask(payload);
      // 与备份同一判定：显式 local-fs 恢复只读本地仓库；显式未知/未绑定
      // Provider 在打开任何存储前 fail closed，禁止误用当前云盘绑定。
      const usesCloudRestore = usesBoundCloudProvider(task, payload, this.provider, this.config, 'readDescriptor');
      assertBoundCloudProvider(task, payload, this.provider, this.config, 'readDescriptor', '云盘恢复');
      if (usesCloudRestore) await useCloudAccount(this.provider, payload, task);
      let repositoryRoot = localRepositoryRoot(this.config, payload, task);
      if (payload.subdirectory
        && (!usesCloudRestore || !supportsProviderCapability(this.provider, 'targetNamespace', 'useTargetSubdirectory'))) {
        repositoryRoot = safeJoin(repositoryRoot, payload.subdirectory, 'subdirectory');
      }
      const result = await directRestore({
        repositoryRoot,
        provider: usesCloudRestore ? this.provider : undefined,
        masterKey: this.config.masterKey,
        versionId,
        subdirectory: payload.subdirectory ?? '',
        restoreRoot: this.config.restoreRoot,
        targetPath: payload.targetPath,
        commandId: command.id,
      });
      outcome = {
        succeeded: true,
        result: { ...result, commandId: command.id },
        message: '恢复已进入独立暂存目录，待人工复核',
      };
    } catch (error) {
      const failure = publicError(error);
      outcome = {
        succeeded: false,
        result: { commandId: command.id, error: failure, status: 'FAILED' },
        message: `${failure.code}: ${failure.message}`,
      };
    }
    const stored = await this.state.finishCommand(command.id, outcome);
    await this.ackStoredCommand(stored);
  }

  /**
   * 恢复中心“仅下载”模式：把所选批次文件原样落盘到节点备份下载目录，
   * 不解密、不解包、不覆盖既有文件。幂等重试、临时文件原子落盘、
   * 多对象/加密原包按字节复制。
   */
  async executeRestoreDownload(command) {
    await this.state.beginCommand(command.id);
    const payload = command.payload || {};
    if (payload.mode === 'original') {
      // §11.7 原文件恢复分支：mode:"original" + downloadOnly:false，自带
      // failedPaths 的失败回执与终态结构，不落入下方仅下载流程。
      const originalOutcome = await this.executeRestoreOriginals(command, payload);
      const stored = await this.state.finishCommand(command.id, originalOutcome);
      await this.ackStoredCommand(stored);
      return;
    }
    let outcome;
    try {
      if (payload.mode !== undefined && payload.mode !== null) {
        // 旧节点/旧分支对 mode 混入一律拒绝：原文件参数不得混入仅下载恢复。
        throw new AgentError('INVALID_COMMAND', '仅下载恢复不接受 mode 字段；原文件恢复必须使用 mode:original 专用分支');
      }
      if (payload.downloadOnly !== true) {
        throw new AgentError('INVALID_COMMAND', 'RESTORE_DOWNLOAD 必须显式声明 downloadOnly');
      }
      const restoreJobId = requiredCommandText(payload.restoreJobId, 'restoreJobId', 128);
      // 批次身份守卫在打开任何存储前执行：身份矛盾的命令不触达云盘账号
      // 或本地仓库，也不创建下载目录。
      const { versionId, runId, subdirectory } = restoreDownloadIdentity(payload);
      const task = this.findTask(payload);
      const taskId = typeof payload.taskId === 'string' && payload.taskId !== ''
        ? requiredCommandText(payload.taskId, 'taskId', 128) : taskIdOf(task) || null;
      const targetPath = safeDownloadTargetPath(payload.targetPath);
      const includeObjects = payload.includeObjects === true;
      const files = normalizeRestoreDownloadFiles(payload.files, { allowRelativeNames: includeObjects });
      if (includeObjects && !files.some((file) => file.name === 'descriptor.json')) {
        throw new AgentError('INVALID_COMMAND', 'includeObjects 批次必须包含 descriptor.json');
      }
      const downloadRoot = await this.reportedDownloadRoot();
      if (!downloadRoot) {
        throw new AgentError('INVALID_COMMAND', '本节点没有可写的备份下载目录，无法执行仅下载恢复', {
          retryable: false,
          remediation: '请在源节点配置 AGENT_DOWNLOAD_ROOT 指向备份源范围以外的可写目录',
        });
      }
      if (typeof payload.targetRoot !== 'string' || !payload.targetRoot
        || payload.targetRoot !== downloadRoot) {
        throw new AgentError('INVALID_COMMAND', 'targetRoot 与本节点上报的备份下载目录不一致，拒绝执行');
      }
      const requestedProvider = payload.provider
        || task?.provider
        || this.provider?.type
        || this.config.provider;
      const effectiveFiles = includeObjects
        ? await this.expandRestoreDownloadBatch(requestedProvider, payload, versionId, files)
        : files;
      const { directory, subPath } = await this.resolveRestoreDownloadDirectory(downloadRoot, targetPath, effectiveFiles);
      await assertNoSymlinkComponents(directory);
      const declaredBytes = effectiveFiles.reduce((total, file) => total + (file.sizeBytes || 0), 0);
      if (declaredBytes > 0) {
        await assertDirectoryCapacity({
          root: directory,
          additionalBytes: declaredBytes,
          reservedBytes: this.config.spoolReservedBytes || 64 * 1024 * 1024,
        });
      }

      const downloaded = [];
      const missing = [];
      let bytesTotal = 0;
      for (const file of effectiveFiles) {
        try {
          const fetched = await this.fetchRestoreDownloadFile(requestedProvider, payload, file, {
            versionId, runId, subdirectory, taskId,
          });
          try {
            // name 允许保留 objects/ 相对目录结构；先建目录再原子落盘。
            const entryDirectory = path.dirname(path.join(directory, file.name));
            if (entryDirectory !== directory) {
              await mkdir(entryDirectory, { recursive: true, mode: 0o700 });
              await assertNoSymlinkComponents(entryDirectory);
            }
            const landed = await copyFileVerified(fetched.sourceFile, entryDirectory, path.basename(file.name), {
              expectedSha256: file.sha256 || fetched.sha256 || null,
              expectedSizeBytes: file.sizeBytes ?? fetched.sizeBytes ?? null,
            });
            downloaded.push({
              name: file.name,
              repositoryPath: file.path,
              path: landed.path,
              sizeBytes: landed.sizeBytes,
              sha256: landed.sha256,
              ...(landed.existed ? { reusedExisting: true } : {}),
            });
            bytesTotal += landed.sizeBytes;
          } finally {
            await fetched.cleanup?.().catch(() => {});
          }
        } catch (error) {
          if (error?.code === 'TARGET_EXISTS') throw error;
          missing.push({ name: file.name, code: error?.code || 'DOWNLOAD_FAILED', message: error?.message || '对象下载失败' });
        }
      }
      if (missing.length > 0) {
        // 失败回执同样受 ACK 请求体上限约束：文件与缺失清单按预算截断，
        // 消息只点名前若干对象并给出总数，不伪造成功也不隐藏失败。
        const boundedFailure = boundRestoreReceipt(downloaded);
        const boundedMissing = missing.slice(0, RESTORE_RECEIPT_MISSING_LIMIT);
        const failure = new AgentError('DOWNLOAD_INCOMPLETE', `部分批次文件未能下载：${boundedMissing.map((item) => item.name).join('、')}`
          + (missing.length > boundedMissing.length ? ` 等 ${missing.length} 个对象` : ''), {
          retryable: true,
          missingTotal: missing.length,
        });
        outcome = {
          succeeded: false,
          result: {
            commandId: command.id,
            restoreJobId,
            versionId,
            targetDir: directory,
            files: boundedFailure.files,
            error: publicError(failure),
            missing: boundedMissing,
            missingTotal: missing.length,
          },
          message: `${failure.code}: ${failure.message}`,
        };
      } else {
        const receipt = boundRestoreReceipt(downloaded);
        outcome = {
          succeeded: true,
          result: {
            commandId: command.id,
            restoreJobId,
            versionId,
            targetDir: directory,
            targetSubPath: subPath,
            bytesTotal,
            files: receipt.files,
            ...(receipt.filesTruncated ? {
              filesTruncated: true,
              filesTotal: receipt.filesTotal,
              filesOmitted: receipt.filesOmitted,
              filesDigest: receipt.filesDigest,
            } : {}),
          },
          message: `批次文件已原样下载到 ${directory}；共 ${downloaded.length} 个文件，${bytesTotal} 字节；未解密、未解包`,
        };
      }
    } catch (error) {
      const failure = publicError(error);
      outcome = {
        succeeded: false,
        result: { commandId: command.id, error: failure },
        message: `${failure.code}: ${failure.message}`,
      };
    }
    const stored = await this.state.finishCommand(command.id, outcome);
    await this.ackStoredCommand(stored);
  }

  /**
   * §11.7 原文件恢复（RESTORE_DOWNLOAD mode:"original"，downloadOnly:false）。
   * 命令侧复核：downloadOnly 必须显式为 false、不得携带原包 files/
   * includeObjects/expectedFiles、版本快照身份坐标（含源节点）与命令身份
   * 一致、targetRoot 必须等于本节点上报的下载根；local-fs 的 rootRef 已
   * 包含任务子目录，只拼接一次，声明相对目录时必须与 rootRef 末端一致。
   * 整批强核验、选择展开、摘要/数量校验、预检、暂存复读、原子发布与重试
   * 复验由 backup.js 的 restoreOriginals 完成；失败回执携带脱敏 error 与
   * 批次清单内的 failedPaths（至多 20 项）。
   */
  async executeRestoreOriginals(command, payload) {
    let restoreJobId = null;
    let versionId = null;
    let manifestDigest = null;
    let selectionDigest = null;
    try {
      if (payload.downloadOnly !== false) {
        throw new AgentError('INVALID_COMMAND', 'mode:original 命令必须显式声明 downloadOnly:false');
      }
      for (const field of ['files', 'includeObjects', 'expectedFiles']) {
        if (payload[field] !== undefined) {
          throw new AgentError('INVALID_COMMAND', `mode:original 命令不得携带原包下载字段 ${field}`);
        }
      }
      restoreJobId = requiredCommandText(payload.restoreJobId, 'restoreJobId', 128);
      const identity = restoreDownloadIdentity(payload);
      versionId = identity.versionId;
      const { runId, subdirectory } = identity;
      manifestDigest = typeof payload.manifestDigest === 'string' ? payload.manifestDigest : null;
      selectionDigest = typeof payload.selectionDigest === 'string' ? payload.selectionDigest : null;
      const task = this.findTask(payload);
      const taskId = typeof payload.taskId === 'string' && payload.taskId !== ''
        ? requiredCommandText(payload.taskId, 'taskId', 128)
        : taskIdOf(task) || null;
      // 源节点坐标：优先版本快照（中心下发的批次身份），命令不得依赖本机
      // 绑定推断；缺失时 fail closed，复核由 restoreOriginals 对照描述符完成。
      const versionSnapshot = payload.versionSnapshot && typeof payload.versionSnapshot === 'object'
        && !Array.isArray(payload.versionSnapshot) ? payload.versionSnapshot : null;
      const sourceNodeId = optionalCommandText(
        versionSnapshot?.nodeId ?? payload.sourceNodeId ?? payload.taskSnapshot?.nodeId ?? payload.task?.nodeId,
        '源节点坐标',
        128,
      );
      if (versionSnapshot) {
        if (versionSnapshot.versionId !== versionId || versionSnapshot.runId !== runId
          || (taskId !== null && versionSnapshot.taskId !== undefined && versionSnapshot.taskId !== taskId)
          || (typeof versionSnapshot.manifestDigest === 'string' && versionSnapshot.manifestDigest !== payload.manifestDigest)
          || (typeof versionSnapshot.provider === 'string' && versionSnapshot.provider !== (payload.provider || task?.provider))) {
          throw new AgentError('INVALID_COMMAND', '版本快照与命令身份字段不一致，拒绝执行原文件恢复');
        }
      }
      if (taskId === null || sourceNodeId === null) {
        throw new AgentError('INVALID_COMMAND', '原文件恢复命令必须携带任务与源节点坐标以复核批次归属');
      }
      const targetPath = payload.targetPath === undefined || payload.targetPath === null || payload.targetPath === ''
        ? null : safeDownloadTargetPath(payload.targetPath);
      const downloadRoot = await this.reportedDownloadRoot();
      if (!downloadRoot) {
        throw new AgentError('INVALID_COMMAND', '本节点没有可写的备份下载目录，无法执行原文件恢复', {
          retryable: false,
          remediation: '请在目标节点配置 AGENT_DOWNLOAD_ROOT 指向备份源范围以外的可写目录',
        });
      }
      if (typeof payload.targetRoot !== 'string' || !payload.targetRoot || payload.targetRoot !== downloadRoot) {
        throw new AgentError('INVALID_COMMAND', 'targetRoot 与本节点上报的备份下载目录不一致，拒绝执行');
      }
      // 与备份/暂存恢复同一判定：显式 local-fs 只读本地仓库；显式云盘意图
      // 必须与当前绑定 Provider 一致且具备读取能力，否则 fail closed。
      const usesCloudRestore = usesBoundCloudProvider(task, payload, this.provider, this.config, 'readDescriptor');
      assertBoundCloudProvider(task, payload, this.provider, this.config, 'readDescriptor', '云盘恢复');
      if (usesCloudRestore) await useCloudAccount(this.provider, payload, task);
      let repositoryRoot = localRepositoryRoot(this.config, payload, task);
      if (!usesCloudRestore) {
        if (payload.rootRef) {
          // local-fs：中心下发的 rootRef 已包含任务子目录，只拼接一次；
          // 声明了相对目录时必须与 rootRef 末端一致，双重拼接直接拒绝。
          if (subdirectory) {
            const suffix = `${path.sep}${subdirectory}`;
            if (repositoryRoot !== subdirectory && !repositoryRoot.endsWith(suffix)) {
              throw new AgentError('INVALID_COMMAND', 'local-fs rootRef 必须已包含任务相对目录，不得二次拼接');
            }
          }
        } else if (subdirectory) {
          repositoryRoot = safeJoin(repositoryRoot, subdirectory, 'subdirectory');
        }
      }
      const result = await restoreOriginals({
        provider: usesCloudRestore ? this.provider : undefined,
        repositoryRoot: usesCloudRestore ? undefined : repositoryRoot,
        masterKey: this.config.masterKey,
        versionId,
        subdirectory: usesCloudRestore ? subdirectory : '',
        paths: payload.paths,
        manifestDigest: payload.manifestDigest,
        selectionDigest: payload.selectionDigest,
        fileCount: payload.fileCount,
        directoryCount: payload.directoryCount,
        sizeBytes: payload.sizeBytes,
        downloadRoot,
        targetPath,
        commandId: command.id,
        restoreJobId,
        taskId,
        sourceNodeId,
        reservedBytes: this.config.spoolReservedBytes || 64 * 1024 * 1024,
      });
      return {
        succeeded: true,
        result,
        message: `原文件已恢复到 ${result.targetDir}；文件 ${result.fileCount} 个、目录 ${result.directoryCount} 个、`
          + `${result.sizeBytes} 字节，复读核验通过`,
      };
    } catch (error) {
      const failure = publicError(error);
      const failedPaths = Array.isArray(error?.failedPaths)
        ? error.failedPaths.filter((value) => typeof value === 'string').slice(0, 20)
        : [];
      return {
        succeeded: false,
        result: {
          mode: 'original',
          commandId: command.id,
          ...(restoreJobId ? { restoreJobId } : {}),
          ...(versionId ? { versionId } : {}),
          ...(manifestDigest ? { manifestDigest } : {}),
          ...(selectionDigest ? { selectionDigest } : {}),
          error: failure,
          ...(failedPaths.length > 0 ? { failedPaths } : {}),
        },
        message: `${failure.code}: ${failure.message}`,
      };
    }
  }

  /**
   * includeObjects 批次展开：读取并校验已落盘的 descriptor.json。真实
   * 加密批次的文件清单本身是加密 manifest 对象（descriptor.manifest.objectRef），
   * descriptor 不含明文 entries；因此这里只在内存中解密清单以枚举全部
   * objectRef——落盘的每个对象（含清单本身）仍是原样密文字节，不向磁盘
   * 写任何明文，也不解包到源目录。云盘批次的 manifest 同样是加密对象，
   * Agent 无法在“仅下载”边界内枚举，必须由中心下发完整 files。
   * 大目录批次（数十万对象）允许完整展开：清单读取上限与写入侧
   * MAX_MANIFEST_BYTES（64 MiB）一致，去重用集合线性完成，密文摘要
   * 逐对象参与落盘核验；回报规模由回执预算约束，不在展开处截断。
   */
  async expandRestoreDownloadBatch(requestedProvider, payload, versionId, files) {
    if (requestedProvider !== 'local-fs') {
      throw new AgentError('OBJECT_EXPANSION_UNSUPPORTED',
        'includeObjects 仅支持 local-fs 批次；云盘批次请由中心下发完整 files 列表');
    }
    const repositoryRoot = localRepositoryRoot(this.config, payload, this.findTask(payload));
    if (!repositoryRoot) throw new AgentError('INVALID_COMMAND', 'includeObjects 缺少存储账号根目录');
    const descriptorRelative = files.find((file) => file.name === 'descriptor.json').path;
    const descriptorPath = safeJoin(repositoryRoot, descriptorRelative, '批次描述符');
    const descriptorStat = await pathLstat(descriptorPath);
    if (!descriptorStat?.isFile() || descriptorStat.isSymbolicLink()) {
      throw new AgentError('VERSION_NOT_FOUND', '批次描述符不存在或类型不安全');
    }
    await assertNoSymlinkComponents(descriptorPath);
    let descriptor;
    try {
      descriptor = JSON.parse(await readFile(descriptorPath, 'utf8'));
    } catch (error) {
      throw new AgentError('INVALID_FORMAT', '批次描述符不是有效 JSON', { cause: error });
    }
    if (!descriptor || descriptor.format !== 'backup-descriptor/1'
      || typeof descriptor.versionId !== 'string' || descriptor.versionId !== versionId
      || descriptor.runId !== versionId || !descriptor.manifest) {
      throw new AgentError('INVALID_FORMAT', '批次描述符结构或 versionId 不匹配');
    }
    const manifestObjectRef = descriptor.manifest.objectRef;
    const expanded = [...files];
    const expandedNames = new Set(files.map((file) => file.name));
    // 清单解密后按 objectRef 提供期望密文摘要/大小，落盘时逐对象核验；
    // manifest 对象本身的坐标在解密前即可从描述符获得。
    const manifestObjectDigests = new Map();
    manifestObjectDigests.set(manifestObjectRef, {
      sha256: descriptor.manifest.ciphertextDigest,
      sizeBytes: descriptor.manifest.ciphertextSize,
    });
    const pushObject = (objectRef) => {
      if (typeof objectRef !== 'string' || !/^objects\/[0-9a-f]{2}\/[0-9a-f]{2}\/[0-9a-f]{64}\.bin$/.test(objectRef)) {
        throw new AgentError('INVALID_FORMAT', '批次描述符包含无效 objectRef');
      }
      if (expandedNames.has(objectRef)) return;
      expandedNames.add(objectRef);
      const expected = manifestObjectDigests.get(objectRef);
      expanded.push({
        name: objectRef,
        path: objectRef,
        ...(expected?.sha256 ? { sha256: expected.sha256 } : {}),
        ...(Number.isSafeInteger(expected?.sizeBytes) ? { sizeBytes: expected.sizeBytes } : {}),
      });
    };
    pushObject(manifestObjectRef);
    // 枚举清单中的全部文件对象引用。local-fs 批次一律加密：只在内存中
    // 解密清单以枚举 objectRef，不向磁盘写任何明文。
    const provider = await LocalFsProvider.open(repositoryRoot);
    const encryption = descriptorEncryptionOf(descriptor);
    if (encryption !== 'AES-256-GCM') {
      throw new AgentError('INVALID_FORMAT', 'local-fs 批次必须是加密描述符；明文批次请由中心下发完整 files');
    }
    if (descriptor.wrappedKey === undefined || !this.config.masterKey) {
      throw new AgentError('INVALID_CONFIG', '加密批次展开需要本机主密钥（仅内存解密清单，不落盘明文）');
    }
    const baseContext = {
      nodeId: descriptor.nodeId,
      taskId: descriptor.taskId,
      runId: descriptor.runId,
      versionId,
    };
    const manifestContext = encryptionContext({ ...baseContext, role: 'manifest', relativePath: '' });
    const dek = unwrapDataKey(this.config.masterKey, descriptor.wrappedKey, manifestContext, descriptor.manifestDigest);
    const manifestObject = await provider.decryptObjectToBuffer({
      dek,
      context: manifestContext,
      objectRef: manifestObjectRef,
      expectedDigest: descriptor.manifest.ciphertextDigest,
      expectedSize: descriptor.manifest.ciphertextSize,
      maxPlaintextBytes: RESTORE_EXPANSION_MAX_MANIFEST_BYTES,
    });
    if (manifestObject.plaintextDigest !== descriptor.manifestDigest) {
      throw new AgentError('CHECKSUM_MISMATCH', '批次清单解密摘要与描述符不一致');
    }
    let manifest;
    try {
      manifest = JSON.parse(manifestObject.value.toString('utf8'));
    } catch (error) {
      throw new AgentError('INVALID_FORMAT', '批次清单不是有效 JSON', { cause: error });
    }
    if (!manifest || !Array.isArray(manifest.entries)) {
      throw new AgentError('INVALID_FORMAT', '批次清单缺少 entries');
    }
    const entries = manifest.entries;
    let fileObjects = 0;
    for (const entry of entries || []) {
      if (!entry || typeof entry !== 'object') {
        throw new AgentError('INVALID_FORMAT', '批次清单条目无效');
      }
      if (entry.type === 'file') {
        if (typeof entry.objectRef !== 'string') {
          throw new AgentError('INVALID_FORMAT', '批次清单文件条目缺少 objectRef');
        }
        if (entry.ciphertextDigest !== undefined) {
          manifestObjectDigests.set(entry.objectRef, {
            sha256: entry.ciphertextDigest,
            ...(Number.isSafeInteger(entry.ciphertextSize) ? { sizeBytes: entry.ciphertextSize } : {}),
          });
        }
        pushObject(entry.objectRef);
        fileObjects += 1;
      }
    }
    if (fileObjects !== descriptor.fileCount) {
      throw new AgentError('INVALID_FORMAT', `批次清单文件数（${fileObjects}）与描述符（${descriptor.fileCount}）不一致`);
    }
    return expanded;
  }

  /**
   * 选定落盘目录：默认使用批次目录；目录含外来文件或同名但内容不同的
   * 文件时顺延到独立批次目录（-2、-3…），幂等重试复用一致文件。
   */
  async resolveRestoreDownloadDirectory(downloadRoot, targetPath, files) {
    for (let attempt = 1; attempt <= 9; attempt += 1) {
      const subPath = attempt === 1 ? targetPath : `${targetPath}-${attempt}`;
      const directory = safeJoin(downloadRoot, subPath, '恢复下载目录');
      let stat = await pathLstat(directory);
      if (stat && (!stat.isDirectory() || stat.isSymbolicLink() || (stat.mode & 0o777) !== 0o700)) {
        // 类型或权限不安全的既有目录不使用也不改动，顺延到独立批次目录。
        stat = null;
        continue;
      }
      if (!stat) {
        await mkdir(directory, { recursive: true, mode: 0o700 });
        await assertNoSymlinkComponents(directory);
        await chmod(directory, 0o700);
        return { directory, subPath };
      }
      const entries = await readdir(directory);
      // 清理历史崩溃遗留的本进程模式临时文件。
      for (const entry of entries) {
        if (/^\..*\.(part|tmp)$/.test(entry)) await rm(path.join(directory, entry), { force: true }).catch(() => {});
      }
      const visible = entries.filter((entry) => !/^\..*\.(part|tmp)$/.test(entry));
      // 批次文件可以是相对路径（objects/ab/cd/x.bin）；外来判定按
      // 每个期望文件的首段目录/文件名匹配。
      const wantedRoots = new Set(files.map((file) => file.name.split('/')[0]));
      const foreign = visible.some((entry) => !wantedRoots.has(entry));
      let conflict = false;
      if (!foreign) {
        for (const file of files.filter((item) => item.sha256)) {
          const existingPath = safeJoin(directory, file.name, '恢复下载既有文件');
          const hashed = await hashFile(existingPath).catch(() => null);
          if (!hashed) { conflict = true; break; }
          if (hashed.digest !== file.sha256) { conflict = true; break; }
        }
        if (!conflict) return { directory, subPath };
      }
    }
    throw new AgentError('TARGET_EXISTS', '恢复下载批次目录连续冲突，请人工检查下载目录');
  }

  /**
   * 按请求 Provider 取回一个批次文件的可读本地副本。local-fs 直接读仓库
   * 原对象；有状态云盘 Provider 走 recoveryDownload 暂存下载；direct 插件
   * 用其已核验的 downloadFile。加密原包与多对象旧批次一律按字节复制，
   * 不做任何解密或解包。
   */
  async fetchRestoreDownloadFile(requestedProvider, payload, file, identity = null) {
    if (requestedProvider === 'local-fs') {
      const repositoryRoot = localRepositoryRoot(this.config, payload, this.findTask(payload));
      if (!repositoryRoot) throw new AgentError('INVALID_COMMAND', 'local-fs 下载缺少存储账号根目录');
      const source = safeJoin(repositoryRoot, file.path, '恢复下载对象');
      const stat = await pathLstat(source);
      if (!stat?.isFile() || stat.isSymbolicLink()) {
        throw new AgentError('VERSION_NOT_FOUND', `批次对象不存在或类型不安全: ${file.path}`);
      }
      await assertNoSymlinkComponents(source);
      return { sourceFile: source, cleanup: null };
    }
    if (requestedProvider === (this.provider?.id || this.provider?.type)) {
      const provider = this.provider || await openProvider(this.config);
      if (!supportsProviderCapability(provider, 'recoveryDownload', 'downloadBackupArtifact')) {
        throw new AgentError('CAPABILITY_UNAVAILABLE', '当前 Agent 未绑定支持云盘下载的 Provider');
      }
      await useCloudAccount(provider, payload, this.findTask(payload));
      // 显式传参：只携带账号定位、对象路径与批次身份（versionId/runId）、
      // 相对目录（subdirectory）及必要任务坐标（taskId），不展开任意用户
      // payload 字段；插件据此核对对象归属，身份矛盾已在命令入口拒绝。
      // 浏览器暂存下载（STORAGE_DOWNLOAD）与 64 MiB 限额保持原行为。
      const artifact = await provider.downloadBackupArtifact({
        rootRef: payload.rootRef,
        accountId: payload.accountId || payload.targetAccountId,
        path: file.path,
        config: payload.config,
        versionId: identity?.versionId,
        runId: identity?.runId,
        subdirectory: identity?.subdirectory ?? '',
        ...(identity?.taskId ? { taskId: identity.taskId } : {}),
      });
      return {
        sourceFile: artifact.temporaryFile,
        sizeBytes: artifact.sizeBytes,
        sha256: artifact.sha256,
        cleanup: () => artifact.cleanup?.(),
      };
    }
    if (this.pluginRegistry?.hasDirectProvider?.(requestedProvider)) {
      if (payload.credential === undefined) {
        throw new AgentError('AUTH_REQUIRED', '直接云盘下载需要保险库提供的有效凭据');
      }
      const provider = await this.openDirectCredential(payload.credential, requestedProvider);
      if (typeof provider.downloadFile !== 'function') {
        throw new AgentError('CAPABILITY_UNAVAILABLE', `云盘插件 ${requestedProvider} 不支持文件下载`);
      }
      const staging = path.join(this.state.dir, 'download-staging');
      await mkdir(staging, { recursive: true, mode: 0o700 });
      const incoming = path.join(staging, `.${file.name}.${process.pid}.${createHash('sha256').update(file.path).digest('hex')}.tmp`);
      await rm(incoming, { force: true }).catch(() => {});
      const landed = await provider.downloadFile({ path: file.path, destinationPath: incoming });
      return {
        sourceFile: incoming,
        sizeBytes: landed.sizeBytes,
        sha256: landed.sha256,
        cleanup: () => rm(incoming, { force: true }),
      };
    }
    throw new AgentError('CAPABILITY_UNAVAILABLE', `当前 Agent 不支持 ${requestedProvider} 的仅下载恢复`);
  }

  /**
   * 受控远程自卸载：校验身份与卸载条件，写入卸载器与可信回执，回报终态后
   * 由分离的卸载器停止服务并清理程序文件；用户数据目录、备份源与下载目录保留。
   */
  async executeUninstall(command) {
    await this.state.beginCommand(command.id);
    const payload = command.payload || {};
    let outcome;
    try {
      if (payload.uninstall !== true) {
        throw new AgentError('INVALID_COMMAND', 'UNINSTALL 命令必须显式声明 uninstall');
      }
      requiredCommandText(payload.deletionId, 'deletionId', 128);
      if (typeof payload.nodeId !== 'string' || payload.nodeId !== this.config.nodeId) {
        throw new AgentError('INVALID_COMMAND', '卸载命令的 nodeId 与本节点身份不一致，拒绝执行');
      }
      if (payload.preserveCloudFiles !== undefined && typeof payload.preserveCloudFiles !== 'boolean') {
        throw new AgentError('INVALID_COMMAND', 'preserveCloudFiles 必须是布尔值');
      }
      const dataDir = this.config.dataDir;
      if (!dataDir || !path.isAbsolute(dataDir)) {
        throw new AgentError('UNINSTALL_ENV_INVALID', '本机数据目录未配置，无法安全执行自卸载');
      }
      const installDir = this.config.installDir;
      const serviceName = this.config.serviceName;
      if (!installDir || !serviceName) {
        throw new AgentError('UNINSTALL_ENV_INVALID', '本机安装形态缺少程序目录或服务名，无法自卸载', {
          remediation: '请在源服务器手动停止并删除 Agent 服务',
        });
      }
      const remediation = `sudo systemctl disable --now ${serviceName} && sudo rm -f /etc/systemd/system/${serviceName} && sudo systemctl daemon-reload && sudo rm -rf ${installDir}`;

      // 权限与安装形态检查：无 root、无 systemd 的容器或手工运行形态必须
      // 如实失败并给出本机卸载命令，不得伪报成功。
      const container = detectContainerEnvironment();
      if (process.getuid?.() !== 0) {
        const failure = new AgentError('UNINSTALL_PERMISSION_DENIED', 'Agent 不是 root，无法停止和删除 systemd 服务', { remediation });
        outcome = {
          succeeded: false,
          result: {
            commandId: command.id,
            deletionId: payload.deletionId,
            uninstall: true,
            error: { ...publicError(failure), remediation },
          },
          message: `${failure.code}: ${failure.message}`,
        };
      } else if (container && !existsSync('/run/systemd/system')) {
        const failure = new AgentError('UNINSTALL_CONTAINER_UNSUPPORTED', '当前为无 systemd 的容器安装形态，Agent 无法自卸载', { remediation });
        outcome = {
          succeeded: false,
          result: {
            commandId: command.id,
            deletionId: payload.deletionId,
            uninstall: true,
            error: { ...publicError(failure), remediation },
          },
          message: `${failure.code}: ${failure.message}`,
        };
      } else {
        // 写入卸载器、命令参数与可信回执后再启动分离进程。
        const uninstallerPath = path.join(dataDir, 'uninstaller.mjs');
        const uninstallerSource = await readFile(new URL('./self-uninstall.js', import.meta.url), 'utf8');
        await atomicWriteFile(uninstallerPath, uninstallerSource, { mode: 0o700 });
        const commandFile = path.join(dataDir, 'uninstall-command.json');
        const identity = this.state.getIdentity();
        // 受保护的用户数据路径：程序目录删除前逐项做多级祖先检查。
        const protectedPaths = [
          dataDir,
          this.config.stateDir,
          this.config.restoreRoot,
          this.config.downloadRoot,
          this.config.repositoryRoot,
          ...(Array.isArray(this.config.sourceRoots) ? this.config.sourceRoots : []),
          ...(this.config.plugin?.spoolDir ? [this.config.plugin.spoolDir] : []),
        ].filter(Boolean);
        await writeJsonAtomic(commandFile, {
          installDir,
          dataDir,
          serviceName,
          receiptPath: path.join(dataDir, 'uninstall-receipt.json'),
          controlUrl: new URL(this.config.controlUrl).origin,
          agentToken: identity?.agentToken || '',
          protectedPaths: [...new Set(protectedPaths)],
        });
        const receipt = {
          nodeId: this.config.nodeId,
          deletionId: payload.deletionId,
          commandId: command.id,
          installDir,
          dataDir,
          serviceName,
          preserveCloudFiles: payload.preserveCloudFiles === true,
          dataDirPreserved: true,
          status: '已受理',
          startedAt: new Date().toISOString(),
          phases: [
            { phase: '准备卸载', at: new Date().toISOString(), detail: '已校验身份并写入卸载器与回执', status: '已完成' },
          ],
        };
        const receiptPath = path.join(dataDir, 'uninstall-receipt.json');
        await writeJsonAtomic(receiptPath, receipt);
        // 分离进程：卸载器随后停止本服务；本进程仍存活期间完成终态回报。
        const child = spawn(process.execPath, [uninstallerPath, '--command', commandFile], {
          detached: true,
          stdio: 'ignore',
        });
        child.unref();
        outcome = {
          succeeded: true,
          result: {
            commandId: command.id,
            deletionId: payload.deletionId,
            uninstall: true,
            receipt: {
              receiptPath,
              dataDirPreserved: true,
              preserveCloudFiles: payload.preserveCloudFiles === true,
              phases: receipt.phases,
              plannedPhases: ['停止服务', '禁用服务', '删除服务单元', '重载 systemd', '清理程序文件'],
            },
          },
          message: '卸载准备完成；本机卸载器已接管，服务停止与程序清理将在本进程结束后继续',
        };
      }
    } catch (error) {
      const failure = publicError(error);
      outcome = {
        succeeded: false,
        result: { commandId: command.id, deletionId: payload.deletionId || null, uninstall: true, error: failure },
        message: `${failure.code}: ${failure.message}`,
      };
    }
    const stored = await this.state.finishCommand(command.id, outcome);
    await this.ackStoredCommand(stored);
  }

  async executeProviderConfirmation(command) {
    await this.state.beginCommand(command.id);
    let outcome;
    try {
      const payload = command.payload || {};
      const targetCommandId = payload.targetCommandId || payload.backupCommandId;
      if (typeof targetCommandId !== 'string' || payload.confirmation !== 'CONFIRM'
        || typeof payload.operationRef !== 'string' || typeof payload.planHash !== 'string') {
        throw new AgentError('INVALID_COMMAND', '确认命令必须绑定目标命令、operationRef、planHash 和字面量 CONFIRM');
      }
      const target = this.state.getCommand(targetCommandId);
      const pending = target?.pendingProviderOperation;
      if (!target || !['BACKUP_RUN', 'RUN_NOW'].includes(target.type) || target.state !== 'WAITING_CONFIRMATION' || !pending) {
        throw new AgentError('COMMAND_CONFLICT', '目标备份命令不在可确认状态');
      }
      if (pending.sideEffectState !== 'NOT_EXECUTED'
        || pending.operationRef !== payload.operationRef || pending.planHash !== payload.planHash) {
        throw new AgentError('COMMAND_CONFLICT', '确认坐标已变化或该计划已有副作用，拒绝确认');
      }
      if (target.result?.error?.code === 'PROVIDER_PLAN_EXPIRED' && payload.replanExpired !== true) {
        throw new AgentError('COMMAND_CONFLICT', '旧计划已过期；必须显式发起 replanExpired，并等待新计划确认卡');
      }
      const targetTask = target.payload.task || {};
      if (target.payload.manualTest === true
        || (targetTask.provider && targetTask.provider !== 'local-fs') || targetTask.manualOnly === true) {
        const targetAccount = target.payload.account || targetTask.account || {};
        const expectedAccountId = target.payload.targetAccountId || targetTask.targetAccountId || targetAccount.accountId || targetAccount.id;
        const expectedRootRef = target.payload.rootRef || targetAccount.rootRef;
        const expectedNamePath = target.payload.namePath || targetAccount.namePath;
        const expectedGeneration = target.payload.authGeneration ?? targetAccount.authGeneration;
        const requestedAccountId = payload.accountId || payload.account?.accountId || payload.account?.id;
        const requestedRootRef = payload.rootRef || payload.account?.rootRef;
        const requestedNamePath = payload.namePath || payload.account?.namePath;
        const requestedGeneration = payload.authGeneration ?? payload.account?.authGeneration;
        const current = this.state.getCloudBinding() || {};
        if (!requestedAccountId || !requestedRootRef || !Number.isSafeInteger(requestedGeneration)
          || requestedAccountId !== expectedAccountId || requestedRootRef !== expectedRootRef
          || requestedNamePath !== expectedNamePath || requestedGeneration !== expectedGeneration
          || expectedGeneration !== current.authGeneration || expectedGeneration !== this.provider?.authGeneration
          || !cloudRootBindingMatches(
            { rootRef: requestedRootRef, namePath: requestedNamePath }, current, this.provider,
          )
          || !cloudRootBindingMatches(
            { rootRef: expectedRootRef, namePath: expectedNamePath }, current, this.provider,
          )) {
          throw new AgentError('COMMAND_CONFLICT', '人工确认的账号、rootRef/namePath 或授权代次与当前绑定不一致');
        }
      }
      const confirmPlan = async (plan) => {
        // A confirmation card belongs to exactly one frozen operation. When the
        // backup reaches its next phase, "not this card" means wait for a new
        // human decision, not that the user rejected the whole backup.
        if (plan.operationRef !== payload.operationRef || plan.planHash !== payload.planHash) return null;
        if (plan.runId !== target.runId || plan.phase !== pending.phase) {
          throw new AgentError('COMMAND_CONFLICT', '实际计划与人工确认绑定不一致');
        }
        return true;
      };
      await this.executeBackup(target, { confirmPlan, replanExpired: payload.replanExpired === true });
      const updated = this.state.getCommand(targetCommandId);
      outcome = {
        succeeded: updated.state !== 'FAILED',
        result: {
          commandId: command.id,
          targetCommandId,
          confirmedOperationRef: pending.operationRef,
          targetState: updated.state,
          targetResult: updated.result || null,
        },
        message: updated.state === 'FAILED' ? '确认后的备份执行失败' : '本次计划确认已处理；目标备份状态已持久化',
      };
    } catch (error) {
      const failure = publicError(error);
      outcome = {
        succeeded: false,
        result: { commandId: command.id, error: failure },
        message: `${failure.code}: ${failure.message}`,
      };
    }
    const stored = await this.state.finishCommand(command.id, outcome);
    await this.ackStoredCommand(stored);
  }

  async processCommand(raw, { discoveryBaseline = null } = {}) {
    const command = normalizeCommand(raw);
    const received = await this.state.receiveCommand(command, { discoveryBaseline });
    let stored = received.command;
    if (['SUCCEEDED', 'FAILED'].includes(stored.state)) {
      await this.ackStoredCommand(stored);
      return;
    }
    try {
      await this.control.ackCommand(command.id, {
        nodeId: this.config.nodeId,
        status: 'ACCEPTED',
        message: '命令已持久化到本地 Inbox',
        payload: { commandId: command.id },
      });
      await this.state.markCommandAccepted(command.id);
    } catch (error) {
      if (!this.allowOfflineAcks || !isOfflineError(error)) throw error;
    }
    if (command.type === 'PROVIDER_OPERATION_CONFIRM') return this.executeProviderConfirmation(stored);
    if (command.type === 'SCAN_PREVIEW') return this.executeScanPreview(stored);
    if (command.type === 'STORAGE_BROWSE') return this.executeStorageBrowse(stored);
    if (command.type === 'SOURCE_BROWSE') return this.executeSourceBrowse(stored);
    if (command.type === 'STORAGE_FOLDER_CREATE') return this.executeStorageFolderCreate(stored);
    if (command.type === 'STORAGE_PREVIEW') return this.executeStoragePreview(stored);
    if (command.type === 'BACKUP_DELETE') return this.executeBackupDelete(stored);
    if (command.type === 'CLOUD_AUTH') return this.executeCloudAuth(stored);
    if (command.type === 'STORAGE_DOWNLOAD') return this.executeStorageDownload(stored);
    if (['STORAGE_QUOTA', 'STORAGE_RECYCLE_LIST', 'STORAGE_DOWNLOAD_URL'].includes(command.type)) return this.executeCloudWorkspaceCommand(stored);
    if (['STORAGE_UPLOAD_PREPARE', 'STORAGE_UPLOAD_COMPLETE'].includes(command.type)) return this.executeStorageUpload(stored);
    if (command.type === 'RECOVERY_EVIDENCE') return this.executeEvidenceCommand(stored);
    if (command.type === 'RESTORE_DOWNLOAD') return this.executeRestoreDownload(stored);
    if (command.type === 'UNINSTALL') return this.executeUninstall(stored);
    if (['BACKUP_RUN', 'RUN_NOW'].includes(command.type)) return this.executeBackup(stored);
    if (['RESTORE', 'RESTORE_TO_STAGING'].includes(command.type)) return this.executeRestore(stored);
    stored = await this.state.finishCommand(command.id, {
      succeeded: false,
      result: { commandId: command.id, error: { code: 'UNSUPPORTED_COMMAND', message: `不支持的命令类型: ${command.type}` } },
      message: `UNSUPPORTED_COMMAND: ${command.type}`,
    });
    await this.ackStoredCommand(stored);
  }

  async reconcileProviderConfirmation(command) {
    const payload = command.payload || {};
    const target = this.state.getCommand(payload.targetCommandId || payload.backupCommandId);
    if (target?.state === 'WAITING_CONFIRMATION'
      && target.pendingProviderOperation?.operationRef === payload.operationRef
      && target.pendingProviderOperation?.planHash === payload.planHash
      && target.pendingProviderOperation?.sideEffectState === 'NOT_EXECUTED') {
      // The original human command was durably received but had not caused a
      // provider side effect. It is safe to continue that exact confirmation.
      return this.executeProviderConfirmation(command);
    }
    let outcome;
    if (!target) {
      outcome = {
        succeeded: false,
        result: { commandId: command.id, error: { code: 'COMMAND_NOT_FOUND', message: '确认目标命令不存在' } },
        message: '确认目标命令不存在，需要人工核查',
      };
    } else {
      const succeeded = target.state !== 'FAILED';
      outcome = {
        succeeded,
        result: {
          commandId: command.id,
          targetCommandId: target.id,
          confirmedOperationRef: payload.operationRef,
          targetState: target.state,
          targetResult: target.result || null,
          reconciled: true,
        },
        message: succeeded
          ? '确认命令已按目标状态对账；未重新确认或重放云盘操作'
          : '目标备份已失败，确认命令不重放',
      };
    }
    const stored = await this.state.finishCommand(command.id, outcome);
    await this.ackStoredCommand(stored);
  }

  async resumeStoredCommands() {
    const candidates = Object.values(this.state.snapshot().commands)
      .filter((command) => {
        if (command.state === 'RECEIVED') {
          const readOnly = ['SCAN_PREVIEW', 'STORAGE_BROWSE', 'SOURCE_BROWSE', 'STORAGE_PREVIEW', 'CLOUD_AUTH', 'STORAGE_DOWNLOAD', 'STORAGE_QUOTA', 'STORAGE_RECYCLE_LIST', 'STORAGE_DOWNLOAD_URL', 'RECOVERY_EVIDENCE', 'RESTORE_DOWNLOAD'].includes(command.type);
          return (readOnly || command.payload?.offline === true || Boolean(command.acceptedAt))
            && ['BACKUP_RUN', 'RUN_NOW', 'BACKUP_DELETE', 'RESTORE', 'RESTORE_TO_STAGING', 'SCAN_PREVIEW', 'STORAGE_BROWSE', 'SOURCE_BROWSE', 'STORAGE_FOLDER_CREATE', 'STORAGE_PREVIEW', 'CLOUD_AUTH', 'STORAGE_DOWNLOAD', 'STORAGE_QUOTA', 'STORAGE_RECYCLE_LIST', 'STORAGE_DOWNLOAD_URL', 'STORAGE_UPLOAD_PREPARE', 'STORAGE_UPLOAD_COMPLETE', 'RECOVERY_EVIDENCE', 'RESTORE_DOWNLOAD', 'UNINSTALL'].includes(command.type);
        }
        if (command.state === 'RUNNING') {
          return ['BACKUP_RUN', 'RUN_NOW', 'BACKUP_DELETE', 'RESTORE', 'RESTORE_TO_STAGING', 'PROVIDER_OPERATION_CONFIRM', 'SCAN_PREVIEW', 'STORAGE_BROWSE', 'SOURCE_BROWSE', 'STORAGE_FOLDER_CREATE', 'STORAGE_PREVIEW', 'CLOUD_AUTH', 'STORAGE_DOWNLOAD', 'STORAGE_QUOTA', 'STORAGE_RECYCLE_LIST', 'STORAGE_DOWNLOAD_URL', 'STORAGE_UPLOAD_PREPARE', 'STORAGE_UPLOAD_COMPLETE', 'RECOVERY_EVIDENCE', 'RESTORE_DOWNLOAD', 'UNINSTALL'].includes(command.type);
        }
        return command.state === 'WAITING_PROVIDER' && ['BACKUP_RUN', 'RUN_NOW'].includes(command.type);
      })
      .sort((a, b) => a.receivedAt.localeCompare(b.receivedAt));
    let resumed = 0;
    const skipped = [];
    for (const command of candidates) {
      if (command.state === 'RECEIVED' && command.payload?.offline) {
        const taskId = command.payload.taskId;
        const task = this.state.snapshot().config?.tasks?.find((candidate) => taskIdOf(candidate) === taskId);
        const configKey = task ? discoveryConfigKey(task, filtersOf(task, {})) : '';
        const authorization = this.revalidateDiscoveryAuthorization(taskId, configKey, command.payload.configVersion);
        if (!authorization.allowed) {
          const stored = await this.state.finishCommand(command.id, {
            succeeded: false,
            result: { commandId: command.id, runId: command.payload.runId, error: { code: authorization.reason, message: '恢复前配置或离线租约已失效，未执行自动备份' } },
            message: `${authorization.reason}: 恢复前配置或离线租约已失效，未执行自动备份`,
          });
          await this.ackStoredCommand(stored);
          skipped.push(`${command.id}:${authorization.reason}`);
          continue;
        }
      }
      // No confirmation callback is installed here. A restart may query the
      // original provider operation, but it can never approve a pending plan.
      if (command.type === 'PROVIDER_OPERATION_CONFIRM') await this.reconcileProviderConfirmation(command);
      else if (command.type === 'SCAN_PREVIEW') await this.executeScanPreview(command);
      else if (command.type === 'STORAGE_BROWSE') await this.executeStorageBrowse(command);
      else if (command.type === 'SOURCE_BROWSE') await this.executeSourceBrowse(command);
      else if (command.type === 'STORAGE_FOLDER_CREATE') await this.executeStorageFolderCreate(command);
      else if (command.type === 'STORAGE_PREVIEW') await this.executeStoragePreview(command);
      else if (command.type === 'BACKUP_DELETE') await this.executeBackupDelete(command);
      else if (command.type === 'CLOUD_AUTH') await this.executeCloudAuth(command);
      else if (command.type === 'STORAGE_DOWNLOAD') await this.executeStorageDownload(command);
      else if (['STORAGE_QUOTA', 'STORAGE_RECYCLE_LIST', 'STORAGE_DOWNLOAD_URL'].includes(command.type)) await this.executeCloudWorkspaceCommand(command);
      else if (['STORAGE_UPLOAD_PREPARE', 'STORAGE_UPLOAD_COMPLETE'].includes(command.type)) await this.executeStorageUpload(command);
      else if (command.type === 'RECOVERY_EVIDENCE') await this.executeEvidenceCommand(command);
      else if (command.type === 'RESTORE_DOWNLOAD') await this.executeRestoreDownload(command);
      else if (command.type === 'UNINSTALL') await this.executeUninstall(command);
      else if (['RESTORE', 'RESTORE_TO_STAGING'].includes(command.type)) await this.executeRestore(command);
      else await this.executeBackup(command);
      resumed += 1;
    }
    return { resumed, skipped, waitingConfirmation: Object.values(this.state.snapshot().commands)
      .filter((command) => command.state === 'WAITING_CONFIRMATION').length };
  }

  async pullAndProcessCommands() {
    const response = await this.control.pullCommands(this.config.nodeId);
    if (!Array.isArray(response?.commands)) throw new AgentError('INVALID_CONTROL_RESPONSE', 'commands/pull 缺少 commands 数组');
    for (const command of response.commands) await this.processCommand(command);
  }

  offlineRunContext(now = Date.now()) {
    if (this.config.allowOfflineRuns === false) {
      return { allowed: false, reason: 'OFFLINE_RUNS_DISABLED' };
    }
    if (this.provider?.type && this.provider.type !== 'local-fs') {
      return { allowed: false, reason: 'PROVIDER_REQUIRES_CONFIRMATION' };
    }
    const snapshot = this.state.snapshot();
    const leaseMs = (this.config.offlineLeaseHours ?? 72) * 60 * 60 * 1000;
    const validUntil = Date.parse(snapshot.config?.validUntil || '');
    const lastContact = Date.parse(snapshot.configReceivedAt || '');
    if (!Number.isFinite(validUntil) || !Number.isFinite(lastContact) || now < lastContact || now > Math.min(validUntil, lastContact + leaseMs)) {
      return { allowed: false, reason: 'OFFLINE_CONFIG_EXPIRED' };
    }
    return { allowed: true, snapshot, leaseMs };
  }

  closeDiscoveryWatcher(taskId) {
    const watcher = this.discoveryWatchers.get(taskId);
    if (!watcher) return;
    clearTimeout(watcher.debounceTimer);
    clearTimeout(watcher.stabilityTimer);
    clearInterval(watcher.reconcileTimer);
    for (const handle of watcher.handles || []) {
      try { handle.close(); } catch {}
    }
    this.discoveryWatchers.delete(taskId);
  }

  stopDiscovery() {
    this.stoppingDiscovery = true;
    for (const taskId of [...this.discoveryWatchers.keys()]) this.closeDiscoveryWatcher(taskId);
  }

  async drainDiscovery() {
    await this.discoveryChain;
  }

  recordDiscoveryError(taskId, error) {
    const watcher = this.discoveryWatchers.get(taskId);
    const failure = publicError(error);
    if (watcher) watcher.lastError = failure;
    console.error(JSON.stringify({ level: 'error', code: failure.code, taskId, message: failure.message }));
  }

  markWatchUnavailable(taskId, error) {
    const watcher = this.discoveryWatchers.get(taskId);
    if (!watcher || watcher.mode === 'polling') return;
    for (const handle of watcher.handles) {
      try { handle.close(); } catch {}
    }
    watcher.handles = [];
    watcher.mode = 'polling';
    watcher.fallbackReason = `${error?.code || 'WATCH_UNAVAILABLE'}: ${error?.message || String(error)}`;
    console.warn(JSON.stringify({
      level: 'warn', code: 'WATCH_UNAVAILABLE', taskId,
      message: 'fs.watch 不可用，已降级为定期全量扫描', reason: watcher.fallbackReason,
    }));
  }

  scheduleStabilityRecheck(taskId, delayMs) {
    const watcher = this.discoveryWatchers.get(taskId);
    if (!watcher || this.stoppingDiscovery) return;
    clearTimeout(watcher.stabilityTimer);
    watcher.stabilityTimer = setTimeout(() => {
      this.requestDiscovery(taskId, 'stable-window').catch((error) => this.recordDiscoveryError(taskId, error));
    }, Math.max(1, delayMs));
    watcher.stabilityTimer.unref?.();
  }

  async setupDiscoveryWatcher(task, filters) {
    const taskId = taskIdOf(task);
    const configKey = discoveryConfigKey(task, filters);
    const watcher = {
      taskId,
      configKey,
      filters,
      mode: 'watch',
      fallbackReason: null,
      handles: [],
      eventCount: 0,
      rescan: false,
      scanPromise: null,
      debounceTimer: null,
      stabilityTimer: null,
      reconcileTimer: null,
      lastScanAt: null,
      lastError: null,
    };
    this.discoveryWatchers.set(taskId, watcher);
    try {
      const roots = await canonicalSourceRoots(this.config.sourceRoots);
      for (const input of sourcePathsOf(task, {})) {
        const { source } = await canonicalSource(input, roots);
        const sourceStat = await lstat(source);
        const onEvent = () => {
          watcher.eventCount += 1;
          clearTimeout(watcher.debounceTimer);
          watcher.debounceTimer = setTimeout(() => {
            this.requestDiscovery(taskId, 'watch').catch((error) => this.recordDiscoveryError(taskId, error));
          }, filters.watchDebounceMs);
          watcher.debounceTimer.unref?.();
        };
        // Use fs.watch's listener argument directly. This also keeps the event
        // callback attached before a native watcher can start producing events.
        const handle = this.watchImpl(source, { recursive: sourceStat.isDirectory() }, onEvent);
        watcher.handles.push(handle);
        handle.on('error', (error) => this.markWatchUnavailable(taskId, error));
      }
    } catch (error) {
      this.markWatchUnavailable(taskId, error);
    }
    // Both native-watch and fallback modes reconcile the complete source. Watch
    // events are hints only; this interval closes missed-event and rename gaps.
    watcher.reconcileTimer = setInterval(() => {
      this.requestDiscovery(taskId, 'reconcile').catch((error) => this.recordDiscoveryError(taskId, error));
    }, Math.max(20, this.config.watchReconcileMs ?? 60_000));
    watcher.reconcileTimer.unref?.();
    return watcher;
  }

  async syncDiscoveryWatchers() {
    const tasks = this.state.snapshot().config?.tasks || [];
    const enabled = new Map();
    for (const task of tasks) {
      if (!task.enabled) continue;
      const filters = filtersOf(task, {});
      if (filters.watchEnabled) enabled.set(taskIdOf(task), { task, filters });
    }
    for (const [taskId, watcher] of this.discoveryWatchers) {
      const desired = enabled.get(taskId);
      if (!desired || watcher.configKey !== discoveryConfigKey(desired.task, desired.filters)) {
        this.closeDiscoveryWatcher(taskId);
      }
    }
    for (const { task, filters } of enabled.values()) {
      const taskId = taskIdOf(task);
      if (!this.discoveryWatchers.has(taskId)) {
        await this.setupDiscoveryWatcher(task, filters);
        await this.requestDiscovery(taskId, 'initial');
      }
    }
  }

  async reconcileAutomaticDiscovery({ online } = {}) {
    if (typeof online === 'boolean') this.controlOnline = online;
    this.stoppingDiscovery = false;
    await this.syncDiscoveryWatchers();
    return [...this.discoveryWatchers.values()].map((watcher) => ({
      taskId: watcher.taskId, mode: watcher.mode, fallbackReason: watcher.fallbackReason,
    }));
  }

  async requestDiscovery(taskId, reason = 'watch') {
    const watcher = this.discoveryWatchers.get(taskId);
    if (!watcher || this.stoppingDiscovery) return { scheduled: 0, skipped: ['WATCH_DISABLED'] };
    watcher.rescan = true;
    if (watcher.scanPromise) return watcher.scanPromise;
    watcher.scanPromise = (async () => {
      let result = { scheduled: 0 };
      let execution = null;
      let scheduled = 0;
      do {
        watcher.rescan = false;
        const operation = this.discoveryChain.then(() => this.reconcileDiscoveredTask(taskId, reason));
        this.discoveryChain = operation.catch(() => {});
        result = await operation;
        if (result.scheduled > 0) execution = result;
        scheduled += result.scheduled || 0;
      } while (watcher.rescan && !this.stoppingDiscovery);
      return {
        ...result,
        ...(execution ? { runId: execution.runId, commandId: execution.commandId, mode: execution.mode } : {}),
        scheduled,
      };
    })().finally(() => {
      watcher.scanPromise = null;
    });
    return watcher.scanPromise;
  }

  hasActiveTaskRun(taskId) {
    return Object.values(this.state.snapshot().commands).some((command) =>
      command.payload?.taskId === taskId
      && ['BACKUP_RUN', 'RUN_NOW'].includes(command.type)
      && ['RECEIVED', 'RUNNING', 'WAITING_CONFIRMATION', 'WAITING_PROVIDER'].includes(command.state));
  }

  revalidateDiscoveryAuthorization(taskId, configKey, configVersion) {
    const snapshot = this.state.snapshot();
    const task = snapshot.config?.tasks?.find((candidate) => taskIdOf(candidate) === taskId);
    if (!task?.enabled) return { allowed: false, reason: 'TASK_DISABLED' };
    const latestVersion = task.configVersion ?? snapshot.configVersion;
    if (latestVersion !== configVersion || discoveryConfigKey(task, filtersOf(task, {})) !== configKey) {
      return { allowed: false, reason: 'CONFIG_SUPERSEDED' };
    }
    const lease = this.offlineRunContext(this.now());
    return lease.allowed ? { allowed: true } : { allowed: false, reason: lease.reason };
  }

  async reconcileDiscoveredTask(taskId, reason) {
    const snapshot = this.state.snapshot();
    const task = snapshot.config?.tasks?.find((candidate) => taskIdOf(candidate) === taskId);
    if (!task?.enabled) return { scheduled: 0, skipped: ['TASK_DISABLED'] };
    const filters = filtersOf(task, {});
    if (!filters.watchEnabled) return { scheduled: 0, skipped: ['WATCH_DISABLED'] };
    const sourcePaths = sourcePathsOf(task, {});
    const roots = await canonicalSourceRoots(this.config.sourceRoots);
    const providerExclusions = this.provider?.exclusionRoots || (this.provider?.root ? [this.provider.root] : []);
    const inventory = await scanSourceInventory(sourcePaths, roots, [
      this.state.dir, this.config.restoreRoot, this.config.repositoryRoot, this.config.downloadRoot, ...providerExclusions,
    ].filter(Boolean), {
      maxFiles: this.config.maxBackupFiles,
      maxBytes: this.config.maxBackupBytes,
      filters,
      now: this.now,
    });
    const watcher = this.discoveryWatchers.get(taskId);
    if (watcher) {
      watcher.lastScanAt = new Date(this.now()).toISOString();
      watcher.lastError = null;
    }
    const fingerprint = sourceFingerprint(inventory.entries);
    const configKey = discoveryConfigKey(task, filters);
    const baseline = this.state.getDiscoveryBaseline(taskId);
    if (!baseline || baseline.configKey !== configKey) {
      await this.state.setDiscoveryBaseline(taskId, {
        taskId, configKey, fingerprint, observedAt: new Date(this.now()).toISOString(), reason: 'baseline',
      });
      if (inventory.stats.unstableFileCount > 0) {
        this.scheduleStabilityRecheck(taskId, Math.max(
          filters.watchDebounceMs,
          (inventory.stats.nextStableAtMs ?? this.now()) - this.now() + 1,
        ));
      }
      return { scheduled: 0, baseline: true, unstableFileCount: inventory.stats.unstableFileCount };
    }
    if (inventory.stats.unstableFileCount > 0) {
      this.scheduleStabilityRecheck(taskId, Math.max(
        filters.watchDebounceMs,
        (inventory.stats.nextStableAtMs ?? this.now()) - this.now() + 1,
      ));
      return { scheduled: 0, waitingStable: true, unchanged: baseline.fingerprint === fingerprint,
        unstableFileCount: inventory.stats.unstableFileCount };
    }
    if (baseline.fingerprint === fingerprint) return { scheduled: 0, unchanged: true };
    if (this.hasActiveTaskRun(taskId)) return { scheduled: 0, skipped: ['TASK_RUN_ACTIVE'] };
    const configVersion = task.configVersion ?? snapshot.configVersion;
    if (!Number.isSafeInteger(configVersion) || configVersion < 1) {
      return { scheduled: 0, skipped: ['CONFIG_VERSION_REQUIRED'] };
    }
    const authorization = this.revalidateDiscoveryAuthorization(taskId, configKey, configVersion);
    if (!authorization.allowed) return { scheduled: 0, skipped: [authorization.reason] };
    const occurrence = new Date(this.now()).toISOString();
    const safeOccurrence = occurrence.replaceAll(':', '-');
    // Keep the frozen offline-runs coordinate contract. The existing server
    // accepts this exact deterministic shape; no new run/target endpoint is needed.
    const runId = `scheduled-${taskId}-${safeOccurrence}`;
    const commandId = `scheduled-command-${taskId}-${safeOccurrence}`;
    const payload = {
      runId,
      taskId,
      sourcePaths,
      subdirectory: task.subdirectory || '',
      configVersion,
      occurrenceKey: `scheduled:${occurrence}`,
      offline: true,
      discovery: { reason, fingerprint },
    };
    if (this.state.getCommand(commandId)) return { scheduled: 0, duplicate: true, runId, commandId };
    const registration = {
      nodeId: this.config.nodeId,
      taskId,
      runId,
      commandId,
      occurrence,
      configVersion,
      payload,
    };
    const discoveryBaseline = { taskId, configKey, fingerprint, observedAt: occurrence, reason };
    // Persist the exact intent before any center await. A crash after a
    // successful registration now resumes this occurrence instead of creating
    // a new timestamp/runId.
    await this.state.receiveCommand({ id: commandId, type: 'BACKUP_RUN', payload }, { discoveryBaseline });
    if (this.controlOnline) {
      try {
        await this.control.registerOfflineRun(registration);
      } catch (error) {
        if (!isOfflineError(error)) {
          const stored = await this.state.finishCommand(commandId, {
            succeeded: false,
            result: { commandId, runId, error: { code: error.code || 'REGISTRATION_FAILED', message: error.message || '离线登记失败' } },
            message: `登记失败：${error.code || 'REGISTRATION_FAILED'}`,
          });
          await this.ackStoredCommand(stored);
          throw error;
        }
        this.controlOnline = false;
        this.allowOfflineAcks = true;
      }
    }
    const finalAuthorization = this.revalidateDiscoveryAuthorization(taskId, configKey, configVersion);
    if (!finalAuthorization.allowed) {
      const stored = await this.state.finishCommand(commandId, {
        succeeded: false,
        result: { commandId, runId, error: { code: finalAuthorization.reason, message: '配置或离线租约已失效，未执行自动备份' } },
        message: `${finalAuthorization.reason}: 配置或离线租约已失效，未执行自动备份`,
      });
      await this.ackStoredCommand(stored);
      return { scheduled: 0, runId, commandId, skipped: [finalAuthorization.reason] };
    }
    await this.processCommand({ id: commandId, type: 'BACKUP_RUN', payload }, { discoveryBaseline });
    return { scheduled: 1, runId, commandId, mode: this.controlOnline ? 'registered' : 'offline' };
  }

  async registerOfflineRuns() {
    const commands = Object.values(this.state.snapshot().commands)
      .filter(command => command.type === 'BACKUP_RUN' && command.payload?.offline === true)
      .sort((a, b) => a.receivedAt.localeCompare(b.receivedAt));
    let registered = 0;
    for (const command of commands) {
      const payload = command.payload;
      const occurrence = String(payload.occurrenceKey || '').replace(/^scheduled:/, '');
      await this.control.registerOfflineRun({
        nodeId: this.config.nodeId,
        taskId: payload.taskId,
        runId: command.runId || payload.runId,
        commandId: command.id,
        occurrence,
        configVersion: payload.configVersion,
        payload,
      });
      registered += 1;
    }
    return { registered };
  }

  async scheduleOfflineRuns(now = Date.now()) {
    const authorization = this.offlineRunContext(now);
    if (!authorization.allowed) return { scheduled: 0, skipped: [authorization.reason] };
    const { snapshot, leaseMs } = authorization;
    const tasks = snapshot.config?.tasks || [];
    let scheduled = 0;
    const skipped = [];
    for (const task of tasks) {
      if (!task.enabled || typeof task.nextRun !== 'string') continue;
      const occurrence = Date.parse(task.nextRun);
      if (!Number.isFinite(occurrence) || occurrence > now) continue;
      if (now > occurrence + leaseMs) {
        skipped.push(`${taskIdOf(task)}:OFFLINE_LEASE_EXPIRED`);
        continue;
      }
      const safeOccurrence = task.nextRun.replaceAll(':', '-');
      const runId = `scheduled-${taskIdOf(task)}-${safeOccurrence}`;
      const commandId = `scheduled-command-${taskIdOf(task)}-${safeOccurrence}`;
      if (this.state.getCommand(commandId)) continue;
      await this.processCommand({
        id: commandId,
        type: 'BACKUP_RUN',
        payload: {
          runId,
          taskId: taskIdOf(task),
          sourcePaths: sourcePathsOf(task, {}),
          subdirectory: task.subdirectory || '',
          configVersion: task.configVersion,
          occurrenceKey: `scheduled:${task.nextRun}`,
          offline: true,
        },
      });
      scheduled += 1;
    }
    return { scheduled, skipped };
  }

  async runOnce() {
    try {
      await this.init();
      await this.enroll();
      let online = true;
      let offlineReason = null;
      this.allowOfflineAcks = false;
      try {
        const heartbeatResponse = await this.heartbeat();
        // 声明插件先于 syncConfig 安装并热重载，同周期内新 Provider 任务
        // 即可按新插件校验绑定；同步失败不阻断后续配置同步。
        await this.syncDeclaredPlugins(heartbeatResponse);
        await this.registerOfflineRuns();
        await this.flushOutbox();
        await this.syncConfig();
      } catch (error) {
        if (!isOfflineError(error)) throw error;
        online = false;
        offlineReason = error;
        this.allowOfflineAcks = true;
      }
      await this.resumeStoredCommands();
      if (online) await this.pullAndProcessCommands();
      if (!online) await this.scheduleOfflineRuns();
      await this.reconcileAutomaticDiscovery({ online });
      if (online && !this.controlOnline) {
        online = false;
        offlineReason = new AgentError('CONTROL_UNREACHABLE', '自动发现在线登记时控制面不可达，已在离线租约内处理');
      }
      try {
        await this.flushOutbox();
      } catch (error) {
        if (online || !isOfflineError(error)) throw error;
        offlineReason = error;
      }
      await this.writeHealth(online ? 'OK' : 'DEGRADED', online ? undefined : offlineReason);
      return { outbox: this.state.snapshot().outbox.length, online };
    } catch (error) {
      await this.writeHealth('ERROR', error).catch(() => {});
      throw error;
    }
  }

  startKeepAlive() {
    if (this.keepAliveTimer) return;
    const configured = Number(this.config.pollIntervalMs) || 5000;
    const interval = Math.max(100, Math.min(configured, 15000));
    const beat = () => {
      if (!this.running || this.keepAlivePromise || !this.state.getIdentity()?.agentToken) return;
      const pending = (async () => {
        try { await this.heartbeat(); } catch (error) {
          // 保活失败不中断长备份；主循环仍按原策略处理在线/离线执行。
          await this.writeHealth('DEGRADED', error).catch(() => {});
        }
      })();
      this.keepAlivePromise = pending;
      void pending.finally(() => {
        if (this.keepAlivePromise === pending) this.keepAlivePromise = null;
      });
    };
    this.keepAliveTimer = setInterval(beat, interval);
    this.keepAliveTimer.unref?.();
  }

  async stopKeepAlive() {
    if (this.keepAliveTimer) clearInterval(this.keepAliveTimer);
    this.keepAliveTimer = null;
    if (this.keepAlivePromise) await this.keepAlivePromise.catch(() => {});
    this.keepAlivePromise = null;
  }

  async start({ signal } = {}) {
    await this.init();
    await this.state.acquireLock();
    this.running = true;
    // 预热采样基线，使第一次心跳即可携带 CPU 与网络速率。
    await this.metricsSampler.warmUp().catch(() => {});
    this.startKeepAlive();
    try {
      while (this.running && !signal?.aborted) {
        try {
          await this.runOnce();
        } catch (error) {
          const safe = publicError(error);
          console.error(JSON.stringify({ level: 'error', code: safe.code, message: safe.message }));
        }
        await sleep(this.config.pollIntervalMs, signal);
      }
    } finally {
      this.running = false;
      await this.stopKeepAlive();
      this.stopDiscovery();
      await this.drainDiscovery().catch(() => {});
      await this.writeHealth('ERROR', new AgentError('AGENT_STOPPED', 'Agent 主循环已退出')).catch(() => {});
      await this.state.releaseLock();
    }
  }

  stop() {
    this.running = false;
    this.stopDiscovery();
  }
}
