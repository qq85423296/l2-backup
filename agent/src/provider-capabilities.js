import { AgentError } from './errors.js';

/**
 * 供应商中立的存储 Provider 能力契约（开源公开）。
 *
 * 能力一律显式声明、缺省 false（fail closed）。任何分支只看能力与方法，
 * 禁止出现 `type === '某供应商'`、品牌常量或品牌文案。
 */
export const PROVIDER_CAPABILITIES = Object.freeze({
  // —— 基础账号面 ——
  ACCOUNT_BROWSE: 'accountBrowse',       // 浏览/选择账号与目录（useAccount/browseDirectory）
  ACCOUNT_AUTH: 'accountAuth',           // 授权生命周期（authenticate/applyAuthResult 等）
  // —— 恢复/备份核心面 ——
  RECOVERY_DOWNLOAD: 'recoveryDownload', // 恢复中心按文件下载（downloadBackupArtifact）
  BACKUP_DRAFT: 'backupDraft',           // 云备份草稿/发布生命周期（createBackupDraft 等）
  TARGET_NAMESPACE: 'targetNamespace',   // 目标命名空间（useTargetSubdirectory）
  MANUAL_UPLOAD: 'manualUpload',        // 手动单文件直传（独立能力，与备份草稿无关）
  PLAINTEXT_BACKUP: 'plaintextBackup',  // 明文 ZIP 备份批次
  // —— 交互操作面（显式声明，缺省 false）——
  FILE_PREVIEW: 'preview',               // 文件内容预览（previewFile）
  FOLDER_MANAGE: 'folder',               // 云盘目录创建/删除（createFolder/deleteFolder）
  STORAGE_QUOTA: 'quota',                // 上游配额查询（storageQuota）
  RECYCLE_LIST: 'recycle',               // 回收站分页查询（listRecycleBin）
  DIRECT_DOWNLOAD_URL: 'downloadUrl',    // 短期直链下载（createDirectDownloadUrl）
  REMOTE_DELETE: 'remoteDelete',         // 远端版本删除（deleteVersion）
});

/**
 * 中性 operation 名单：唯一跨核心/服务器/插件传递的操作标识（以
 * Object.keys(DISPATCHER_OPERATIONS) 为准，不在文档中写死数量）。
 * 每个 operation 绑定一个能力与目标方法；能力缺省 false。
 * input 为有界 opaque JSON（不含品牌分支）；options 仅通用运行时项
 * （registry/provider/authorization + credential/abort/now/fetchImpl/
 * transport），不含任何品牌参数，未知字段一律拒绝。
 */
export const DISPATCHER_OPERATIONS = Object.freeze({
  // 授权（授权会话由 Agent 端运行时自持；服务器只透传 authId 关联键，
  // 不持有、不下发 session 对象；crash 后一律重新发起新 authId）
  'auth.begin': {
    capability: 'accountAuth', target: 'authorization', method: 'begin',
    input: { authId: 'opaque 关联键', accountId: '存储账号 ID', authGeneration: '期望代次', credentialVersion: '可选基线版本', forceReauth: '首次固定 true', namePath: '固定备份根' },
  },
  'auth.poll': {
    capability: 'accountAuth', target: 'authorization', method: 'poll',
    input: { authId: 'opaque 关联键', accountId: '存储账号 ID', authGeneration: '期望代次', credentialVersion: '可选基线版本', forceReauth: '后续固定 false', namePath: '固定备份根' },
  },
  // 账号浏览与目录浏览
  'storage.browse': { capability: 'accountBrowse', target: 'provider', method: 'browseDirectory' },
  // 文件预览
  'storage.preview': { capability: 'preview', target: 'provider', method: 'previewFile' },
  // 恢复中心“仅下载”：按批次文件落盘
  'restore.download': { capability: 'recoveryDownload', target: 'provider', method: 'downloadBackupArtifact' },
  // 云盘目录创建/删除
  'folder.create': { capability: 'folder', target: 'provider', method: 'createFolder' },
  'folder.delete': { capability: 'folder', target: 'provider', method: 'deleteFolder' },
  // 配额/回收站/直链
  'quota.query': { capability: 'quota', target: 'provider', method: 'storageQuota' },
  'recycle.list': { capability: 'recycle', target: 'provider', method: 'listRecycleBin' },
  'downloadUrl.create': { capability: 'downloadUrl', target: 'provider', method: 'createDirectDownloadUrl' },
  // 手动单文件直传（独立于备份草稿，能力单独声明）
  'upload.prepare': { capability: 'manualUpload', target: 'provider', method: 'prepareManualUpload' },
  'upload.complete': { capability: 'manualUpload', target: 'provider', method: 'completeManualUpload' },
  // 远端版本删除
  'backup.remoteDelete': { capability: 'remoteDelete', target: 'provider', method: 'deleteVersion' },
});

const OPERATION_NAMES = new Set(Object.keys(DISPATCHER_OPERATIONS));

function operationSpec(operation) {
  if (!OPERATION_NAMES.has(operation)) {
    throw new AgentError('CAPABILITY_UNAVAILABLE', `未知的中性操作: ${operation}`);
  }
  return DISPATCHER_OPERATIONS[operation];
}

const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'prototype', 'constructor']);
const DISPATCH_INPUT_MAX_BYTES = 4 * 1024 * 1024;
const DISPATCH_INPUT_MAX_DEPTH = 16;
const DISPATCH_INPUT_MAX_NODES = 20_000;

function plainRecord(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

/** input 必须是有界、可序列化的普通 JSON 数据；函数/Symbol/访问器/污染键一律拒绝。 */
function assertPlainDispatchInput(value) {
  const counter = { nodes: 0 };
  const visit = (item, depth) => {
    if (item === null || typeof item === 'string' || typeof item === 'boolean') return;
    if (typeof item === 'number') {
      if (!Number.isFinite(item)) throw new AgentError('INVALID_COMMAND', '调度 input 包含非有限数值');
      return;
    }
    if (typeof item !== 'object') {
      throw new AgentError('INVALID_COMMAND', '调度 input 必须是可序列化 JSON 数据');
    }
    counter.nodes += 1;
    if (counter.nodes > DISPATCH_INPUT_MAX_NODES || depth > DISPATCH_INPUT_MAX_DEPTH) {
      throw new AgentError('INVALID_COMMAND', '调度 input 结构过深或项目过多');
    }
    if (Array.isArray(item)) {
      for (let index = 0; index < item.length; index += 1) {
        if (!Object.hasOwn(item, index)) throw new AgentError('INVALID_COMMAND', '调度 input 数组包含空位');
        visit(item[index], depth + 1);
      }
      return;
    }
    if (!plainRecord(item)) throw new AgentError('INVALID_COMMAND', '调度 input 只能包含普通对象和数组');
    if (Object.getOwnPropertySymbols(item).length > 0) {
      throw new AgentError('INVALID_COMMAND', '调度 input 不能包含 Symbol 键');
    }
    for (const key of Object.keys(item)) {
      if (FORBIDDEN_JSON_KEYS.has(key) || key.length > 512 || /[\u0000-\u001f\u007f]/.test(key)) {
        throw new AgentError('INVALID_COMMAND', '调度 input 包含无效键');
      }
      const descriptor = Object.getOwnPropertyDescriptor(item, key);
      if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) {
        throw new AgentError('INVALID_COMMAND', '调度 input 不能包含访问器属性');
      }
      visit(descriptor.value, depth + 1);
    }
  };
  visit(value, 0);
  if (Buffer.byteLength(JSON.stringify(value), 'utf8') > DISPATCH_INPUT_MAX_BYTES) {
    throw new AgentError('INVALID_COMMAND', '调度 input 超过大小上限');
  }
}

/** 会转发给目标方法的通用运行时项；brand/目录类字段一律不允许。 */
const FORWARDED_OPTION_KEYS = ['credential', 'abort', 'now', 'fetchImpl', 'transport'];
const DISPATCH_OPTION_KEYS = new Set(['provider', 'authorization', 'registry', ...FORWARDED_OPTION_KEYS]);

function assertDispatchOptions(options) {
  if (!plainRecord(options)) throw new AgentError('INVALID_CONFIG', '调度 options 必须是普通对象');
  for (const key of Object.keys(options)) {
    if (!DISPATCH_OPTION_KEYS.has(key)) {
      throw new AgentError('INVALID_CONFIG', `调度 options 不允许字段: ${key}`);
    }
  }
  if (options.credential !== undefined && !plainRecord(options.credential)) {
    throw new AgentError('INVALID_CONFIG', '调度 credential 必须是普通对象');
  }
  if (options.abort !== undefined
    && (typeof AbortSignal !== 'function' || !(options.abort instanceof AbortSignal))) {
    throw new AgentError('INVALID_CONFIG', '调度 abort 必须是 AbortSignal');
  }
  for (const key of ['now', 'fetchImpl', 'transport']) {
    if (options[key] !== undefined && typeof options[key] !== 'function') {
      throw new AgentError('INVALID_CONFIG', `调度 ${key} 必须是函数`);
    }
  }
  const registry = options.registry;
  if (!registry || typeof registry.has !== 'function'
    || typeof registry.hasDirectProvider !== 'function'
    || typeof registry.hasDirectAuthorization !== 'function') {
    throw new AgentError('INVALID_CONFIG', '调度必须提供已验证插件注册表');
  }
  const forwarded = {};
  for (const key of FORWARDED_OPTION_KEYS) {
    if (options[key] !== undefined) forwarded[key] = options[key];
  }
  return { registry, provider: options.provider, authorization: options.authorization, forwarded };
}

/** 目标实例身份：插件必须以 id 匹配；无 id 时退回 type 匹配（如 local-fs 形态）。 */
function targetIdentityMatches(target, pluginId) {
  if (typeof target?.id === 'string') return target.id === pluginId;
  if (target?.id === undefined && typeof target?.type === 'string') return target.type === pluginId;
  return false;
}

/**
 * 仅凭“已验证插件 metadata”回答插件是否具备能力，fail closed。
 * metadata 只读注册表中已验签安装的外部插件声明；没有任何已验证
 * metadata（或仅本地手工注册）时一律 false，不做品牌推断。
 */
export function providerSupports(id, capability, { registry } = {}) {
  if (typeof registry?.externalRegistration !== 'function') return false;
  const registration = registry.externalRegistration(id);
  if (!registration || !['external', 'builtin'].includes(registration.source)) return false;
  return registration.capabilities?.[capability] === true;
}

/** Provider 实例能力检查：能力显式为 true 且方法可调用才算支持。 */
export function supportsProviderCapability(provider, capability, method) {
  return provider?.capabilities?.[capability] === true
    && (!method || typeof provider[method] === 'function');
}

export function requireProviderCapability(provider, capability, method, label = capability) {
  if (!supportsProviderCapability(provider, capability, method)) {
    throw new AgentError('CAPABILITY_UNAVAILABLE', `存储 Provider 未声明或未实现能力：${label}`);
  }
  return provider;
}

/**
 * 统一中性调度：`dispatchProviderOperation(pluginId, operation, input, options)`。
 * - operation：DISPATCHER_OPERATIONS 中的中性字符串（以 Object.keys 为准）；
 * - input：opaque JSON，先做边界校验再原样传给目标方法；
 * - options：`provider`（已打开的插件实例）或 `authorization`（begin/poll
 *   运行时对象）为执行目标，`registry` 为已验证插件注册表（必需）；
 *   credential/abort/now/fetchImpl/transport 为通用运行时项，校验后作为
 *   第二个参数转发给目标方法（按插件约定，方法可接受第二 options 参数），
 *   不含任何品牌字段，未知字段一律拒绝。
 * 身份不匹配（target.id/type 与 pluginId 不一致）、未在注册表验签安装、
 * 未声明能力、非法 input/options 均 fail closed。
 */
export async function dispatchProviderOperation(pluginId, operation, input = {}, options = {}) {
  if (typeof pluginId !== 'string' || !/^[a-z][a-z0-9-]{0,63}$/.test(pluginId)) {
    throw new AgentError('INVALID_CONFIG', '存储插件 ID 无效');
  }
  const spec = operationSpec(operation);
  assertPlainDispatchInput(input);
  const { registry, provider, authorization, forwarded } = assertDispatchOptions(options);
  if (spec.target === 'authorization') {
    // 授权能力必须由已验证注册表 metadata 显式声明 accountAuth===true
    // （缺省 false，不因运行时存在而隐式授予），且插件提供直接授权运行时、
    // 运行时对象带 begin/poll 方法；三者缺一 fail closed。
    if (!providerSupports(pluginId, 'accountAuth', { registry })) {
      throw new AgentError('CAPABILITY_UNAVAILABLE', '存储插件未声明或未实现能力：accountAuth');
    }
    if (registry.hasDirectAuthorization(pluginId) !== true) {
      throw new AgentError('CAPABILITY_UNAVAILABLE', '存储插件未提供直接授权运行时');
    }
    if (!authorization || typeof authorization[spec.method] !== 'function') {
      throw new AgentError('CAPABILITY_UNAVAILABLE', `授权运行时缺少 ${spec.method} 方法`);
    }
    return authorization[spec.method](input, forwarded);
  }
  if (registry.has(pluginId) !== true && registry.hasDirectProvider(pluginId) !== true) {
    throw new AgentError('CAPABILITY_UNAVAILABLE', '存储插件未验签安装，拒绝调度');
  }
  if (!provider || typeof provider !== 'object') {
    throw new AgentError('CAPABILITY_UNAVAILABLE', '调度缺少已打开的插件实例');
  }
  if (!targetIdentityMatches(provider, pluginId)) {
    throw new AgentError('PROVIDER_MISMATCH', '调度目标实例与 pluginId 不一致');
  }
  if (!supportsProviderCapability(provider, spec.capability, spec.method)) {
    throw new AgentError('CAPABILITY_UNAVAILABLE', `存储插件未声明或未实现能力：${spec.capability}`);
  }
  return provider[spec.method](input, forwarded);
}
