import { AgentError, asAgentError } from '../errors.js';
import { writeAgentDiagnostic } from '../diagnostics.js';
import { OPTIONAL_PLUGIN_METHODS, REQUIRED_PLUGIN_METHODS } from './base-plugin.js';
import {
  DIRECT_AUTH_MODE,
  createDirectRuntime,
} from './direct-runtime.js';

export const BUILTIN_PLUGIN_COMPATIBILITY_VERSION = '0.1.0';

// This map is the executable allowlist for the private built-ins. Signed external
// packages are installed through installExternal() only after external-loader.js
// has verified their manager-owned manifest, signature and payload hashes.
export const BUILTIN_PLUGIN_FACTORIES = Object.freeze({});

function validId(id) {
  return typeof id === 'string' && /^[a-z][a-z0-9-]{0,63}$/.test(id)
    && !['__proto__', 'prototype', 'constructor'].includes(id);
}

/** Legacy string metadata keys carried inside signed manifest capabilities. */
const CAPABILITY_METADATA_STRING_KEYS = Object.freeze(['authMode']);

/**
 * 注册表边界：把 legacy 字符串元数据（authMode）与布尔能力声明分开。
 * authMode 保留通用授权模式行为；其余每个键必须是显式布尔值，
 * 未知非布尔元数据一律 INVALID_CONFIG（fail closed），缺失能力不默认
 * 为 true。签名清单因此可以携带 capabilities.authMode 而不被拒绝。
 */
function separateCapabilityMetadata(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new AgentError('INVALID_CONFIG', '插件能力声明必须是普通对象');
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new AgentError('INVALID_CONFIG', '插件能力声明必须是普通对象');
  }
  if (Object.getOwnPropertySymbols(value).length > 0) {
    throw new AgentError('INVALID_CONFIG', '插件能力声明不能包含 Symbol 键');
  }
  const capabilities = {};
  let authMode;
  for (const key of Object.keys(value)) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) {
      throw new AgentError('INVALID_CONFIG', `插件能力声明键 ${key} 不能是访问器`);
    }
    if (['__proto__', 'prototype', 'constructor'].includes(key)) {
      throw new AgentError('INVALID_CONFIG', `插件能力声明包含禁止键: ${key}`);
    }
    if (CAPABILITY_METADATA_STRING_KEYS.includes(key)) {
      if (typeof descriptor.value !== 'string' || !/^[a-z][a-z0-9-]{0,63}$/.test(descriptor.value)) {
        throw new AgentError('INVALID_CONFIG', '插件 authMode 必须是安全的小写标识符');
      }
      authMode = descriptor.value;
      continue;
    }
    if (typeof descriptor.value !== 'boolean') {
      throw new AgentError('INVALID_CONFIG', `插件能力 ${key} 必须是布尔值；authMode 之外的未知元数据一律拒绝`);
    }
    capabilities[key] = descriptor.value;
  }
  return { authMode, capabilities };
}

export function assertPluginContract(plugin, expectedId) {
  if (!plugin || plugin.id !== expectedId || plugin.type !== 'plugin'
    || plugin.status !== 'UNVERIFIED'
    || !plugin.capabilities || typeof plugin.capabilities !== 'object'
    || plugin.capabilities.runtimeAuthorized !== false) {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', `插件 ${expectedId} 未返回冻结标识/能力契约`);
  }
  for (const method of REQUIRED_PLUGIN_METHODS) {
    if (typeof plugin[method] !== 'function') {
      throw new AgentError('PROVIDER_PROTOCOL_ERROR', `插件 ${expectedId} 缺少必需方法 ${method}`);
    }
  }
  for (const method of OPTIONAL_PLUGIN_METHODS) {
    if (plugin[method] !== undefined && typeof plugin[method] !== 'function') {
      throw new AgentError('PROVIDER_PROTOCOL_ERROR', `插件 ${expectedId} 的可选方法 ${method} 无效`);
    }
  }
  return plugin;
}

/** Independent registry instances allow embedders/tests to register local code explicitly. */
export class CloudDrivePluginRegistry {
  constructor({
    factories = BUILTIN_PLUGIN_FACTORIES,
    includeBuiltins = true,
    directModules = {},
    directRuntime,
  } = {}) {
    this.factories = new Map();
    this.registrations = new Map();
    // A null override explicitly disables the previous direct implementation when
    // an external package replaces a built-in with another registration kind.
    this.externalDirectRuntimes = new Map();
    // 有状态 Provider 工厂（createL2Provider）：插件返回自身完整的
    // Provider 实现对象，不经通用 direct 六方法契约包装。
    this.statefulFactories = new Map();
    this.directRuntime = directRuntime || createDirectRuntime({ modules: directModules });
    if (includeBuiltins) {
      for (const [id, factory] of Object.entries(factories)) {
        this.register(id, factory);
        this.registrations.set(id, {
          version: BUILTIN_PLUGIN_COMPATIBILITY_VERSION,
          source: 'builtin',
        });
      }
    }
    for (const id of new Set([
      ...this.directRuntime.directProviderIds(),
      ...this.directRuntime.directAuthorizationProviders(),
    ])) {
      if (!this.registrations.has(id)) {
        this.registrations.set(id, {
          version: includeBuiltins ? BUILTIN_PLUGIN_COMPATIBILITY_VERSION : null,
          source: includeBuiltins ? 'builtin' : 'local',
        });
      }
    }
  }

  register(id, factory, { replace = false } = {}) {
    if (!validId(id)) throw new AgentError('INVALID_CONFIG', '云盘插件注册 ID 无效');
    if (typeof factory !== 'function') {
      throw new AgentError('INVALID_CONFIG', `插件 ${id} 必须注册静态工厂函数，禁止模块路径/远程代码`);
    }
    if (!replace && this.factories.has(id)) throw new AgentError('INVALID_CONFIG', `插件 ${id} 已注册`);
    this.factories.set(id, factory);
    this.registrations.set(id, { version: null, source: 'local' });
    return this;
  }

  /** Return only compatibility metadata, never an executable module or path. */
  externalRegistration(id) {
    if (!validId(id) || !this.registrations.has(id)) return null;
    return { id, ...this.registrations.get(id) };
  }

  assertExternalReplacement(id, replaces) {
    const current = this.externalRegistration(id);
    if (!current) {
      if (replaces) throw new AgentError('INVALID_CONFIG', `外部插件 ${id} 的替换目标未安装`);
      return;
    }
    if (!replaces || replaces.id !== id || replaces.version !== current.version) {
      throw new AgentError(
        'INVALID_CONFIG',
        `外部插件 ${id} 只能通过 replaces.id/replaces.version 显式替换当前兼容版本`,
      );
    }
  }

  /** Publish a whole initialization only after every registration is valid. */
  installExternalBatch(entries) {
    const staged = new CloudDrivePluginRegistry({ includeBuiltins: false, directRuntime: this.directRuntime });
    staged.factories = new Map(this.factories);
    staged.registrations = new Map(this.registrations);
    staged.externalDirectRuntimes = new Map(this.externalDirectRuntimes);
    staged.statefulFactories = new Map(this.statefulFactories);
    for (const { id, ...registration } of entries) staged.installExternal(id, registration);
    // All validation and runtime construction above is synchronous. Readers only
    // observe the completed batch, including replacements of built-in providers.
    this.factories = staged.factories;
    this.registrations = staged.registrations;
    this.externalDirectRuntimes = staged.externalDirectRuntimes;
    this.statefulFactories = staged.statefulFactories;
    return this;
  }

  /**
   * Hot reload: replace the complete external registration set in one atomic
   * step. Everything that is not an external registration (built-ins and any
   * locally registered factories) is preserved; previously installed external
   * plugins that are no longer present are removed. Existing Provider
   * instances are untouched — the registry only stores factories, so in-flight
   * operations keep running on the instances their callers already hold.
   */
  replaceAllExternal(entries) {
    const staged = new CloudDrivePluginRegistry({ includeBuiltins: false, directRuntime: this.directRuntime });
    staged.factories = new Map([...this.factories]
      .filter(([id]) => this.registrations.get(id)?.source !== 'external'));
    staged.registrations = new Map([...this.registrations]
      .filter(([, registration]) => registration.source !== 'external'));
    staged.externalDirectRuntimes = new Map();
    staged.statefulFactories = new Map([...this.statefulFactories]
      .filter(([id]) => this.registrations.get(id)?.source !== 'external'));
    for (const { id, ...registration } of entries) staged.installExternal(id, registration, { relaxReplacement: true });
    this.factories = staged.factories;
    this.registrations = staged.registrations;
    this.externalDirectRuntimes = staged.externalDirectRuntimes;
    this.statefulFactories = staged.statefulFactories;
    return this;
  }

  /** Install one already verified external registration. */
  installExternal(id, {
    version, factory, directModule, statefulFactory, replaces = null, capabilities = null,
  }, { relaxReplacement = false } = {}) {
    if (!validId(id) || typeof version !== 'string' || !version) {
      throw new AgentError('INVALID_CONFIG', '外部插件 ID/版本无效');
    }
    if (!relaxReplacement) this.assertExternalReplacement(id, replaces);
    // 三种实现形态：本地 app 工厂 / direct 模块 / 有状态 Provider 工厂。
    // directModule 与 statefulFactory 允许并存：授权入口 + 有状态 Provider。
    // factory 与其余形态互斥。
    const hasFactory = factory !== undefined && factory !== null;
    const hasDirect = directModule != null;
    const hasStateful = statefulFactory !== undefined && statefulFactory !== null;
    if (!hasFactory && !hasDirect && !hasStateful) {
      throw new AgentError('INVALID_CONFIG', `外部插件 ${id} 没有可注册的实现`);
    }
    if (hasFactory && (hasDirect || hasStateful)) {
      throw new AgentError('INVALID_CONFIG', `外部插件 ${id} 的本地工厂不能与其他实现形态并存`);
    }
    if (hasFactory && typeof factory !== 'function') {
      throw new AgentError('INVALID_CONFIG', `外部插件 ${id} 工厂无效`);
    }
    if (hasStateful && typeof statefulFactory !== 'function') {
      throw new AgentError('INVALID_CONFIG', `外部插件 ${id} 的 createL2Provider 必须是函数`);
    }
    // legacy authMode 字符串元数据与布尔能力在此分离；布尔面进入
    // registrations.capabilities，authMode 作为通用元数据单独保留。
    const { authMode, capabilities: booleanCapabilities } = separateCapabilityMetadata(capabilities ?? {});
    const directRuntime = directModule
      ? createDirectRuntime({ modules: { [id]: directModule } })
      : null;
    if (factory) this.factories.set(id, factory);
    else this.factories.delete(id);
    this.externalDirectRuntimes.set(id, directRuntime);
    // 有状态 Provider 工厂：插件可无损复用自身完整的 Provider 实现
    //（认证、备份发布生命周期、批次定位与恢复等运营语义原样保留），
    // 不再被通用 DirectProviderContract 六方法包装降级。
    if (statefulFactory) this.statefulFactories.set(id, statefulFactory);
    else this.statefulFactories.delete(id);
    this.registrations.set(id, {
      version,
      source: 'external',
      capabilities: booleanCapabilities,
      ...(authMode !== undefined ? { authMode } : {}),
    });
    return this;
  }

  has(id) {
    return validId(id) && (this.factories.has(id) || this.statefulFactories.has(id));
  }

  ids() {
    const externalIds = [...this.externalDirectRuntimes]
      .filter(([, runtime]) => runtime !== null)
      .map(([id]) => id);
    const statefulIds = [...this.statefulFactories.keys()];
    return [...new Set([...this.factories.keys(), ...externalIds, ...statefulIds])].sort();
  }

  factory(id) {
    if (!this.has(id)) throw new AgentError('INVALID_CONFIG', `未知云盘插件: ${id}`);
    return this.factories.get(id) ?? this.statefulFactories.get(id);
  }

  create(id, { socketPath, fetchImpl, uid, now } = {}) {
    const factory = this.factory(id);
    const plugin = factory({ socketPath, fetchImpl, uid, now });
    return assertPluginContract(plugin, id);
  }

  #directRuntime(id) {
    return this.externalDirectRuntimes.has(id)
      ? this.externalDirectRuntimes.get(id)
      : this.directRuntime;
  }

  hasDirectAuthorization(id) {
    return this.#directRuntime(id)?.hasDirectAuthorization(id) === true;
  }

  hasDirectProvider(id) {
    // 有状态 Provider 工厂即提供完整文件操作；direct 模块按运行时探测。
    if (validId(id) && this.statefulFactories.has(id)) return true;
    return this.#directRuntime(id)?.hasDirectProvider(id) === true;
  }

  /** 完整备份任务只能使用保留任务生命周期的 stateful Provider。 */
  hasStatefulProvider(id) {
    return validId(id) && this.statefulFactories.has(id);
  }

  directAuthorizationProviders() {
    const ids = new Set(this.directRuntime.directAuthorizationProviders());
    for (const [id, runtime] of this.externalDirectRuntimes) {
      if (runtime?.hasDirectAuthorization(id)) ids.add(id);
      else ids.delete(id);
    }
    return [...ids].sort();
  }

  directProviderIds() {
    const ids = new Set(this.directRuntime.directProviderIds());
    for (const [id, runtime] of this.externalDirectRuntimes) {
      if (runtime?.hasDirectProvider(id)) ids.add(id);
      else ids.delete(id);
    }
    for (const id of this.statefulFactories.keys()) ids.add(id);
    return [...ids].sort();
  }

  createDirectAuthorization(id, options = {}) {
    const runtime = this.#directRuntime(id);
    if (!runtime) throw new AgentError('CAPABILITY_UNAVAILABLE', `云盘插件 ${id} 未提供直接授权`);
    return runtime.createDirectAuthorization(id, options);
  }

  /**
   * Open a direct provider for `id`. A stateful factory (createL2Provider)
   * wins: its result is returned as-is after contract validation — the plugin
   * keeps its complete Provider lifecycle and operation semantics (auth,
   * backup publish lifecycle, batch naming, browse/recovery/download) and
   * is never degraded into the six-method DirectProviderContract.
   */
  async openDirectProvider(id, options = {}) {
    const statefulFactory = this.statefulFactories.get(id);
    if (typeof statefulFactory === 'function') {
      try {
        const provider = await statefulFactory(options);
        const stateful = assertStatefulProviderContract(provider, id);
        // 有状态直连插件与旧式插件一样，打开时必须用真实凭据完成
        // accountStatus → READY 校验，并把结果写回 status/runtimeAuthorized。
        // 否则工作区即使插件与凭据都正常，也会停在“尚未通过 READY 验证”。
        await authorizeCloudDrivePlugin(stateful);
        return stateful;
      } catch (error) {
        // 插件包拥有自己的 errors.js 副本，跨模块 instanceof 不可靠。使用
        // asAgentError 保留错误码/文本，并落盘真实 cause；不得统一吞成“打开失败”。
        await writeAgentDiagnostic({ spoolDir: options.spoolDir, scope: `open:${id}`, error });
        throw asAgentError(error, 'PROVIDER_PROTOCOL_ERROR');
      }
    }
    const runtime = this.#directRuntime(id);
    if (!runtime) throw new AgentError('CAPABILITY_UNAVAILABLE', `云盘插件 ${id} 未提供直接文件操作`);
    return runtime.openDirectProvider(id, options);
  }
}

/**
 * Contract for createL2Provider results: the adapter must return an object
 * whose `id` matches, with a usable `type`/`capabilities` surface and the
 * account lifecycle methods the Agent's cloud command paths rely on. Full
 * domain methods (authenticate, draft/publish, ZIP naming, download) are NOT
 * wrapped or re-validated here — the adapter returns the original Provider.
 */
function assertStatefulProviderContract(provider, expectedId) {
  if (!provider || typeof provider !== 'object') {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', `插件 ${expectedId} 的 createL2Provider 未返回 Provider 对象`);
  }
  if (provider.id !== expectedId) {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', `插件 ${expectedId} 的 createL2Provider 返回 id=${provider.id} 不匹配`);
  }
  if (typeof provider.type !== 'string' || !provider.type) {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', `插件 ${expectedId} 的 Provider 缺少 type`);
  }
  if (!provider.capabilities || typeof provider.capabilities !== 'object') {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', `插件 ${expectedId} 的 Provider 缺少 capabilities`);
  }
  for (const method of ['accountStatus', 'useAccount']) {
    if (typeof provider[method] !== 'function') {
      throw new AgentError('PROVIDER_PROTOCOL_ERROR', `插件 ${expectedId} 的 Provider 缺少 ${method}`);
    }
  }
  return provider;
}

export async function authorizeCloudDrivePlugin(plugin) {
  const account = await plugin.accountStatus();
  if (!account || typeof account.authorized !== 'boolean'
    || !['READY', 'AUTH_REQUIRED', 'UNVERIFIED'].includes(account.status)) {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', `插件 ${plugin.id} 的 accountStatus 返回契约无效`);
  }
  const authorized = account.authorized && account.status === 'READY';
  plugin.status = authorized ? 'READY' : account.status;
  plugin.capabilities = { ...plugin.capabilities, runtimeAuthorized: authorized };
  if (!authorized) throw new AgentError('AUTH_REQUIRED', `云盘插件 ${plugin.id} 账号尚未完成有效授权`);
  return account;
}

export const cloudDrivePluginRegistry = new CloudDrivePluginRegistry();

export function createCloudDrivePlugin(id, options = {}) {
  return cloudDrivePluginRegistry.create(id, options);
}

export function isCloudDrivePluginId(id) {
  return cloudDrivePluginRegistry.ids().includes(id);
}

export function listCloudDrivePluginIds() {
  return cloudDrivePluginRegistry.ids();
}

export function hasDirectAuthorization(id) {
  return cloudDrivePluginRegistry.hasDirectAuthorization(id);
}

export function hasDirectProvider(id) {
  return cloudDrivePluginRegistry.hasDirectProvider(id);
}

export function directAuthorizationProviders() {
  return cloudDrivePluginRegistry.directAuthorizationProviders();
}

export function directProviderIds() {
  return cloudDrivePluginRegistry.directProviderIds();
}

export function createDirectAuthorization(id, options = {}) {
  return cloudDrivePluginRegistry.createDirectAuthorization(id, options);
}

export async function openDirectProvider(id, options = {}) {
  return cloudDrivePluginRegistry.openDirectProvider(id, options);
}

export { DIRECT_AUTH_MODE };
