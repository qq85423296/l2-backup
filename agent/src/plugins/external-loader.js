import path from 'node:path';
import { lstat, readdir, readFile, realpath } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { AgentError } from '../errors.js';
import { verifyInstalledPlugin } from '../../../server/src/services/plugin-packages.js';
import { cloudDrivePluginRegistry } from './registry.js';

const MAX_JSON_BYTES = 4 * 1024 * 1024;
const MAX_PLUGINS = 256;
const globalInitializations = new Map();

function validId(id) {
  return typeof id === 'string' && /^[a-z][a-z0-9-]{0,63}$/.test(id)
    && !['__proto__', 'prototype', 'constructor'].includes(id);
}

function plainObject(value) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
}

function absoluteRoot(pluginDir) {
  if (typeof pluginDir !== 'string' || !path.isAbsolute(pluginDir)
    || pluginDir.length > 4096 || /[\0\r\n]/.test(pluginDir)) {
    throw new AgentError('UNSAFE_PATH', 'L2_PLUGIN_DIR 必须是安全的绝对路径');
  }
  return path.resolve(pluginDir);
}

function contained(root, candidate) {
  return path.isAbsolute(candidate) && path.resolve(candidate) !== path.resolve(root)
    && !path.relative(path.resolve(root), path.resolve(candidate)).startsWith(`..${path.sep}`)
    && path.relative(path.resolve(root), path.resolve(candidate)) !== '..'
    && !path.isAbsolute(path.relative(path.resolve(root), path.resolve(candidate)));
}

async function regularFile(filePath) {
  const stat = await lstat(filePath);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > MAX_JSON_BYTES) {
    throw new AgentError('UNSAFE_PATH', '插件元数据必须是有界普通文件且不得为符号链接');
  }
  return stat;
}

async function readJson(filePath, label) {
  await regularFile(filePath);
  let value;
  try { value = JSON.parse(await readFile(filePath, 'utf8')); } catch (error) {
    throw new AgentError('INVALID_CONFIG', `${label} 不是有效 JSON`, { cause: error });
  }
  if (!plainObject(value)) throw new AgentError('INVALID_CONFIG', `${label} 必须是 JSON 对象`);
  return value;
}

async function currentPointer(root, id) {
  const pointer = path.join(root, id, 'current.json');
  let current;
  try {
    current = await readJson(pointer, `插件 ${id} current.json`);
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
  if (current.enabled !== true && current.enabled !== false) {
    throw new AgentError('INVALID_CONFIG', `插件 ${id} current.enabled 必须是布尔值`);
  }
  if (current.runtimeEnabled !== undefined && current.runtimeEnabled !== null
    && typeof current.runtimeEnabled !== 'boolean') {
    throw new AgentError('INVALID_CONFIG', `插件 ${id} current.runtimeEnabled 必须是布尔值`);
  }
  if (current.id !== undefined && current.id !== id) {
    throw new AgentError('INVALID_CONFIG', `插件 ${id} current.id 不匹配`);
  }
  // 管理停用（enabled=false 且未失效既有账号）时运行加载仍可用；
  // 只有 invalidateExisting 置 runtimeEnabled=false 才从运行注册表移除。
  const runtimeEnabled = current.runtimeEnabled ?? current.enabled;
  return { enabled: current.enabled, runtimeEnabled, runtimeLoadable: runtimeEnabled };
}

async function trustedKeys(root, explicit) {
  // 显式传入的受信公钥优先；未传时回退 env 与中心固定信任文件。
  if (explicit !== undefined && explicit !== null) {
    return Array.isArray(explicit) ? explicit : explicit;
  }
  if (process.env.PLUGIN_TRUSTED_PUBLIC_KEYS) {
    try { return JSON.parse(process.env.PLUGIN_TRUSTED_PUBLIC_KEYS); } catch (error) {
      throw new AgentError('INVALID_CONFIG', 'PLUGIN_TRUSTED_PUBLIC_KEYS JSON 无效', { cause: error });
    }
  }
  // This fixed control-plane location is derived from the internal plugin root;
  // neither current.json nor provider.json can select a trust store.
  const keyFile = path.resolve(root, '..', 'control', 'plugin-trusted-public-keys.json');
  try {
    await regularFile(keyFile);
    const text = await readFile(keyFile, 'utf8');
    return JSON.parse(text);
  } catch (error) {
    if (error?.code === 'ENOENT') return [];
    throw new AgentError('PLUGIN_SIGNATURE_REQUIRED', '缺少已安装插件签名信任公钥', { cause: error });
  }
}

function replacement(definition) {
  const value = definition.replaces;
  if (value === undefined || value === null) return null;
  if (!plainObject(value) || !validId(value.id)
    || typeof value.version !== 'string' || !/^[0-9A-Za-z][0-9A-Za-z.+-]{0,127}$/.test(value.version)) {
    throw new AgentError('INVALID_CONFIG', '外部插件 replaces 必须包含安全 id 和精确兼容 version');
  }
  return { id: value.id, version: value.version };
}

function compatibilityOf(manifest) {
  const value = manifest?.compatibility;
  if (value === undefined || value === null) return null;
  if (!plainObject(value)) throw new AgentError('INVALID_CONFIG', `插件 manifest.compatibility 必须是对象`);
  return Object.freeze({ ...value });
}

function providerDefinition(installed) {
  return (async () => {
    const providerPath = path.join(installed.root, 'server', 'provider.json');
    const definition = await readJson(providerPath, `插件 ${installed.id} provider.json`);
    if (definition.id !== installed.id || (definition.driver !== undefined && definition.driver !== installed.id)
      || (definition.version !== undefined && definition.version !== installed.version)) {
      throw new AgentError('INVALID_CONFIG', `插件 ${installed.id} provider.json 身份/版本不匹配`);
    }
    const name = definition.name ?? installed.manifest.name;
    if (typeof name !== 'string' || !name.trim() || name.length > 255
      || (definition.description !== undefined && (typeof definition.description !== 'string'
        || definition.description.length > 4096))
      || (definition.authSchema !== undefined && !plainObject(definition.authSchema))
      || (definition.capabilities !== undefined && !plainObject(definition.capabilities))) {
      throw new AgentError('INVALID_CONFIG', `插件 ${installed.id} provider.json 定义无效`);
    }
    return Object.freeze({
      ...definition,
      id: installed.id,
      driver: installed.id,
      name,
      description: definition.description || '',
      version: installed.version,
      apiVersion: installed.manifest.apiVersion,
      compatibility: compatibilityOf(installed.manifest),
      replaces: replacement(definition),
    });
  })();
}

async function discover(pluginDir, { trustedPublicKeys } = {}) {
  const root = absoluteRoot(pluginDir);
  let rootStat;
  try { rootStat = await lstat(root); } catch (error) {
    if (error?.code === 'ENOENT') return [];
    throw error;
  }
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) {
    throw new AgentError('UNSAFE_PATH', 'L2_PLUGIN_DIR 必须是非符号链接目录');
  }
  const canonicalRoot = await realpath(root);
  const entries = await readdir(canonicalRoot, { withFileTypes: true });
  if (entries.length > MAX_PLUGINS) throw new AgentError('LIMIT_EXCEEDED', '外部插件数量超过上限');
  const ids = entries.map(entry => entry.name).sort();
  let keys;
  const output = [];
  for (const id of ids) {
    if (!validId(id)) throw new AgentError('INVALID_CONFIG', '外部插件目录 ID 无效');
    const entry = entries.find(item => item.name === id);
    if (!entry.isDirectory() || entry.isSymbolicLink()) {
      throw new AgentError('UNSAFE_PATH', `插件 ${id} 必须是非符号链接目录`);
    }
    const pointer = await currentPointer(canonicalRoot, id);
    if (!pointer) continue;
    // forRuntime: 管理停用但运行可加载（runtimeLoadable=true）的包仍需完整
    // 验签，供既有账号的在途操作重启后继续使用。
    keys ??= await trustedKeys(canonicalRoot, trustedPublicKeys);
    const installed = await verifyInstalledPlugin({ pluginsRoot: canonicalRoot, trustedPublicKeys: keys, id, forRuntime: true });
    if (!installed) continue;
    const expectedRoot = path.resolve(canonicalRoot, id, installed.version);
    if (installed.id !== id || installed.manifest?.apiVersion !== 1
      || installed.manifest.id !== id || installed.manifest.version !== installed.version
      || path.resolve(installed.root) !== expectedRoot
      || !contained(expectedRoot, installed.entryPath)) {
      throw new AgentError('UNSAFE_PATH', `插件 ${id} 的安装边界或 API 版本无效`);
    }
    const [realVersionRoot, realEntry] = await Promise.all([
      realpath(expectedRoot), realpath(installed.entryPath),
    ]);
    if (realVersionRoot !== expectedRoot || realEntry !== path.resolve(installed.entryPath)
      || !contained(realVersionRoot, realEntry)) {
      throw new AgentError('UNSAFE_PATH', `插件 ${id} entry 不得通过符号链接或点段逃逸`);
    }
    await regularFile(realEntry);
    output.push({
      installed: { ...installed, root: realVersionRoot, entryPath: realEntry },
      definition: await providerDefinition(installed),
      pointer,
    });
  }
  return output;
}

/** Read-only server contract: verifies signed payloads but never imports plugin code. */
export async function readExternalProviderDefinitions(pluginDir, { trustedPublicKeys } = {}) {
  return (await discover(pluginDir, { trustedPublicKeys })).map(({ definition, pointer }) => ({
    ...definition,
    enabled: pointer.enabled,
    runtimeEnabled: pointer.runtimeEnabled,
  }));
}

function assertModuleDefinition(module, definition) {
  const exported = module.providerDefinition ?? module.provider;
  if (exported === undefined) return;
  if (!plainObject(exported) || exported.id !== definition.id
    || (exported.version !== undefined && exported.version !== definition.version)
    || (exported.authMode !== undefined && exported.authMode !== definition.authMode)) {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', `插件 ${definition.id} 的模块 Provider 定义不匹配`);
  }
}

async function prepareModule(registry, pending, installed, definition, { assertReplacement = true, replaces } = {}) {
  const effectiveReplaces = replaces ?? definition.replaces;
  if (assertReplacement) {
    // 内建插件被外部包替换必须精确声明 replaces 版本；外部→外部刷新
    // （升级、停用后重启用）不强制，兼容性由 manager 导入流程校验。
    const current = registry.externalRegistration(installed.id);
    if (current?.source === 'builtin') {
      registry.assertExternalReplacement(installed.id, effectiveReplaces);
    }
  }
  // This is the only executable dynamic import in Agent. Every installed file
  // hash and the manifest signature were verified before reaching this line.
  const module = await import(pathToFileURL(installed.entryPath).href);
  assertModuleDefinition(module, definition);
  const hasRegister = typeof module.registerL2Plugin === 'function';
  // hasDirect 仅看 createDirectProvider：createDirectAuth 是授权入口，
  // 允许与 createL2Provider 并存（授权走 directModule，Provider 走有状态工厂）。
  const hasDirect = typeof module.createDirectProvider === 'function';
  const hasStateful = typeof module.createL2Provider === 'function';
  const implementationKinds = [hasRegister, hasDirect, hasStateful].filter(Boolean).length;
  if (implementationKinds !== 1) {
    throw new AgentError('PROVIDER_PROTOCOL_ERROR', `插件 ${installed.id} 必须且只能提供一种注册方式（registerL2Plugin / createDirectProvider / createL2Provider）`);
  }
  let factory;
  let directModule = null;
  let statefulFactory = null;
  if (hasDirect) {
    if (definition.authMode !== undefined && definition.authMode !== 'official-direct') {
      throw new AgentError('INVALID_CONFIG', `直接插件 ${installed.id} authMode 必须为 official-direct`);
    }
    directModule = module;
  } else if (hasStateful) {
    // 有状态 Provider 工厂：插件返回自身完整的 Provider 实现（认证、备份
    // 发布生命周期、批次定位与恢复等运营语义原样保留），加载路径仍走
    // 全量验签与原子替换，不做任何方法包装。同模块可伴随 createDirectAuth，
    // 授权继续经 directModule 走 createDirectAuthorization。
    if (definition.authMode !== undefined && definition.authMode !== 'official-direct') {
      throw new AgentError('INVALID_CONFIG', `有状态插件 ${installed.id} authMode 必须为 official-direct`);
    }
    if (typeof module.createDirectAuth === 'function') directModule = module;
    statefulFactory = async (options = {}) => module.createL2Provider(options);
  } else {
    if (definition.authMode !== undefined && definition.authMode !== 'local-app') {
      throw new AgentError('INVALID_CONFIG', `本地插件 ${installed.id} authMode 必须为 local-app`);
    }
    const facade = Object.freeze({
      register(id, candidate, options = {}) {
        if (id !== installed.id || typeof candidate !== 'function' || factory
          || Object.keys(options).some(key => key !== 'replace') || options.replace) {
          throw new AgentError('INVALID_CONFIG', `插件 ${installed.id} 的注册请求无效`);
        }
        factory = candidate;
        return facade;
      },
      has: id => pending.has(id) ? typeof pending.get(id).factory === 'function' : registry.has(id),
      ids: () => [...new Set([...registry.ids(), ...pending.keys()])].sort(),
    });
    await module.registerL2Plugin(facade);
    if (!factory) throw new AgentError('PROVIDER_PROTOCOL_ERROR', `插件 ${installed.id} 未注册工厂`);
  }
  pending.set(installed.id, {
    id: installed.id,
    version: installed.version,
    factory,
    directModule,
    statefulFactory,
    replaces: effectiveReplaces,
    // 中性能力声明只来自已验签包的 provider.json；缺省即全 false。
    capabilities: definition.capabilities && typeof definition.capabilities === 'object'
      ? definition.capabilities : {},
  });
  return Object.freeze({ id: installed.id, version: installed.version, kind: hasDirect ? 'direct' : hasStateful ? 'stateful' : 'local-app' });
}

/**
 * 统一的发现→校验→原子发布管线。initialize 与 reload 共用同一语义：
 * 只准备 runtimeLoadable=true 的模块，经 replaceAllExternal 一次性替换
 * 外部注册集；失败保留旧注册集。返回每个插件的元数据。
 */
async function publishDiscovered(registry, root, { trustedPublicKeys } = {}) {
  const discovered = await discover(root, { trustedPublicKeys });
  const loaded = [];
  const pending = new Map();
  for (const item of discovered) {
    const compatibility = item.definition.compatibility;
    if (!item.pointer.runtimeLoadable) {
      // 停用（invalidateExisting）插件：返回元数据供管理界面，不 import 代码。
      loaded.push(Object.freeze({
        id: item.installed.id,
        version: item.installed.version,
        kind: null,
        enabled: item.pointer.enabled,
        runtimeEnabled: false,
        compatibility,
      }));
      continue;
    }
    const record = await prepareModule(registry, pending, item.installed, item.definition);
    loaded.push(Object.freeze({
      ...record,
      enabled: item.pointer.enabled,
      runtimeEnabled: true,
      compatibility,
    }));
  }
  registry.replaceAllExternal(pending.values());
  return loaded;
}

// 每个 registry 一条串行链：并发调用不会交错发布半套注册。
const reloadChains = new WeakMap();

function enqueuePublish(registry, root, { trustedPublicKeys } = {}) {
  const previous = reloadChains.get(registry) ?? Promise.resolve();
  const execution = previous.then(() => publishDiscovered(registry, root, { trustedPublicKeys }));
  reloadChains.set(registry, execution.catch(() => {}));
  return execution;
}

/** Initialize the process registry from the internal installed-plugin directory. */
export async function initializeExternalPlugins(pluginDir, { registry = cloudDrivePluginRegistry, trustedPublicKeys } = {}) {
  if (pluginDir === undefined || pluginDir === null || pluginDir === '') return [];
  const root = absoluteRoot(pluginDir);
  if (registry !== cloudDrivePluginRegistry) {
    // 独立 registry 实例直接发布，与全局实例的重启/重载语义一致。
    return enqueuePublish(registry, root, { trustedPublicKeys });
  }
  // 全局实例按 root 缓存一次成功初始化；重复调用返回同一 Promise。
  if (!globalInitializations.has(root)) {
    const initialization = enqueuePublish(registry, root, { trustedPublicKeys }).catch(error => {
      globalInitializations.delete(root);
      throw error;
    });
    globalInitializations.set(root, initialization);
  }
  return globalInitializations.get(root);
}

/**
 * 运行中热重载外部插件：重新发现、验签并校验全部插件后，一次性原子替换
 * 外部注册集。内建 local-fs 与其他内建/本地注册不受影响；runtimeEnabled=false
 * 的插件从注册表移除；已存在的 Provider 实例不被销毁，在途操作自然完成。
 * 与 initializeExternalPlugins 的进程重启语义严格等价。
 * 返回每个插件的 { id, version, kind, enabled, runtimeEnabled, compatibility }。
 */
export async function reloadExternalPlugins(pluginDir, { registry = cloudDrivePluginRegistry, trustedPublicKeys } = {}) {
  if (pluginDir === undefined || pluginDir === null || pluginDir === '') return [];
  const root = absoluteRoot(pluginDir);
  return enqueuePublish(registry, root, { trustedPublicKeys });
}
