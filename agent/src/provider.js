import { LocalFsProvider } from './local-fs.js';
import { AgentError } from './errors.js';
import {
  authorizeCloudDrivePlugin,
  cloudDrivePluginRegistry,
  DIRECT_AUTH_MODE,
} from './plugins/registry.js';
import { createUnixFetch, readPluginLocalConfig } from './plugins/local-http.js';
import { initializeExternalPlugins } from './plugins/external-loader.js';

/** local-fs is the only built-in provider. Other IDs require a signed external plugin. */
export async function openProvider(config, injected = {}) {
  const provider = config?.provider || 'local-fs';
  if (provider === 'local-fs') return LocalFsProvider.open(config.repositoryRoot);
  const registry = injected.pluginRegistry || cloudDrivePluginRegistry;
  if (!injected.pluginRegistry) {
    await initializeExternalPlugins(injected.env?.L2_PLUGIN_DIR || process.env.L2_PLUGIN_DIR);
  }
  const directSelected = config.plugin?.id === provider && config.plugin?.authMode === DIRECT_AUTH_MODE;
  if (registry.has(provider) || (directSelected && registry.hasDirectProvider?.(provider))) {
    const local = directSelected
      ? config.plugin
      : config.plugin?.id === provider
        ? config.plugin
        : readPluginLocalConfig(provider, injected.env || process.env);
    if (local.authMode === DIRECT_AUTH_MODE) {
      const credential = config.credential ?? local.credential ?? injected.credential;
      if (credential === undefined) throw new AgentError('AUTH_REQUIRED', '外部存储插件需要来自保险库的命令凭据');
      return registry.openDirectProvider(provider, {
        ...local.directOptions,
        ...injected.directOptions,
        credential,
        spoolDir: local.spoolDir,
        fetchImpl: injected.fetchImpl || injected.pluginFetchImpl,
        now: injected.now,
      });
    }
    if (!local.enabled) throw new AgentError('PROVIDER_DISABLED', '外部存储插件未在本地显式启用');
    const plugin = registry.create(provider, {
      socketPath: local.socketPath,
      uid: local.uid,
      fetchImpl: injected.pluginFetchImpl || createUnixFetch(local),
      now: injected.now,
    });
    await authorizeCloudDrivePlugin(plugin);
    return plugin;
  }
  throw new AgentError('CAPABILITY_UNAVAILABLE', '该存储类型需要已签名且显式启用的外部插件');
}

export function assertUnattendedWritesAllowed(provider) {
  if (provider?.type === 'plugin') {
    if (provider.status !== 'READY' || provider.capabilities?.runtimeAuthorized !== true
      || provider.capabilities?.unattendedWrite !== true) {
      throw new AgentError('CAPABILITY_UNAVAILABLE', '未验证的外部插件不能用于无人值守调度');
    }
    return true;
  }
  const capabilities = provider?.constructor?.capabilities?.();
  if (capabilities?.requiresHumanConfirmation === true || capabilities?.unattendedWrite === false) {
    throw new AgentError('PROVIDER_REQUIRES_CONFIRMATION', '该存储需要人工逐次确认，不能用于无人值守备份');
  }
  return true;
}

export function assertSchedulableProvider(config) {
  const provider = config?.provider || 'local-fs';
  if (provider !== 'local-fs') {
    throw new AgentError('CAPABILITY_UNAVAILABLE', '开源核心仅内置 local-fs 调度；其他存储需要外部插件专用集成');
  }
  return true;
}

export function describeProvider(provider) {
  if (provider?.type === 'plugin') {
    return {
      provider: provider.id,
      type: 'plugin',
      status: provider.status,
      ...provider.capabilities,
      root: null,
    };
  }
  const capabilities = provider?.constructor?.capabilities?.() || {
    provider: 'local-fs',
    unattendedWrite: true,
    requiresHumanConfirmation: false,
    atomicNoReplace: true,
  };
  return { ...capabilities, root: provider?.displayRoot || provider?.root || null };
}
