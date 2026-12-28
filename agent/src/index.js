#!/usr/bin/env node
import path from 'node:path';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { BackupAgent } from './agent.js';
import { loadAgentConfig } from './config.js';
import { AgentError, publicError } from './errors.js';
import { StateStore } from './state.js';
import { ControlClient } from './control-client.js';
import { syncAgentPlugins } from './plugins/plugin-sync.js';
import { initializeExternalPlugins, reloadExternalPlugins } from './plugins/external-loader.js';
import { CloudDrivePluginRegistry, listCloudDrivePluginIds } from './plugins/registry.js';

export { initializeExternalPlugins, readExternalProviderDefinitions } from './plugins/external-loader.js';

export { directBackup, directRestore, verifyVersion } from './backup.js';
export { BackupAgent } from './agent.js';
export { StateStore } from './state.js';
export { LocalFsProvider } from './local-fs.js';
export { openProvider, assertUnattendedWritesAllowed, assertSchedulableProvider, describeProvider } from './provider.js';
export {
  DISPATCHER_OPERATIONS,
  PROVIDER_CAPABILITIES,
  dispatchProviderOperation,
  providerSupports,
  requireProviderCapability,
  supportsProviderCapability,
} from './provider-capabilities.js';
export { sealObject, readSealedObject } from './object-codec.js';
export { loadAgentConfig } from './config.js';

const SAFE_PROVIDER_ID = /^[a-z][a-z0-9-]{0,63}$/;

/**
 * AGENT_PROVIDER 指向尚未安装的外部插件时，loadAgentConfig 在心跳发生前就
 * 失败，pluginSync 声明永远无法送达，形成启动闭环。本函数只针对这一种
 * 失败做引导：先用一次性探测注册表重跑完整配置校验，确认除 Provider 外
 * 其余配置（路径、根目录、主密钥、注册令牌格式）全部合法——无效配置不
 * 允许消耗一次性注册令牌；再用既有注册协议（prepareEnrollment 防重放
 * nonce + enroll + saveIdentity）取得或复用节点身份，以合法 Provider 状态
 * （声明 id + 待授权）心跳换取 pluginSync 声明，安装并热重载插件后重试
 * 配置。任何一步失败都原样抛出原始错误——绝不把 Provider 悄悄降级为
 * local-fs，也绝不绕过 config.js 的既有校验。
 */
async function recoverConfigWithDeclaredPlugins(originalError) {
  const log = (message) => console.error(JSON.stringify({ level: 'error', code: 'PLUGIN_BOOTSTRAP_FAILED', message }));
  const env = process.env;
  const provider = (env.AGENT_PROVIDER || '').trim();
  const pluginDir = env.L2_PLUGIN_DIR || '';
  // 只有“配置的 Provider 确实不在当前可用集合”才可能通过声明安装补救；
  // 其它 INVALID_CONFIG 原因在这里不可修复，直接原样失败。
  if (originalError?.code !== 'INVALID_CONFIG'
    || !provider || provider === 'local-fs'
    || !SAFE_PROVIDER_ID.test(provider)
    || listCloudDrivePluginIds().includes(provider)
    || !pluginDir || !path.isAbsolute(pluginDir)) {
    throw originalError;
  }
  // 探测注册表只用于让 provider 白名单检查通过，从而重用 loadAgentConfig
  // 对其余全部字段的权威校验；探测工厂永远不会被实例化。
  const probeRegistry = new CloudDrivePluginRegistry({ includeBuiltins: false });
  probeRegistry.register(provider, () => {
    throw new AgentError('INTERNAL_ERROR', '探测注册表工厂不得被实例化');
  });
  let probe;
  try {
    probe = loadAgentConfig(env, { pluginRegistry: probeRegistry });
  } catch (error) {
    // 其余配置存在真实错误：按真实原因失败，且未消耗任何注册令牌。
    log(`Provider 引导前的基础配置校验未通过：${publicError(error).message}`);
    throw error;
  }
  const { nodeId, controlUrl, controlSocket, stateDir, agentVersion, enrollmentToken } = probe;
  const state = new StateStore(stateDir);
  await state.init();
  let identity = state.getIdentity();
  // 持久身份只在节点 ID 完全一致时才复用；其它节点的身份与令牌一律不碰。
  if (identity && identity.nodeId !== nodeId) identity = null;
  if (!identity?.agentToken) {
    if (!enrollmentToken) {
      log('节点尚无匹配的持久身份且缺少一次性注册令牌，无法获取插件声明');
      throw originalError;
    }
    // 复用主循环的注册协议：nonce 先持久化，注册响应丢失后重试（包括进程
    // 重启后的再次引导）按服务端协议复用同一 nonce，不重新生成。
    const enrollmentNonce = await state.prepareEnrollment({
      nodeId,
      controlUrl: new URL(controlUrl).origin,
      tokenHash: createHash('sha256').update(enrollmentToken).digest('hex'),
    });
    const enrolling = new ControlClient({
      baseUrl: controlUrl,
      getToken: () => state.getIdentity()?.agentToken,
      socketPath: controlSocket || '',
    });
    let enrollment;
    try {
      enrollment = await enrolling.enroll({ nodeId, enrollmentToken, enrollmentNonce });
    } catch (error) {
      log(`节点注册未完成：${publicError(error).message}`);
      throw originalError;
    }
    if (!enrollment?.agentToken || enrollment.node?.id !== nodeId) {
      log('注册响应节点或持久凭据无效');
      throw originalError;
    }
    await state.saveIdentity({
      nodeId,
      agentToken: enrollment.agentToken,
      protocolVersion: enrollment.selectedProtocolVersion || '1.0',
      configVersion: enrollment.configVersion || 0,
      node: { id: enrollment.node.id, name: enrollment.node.name || '' },
      enrolledAt: new Date().toISOString(),
    });
  }
  const getToken = () => state.getIdentity()?.agentToken;
  const control = new ControlClient({ baseUrl: controlUrl, getToken, socketPath: controlSocket || '' });
  let declaration = null;
  try {
    const heartbeat = await control.heartbeat({
      nodeId,
      protocolVersion: '1.0',
      agentVersion,
      // 插件尚未安装，无法报告真实授权状态；按契约上报合法的待授权状态，
      // 主循环接管后下一次心跳即恢复真实 Provider 状态。
      provider: { type: provider, status: '待授权' },
    });
    declaration = heartbeat?.pluginSync ?? null;
  } catch (error) {
    log(`引导心跳未取得插件声明：${publicError(error).message}`);
    throw originalError;
  }
  if (!declaration) {
    log('控制面未返回插件声明，无法安装缺失的 Provider 插件');
    throw originalError;
  }
  const result = await syncAgentPlugins({
    pluginDir,
    nodeId,
    controlUrl,
    getToken,
    declaration,
    // 声明 core 兼容范围的插件依赖真实核心版本；缺省会 fail closed。
    coreVersion: agentVersion,
  });
  if (result?.ok !== true) {
    const failure = (Array.isArray(result?.results) ? result.results : [])
      .find((item) => item?.action === '失败' || item?.action === '离线保留');
    log(`声明插件安装未完成：${failure?.message || result?.message || failure?.code || result?.code || '未知原因'}`);
    throw originalError;
  }
  // initializeExternalPlugins 对同一根目录有进程级缓存，安装成功后必须
  // 热重载重新发现，loadAgentConfig 才能看到新 Provider。
  await reloadExternalPlugins(pluginDir);
  return loadAgentConfig();
}

async function main() {
  await initializeExternalPlugins(process.env.L2_PLUGIN_DIR);
  let config;
  try {
    config = loadAgentConfig();
  } catch (error) {
    config = await recoverConfigWithDeclaredPlugins(error);
  }
  const agent = new BackupAgent({ config });
  await agent.init();
  if (process.argv.includes('--once')) {
    await agent.state.acquireLock();
    try {
      const result = await agent.runOnce();
      process.stdout.write(`${JSON.stringify({ status: 'OK', ...result })}\n`);
    } finally {
      agent.stopDiscovery();
      await agent.drainDiscovery().catch(() => {});
      await agent.state.releaseLock();
    }
    return;
  }
  const controller = new AbortController();
  const stop = () => {
    agent.stop();
    controller.abort();
  };
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  try {
    await agent.start({ signal: controller.signal });
  } catch (error) {
    if (error?.code !== 'ABORTED') throw error;
  }
}

const invokedPath = process.argv[1] ? pathToFileURL(process.argv[1]).href : '';
if (import.meta.url === invokedPath) {
  main().catch((error) => {
    const safe = publicError(error);
    console.error(JSON.stringify({ status: 'ERROR', error: safe }));
    process.exitCode = 1;
  });
}
