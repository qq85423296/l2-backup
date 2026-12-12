import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { ApiError } from '../lib/errors.js'
import { openDirectProvider } from '../../../agent/src/plugins/registry.js'
import { readDirectPluginOptions } from '../../../agent/src/config.js'
import { supportsProviderCapability } from '../../../agent/src/provider-capabilities.js'
import { credentialForAccount } from './storage-vault.js'
import { accountConfig } from './storage-common.js'

function accountSpoolDir(config, account) {
  if (typeof config?.dbPath !== 'string' || !config.dbPath) throw new ApiError(500, 'DIRECT_BROWSE_CONFIG_REQUIRED', '目录直读缺少控制面数据目录配置')
  const safeId = String(account.id).replace(/[^A-Za-z0-9_-]/g, '_')
  return path.resolve(path.dirname(config.dbPath), 'direct-spool', account.provider, safeId)
}

/** 云盘目录是控制面只读操作，不创建 Agent 命令，也不等待节点在线或空闲。 */
export async function browseExternalStorageDirect(db, config, account, query, authGeneration) {
  const { credential, credentialVersion } = credentialForAccount(db, account.id)
  const provider = await openDirectProvider(account.provider, {
    credential,
    spoolDir: accountSpoolDir(config, account),
    directOptions: readDirectPluginOptions(account.provider, process.env),
  })
  const configSnapshot = { ...accountConfig(account), authGeneration }
  const input = {
    accountId: account.id, credential, credentialVersion,
    rootRef: account.root, namePath: configSnapshot.namePath,
    authGeneration, config: configSnapshot,
    path: query.path || '', cursor: query.cursor || null,
  }
  if (supportsProviderCapability(provider, 'accountBrowse', 'useAccount')) {
    await provider.useAccount(input)
  }
  let result
  if (typeof provider.browseDirectory === 'function') result = await provider.browseDirectory(input)
  else if (typeof provider.listDirectory === 'function') {
    result = await provider.listDirectory({ path: input.path, cursor: input.cursor })
  } else {
    throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', '当前存储插件不支持控制面目录直读')
  }
  return {
    browseId: randomUUID(),
    provider: account.provider,
    status: 'SUCCEEDED',
    entries: result.entries || result.items || [],
    nextCursor: result.nextCursor ?? null,
    truncated: Boolean(result.truncated),
    error: null,
  }
}
