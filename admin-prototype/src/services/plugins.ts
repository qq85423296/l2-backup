import { apiFetch } from './api'
import {
  parsePlugin,
  parsePluginList,
  type PluginInstallInput,
  type PluginItem,
} from '../types/plugins'

export async function getPlugins(): Promise<PluginItem[]> {
  return parsePluginList(await apiFetch<unknown>('/api/admin/v1/plugins'))
}

/** The same endpoint handles first install, signed updates, and explicitly approved local manual imports. */
export async function installPlugin(input: PluginInstallInput): Promise<PluginItem> {
  return parsePlugin(await apiFetch<unknown>('/api/admin/v1/plugins/install', {
    method: 'POST',
    json: input,
  }))
}

/** 重新加载已安装插件的运行实例；不改变版本与配置。 */
export async function reloadPlugin(pluginId: string): Promise<PluginItem> {
  return parsePlugin(await apiFetch<unknown>(`/api/admin/v1/plugins/${encodeURIComponent(pluginId)}/reload`, {
    method: 'POST',
    json: {},
  }))
}
