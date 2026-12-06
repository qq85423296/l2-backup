<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { Cloudy, Edit, FolderOpened, Upload as UploadIcon } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import PageHeader from '../components/PageHeader.vue'
import PanelCard from '../components/PanelCard.vue'
import StatusTag from '../components/StatusTag.vue'
import TableToolbar from '../components/TableToolbar.vue'
import BaseDrawer from '../components/BaseDrawer.vue'
import { useMediaQuery } from '../composables/useMediaQuery'
import { listProviders, updateProvider, type ProviderItem } from '../services/storage'
import { getPlugins, installPlugin, reloadPlugin } from '../services/plugins'
import type { PluginItem } from '../types/plugins'
import { fileToBase64 } from '../types/plugins'
import { getOrganizationSettings, updateOrganizationSettings, type OrganizationSettings } from '../services/organization'
import { backupDirectoryError, DEFAULT_BACKUP_DIRECTORY } from '../utils/backup-directory'
import { statusLabel } from '../utils/status-label'
import { formatDateTime } from '../utils/format'

const isMobile = useMediaQuery('(max-width: 767px)')
const providers = ref<ProviderItem[]>([])
const search = ref('')
const refreshing = ref(false)
const loadError = ref('')
const editVisible = ref(false)
const editSubmitting = ref(false)
const editError = ref('')
const selectedProvider = ref<ProviderItem | null>(null)
const savingIds = ref<string[]>([])
const editForm = reactive({ enabled: false, description: '' })
const directoryVisible = ref(false)
const directoryLoading = ref(false)
const directorySubmitting = ref(false)
const directoryError = ref('')
const directorySettings = ref<OrganizationSettings | null>(null)
const directoryForm = reactive({ defaultBackupDirectory: DEFAULT_BACKUP_DIRECTORY })
const directoryValidation = computed(() => backupDirectoryError(directoryForm.defaultBackupDirectory))
let directoryRequestSequence = 0
let requestSequence = 0

/* 插件管理 */
const plugins = ref<PluginItem[]>([])
const pluginsLoading = ref(false)
const pluginsError = ref('')
const pluginInput = ref<HTMLInputElement | null>(null)
const pluginFile = ref<File | null>(null)
const pluginInstalling = ref(false)
const pluginResult = ref<{ plugin: PluginItem; operation: string } | null>(null)
const pluginError = ref('')
const reloadingPluginIds = ref<string[]>([])

/* 关闭存储类型两选择弹窗 */
const disableDialogVisible = ref(false)
const disableTarget = ref<ProviderItem | null>(null)
const disableMode = ref<'block-new' | 'invalidate'>('block-new')
const disableSubmitting = ref(false)
const disableError = ref('')
const disableResult = ref<{ name: string; accounts: number; tasks: number; invalidateExisting: boolean } | null>(null)

const verifiedStatuses = new Set(['accepted', 'active', 'available', 'enabled', 'ok', 'ready', 'supported', 'verified', '可用', '已验收'])
/* Provider 展示完全使用服务端返回的类型元数据；前端不内置任何供应商名称或描述。 */
function providerName(provider: ProviderItem) {
  return provider.name
}
function providerDescription(provider: ProviderItem) {
  return provider.description
}
const filteredProviders = computed(() => {
  const query = search.value.trim().toLowerCase()
  if (!query) return providers.value
  return providers.value.filter((item) => `${item.id} ${item.driver} ${item.name} ${item.description} ${item.status}`.toLowerCase().includes(query))
})

function isCloudProvider(provider: ProviderItem) {
  if (typeof provider.cloud === 'boolean') return provider.cloud
  return provider.driver !== 'local-fs' && provider.id !== 'local-fs'
}

function cloudLabel(provider: ProviderItem) {
  if (typeof provider.cloud === 'boolean') return provider.cloud ? '云盘 Provider' : '本地 Provider'
  if (typeof provider.cloud === 'string') return provider.cloud
  if (provider.cloud === null || provider.cloud === undefined) return isCloudProvider(provider) ? '云盘 Provider' : '本地 Provider'
  return formatJson(provider.cloud)
}

function formatJson(value: unknown) {
  if (value === null || value === undefined) return '未提供'
  if (typeof value === 'string') return value || '未提供'
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  try {
    return JSON.stringify(value, null, 2) || '未提供'
  } catch {
    return '无法展示该结构化字段'
  }
}

const capabilityLabels: Record<string, string> = {
  productionWrite: '生产写入', productionOverwrite: '生产覆盖', physicalDelete: '删除', read: '读取', write: '写入',
  readback: '回读核验', restore: '恢复', preview: '预览', scheduled: '定时任务', unattendedWrite: '无人值守写入',
  runtimeAvailable: '运行时可用', runtimeAuthorized: '运行时授权', directAuthorization: '官方直接授权', accountCreation: '账号创建', authMode: '认证模式',
}
function capabilityItems(value: unknown): Array<{ label: string; supported: boolean | null }> {
  if (Array.isArray(value)) return value.slice(0, 4).map(item => ({ label: typeof item === 'string' ? item : String((item as Record<string, unknown>)?.name || '能力'), supported: null }))
  if (typeof value === 'object' && value !== null) {
    return Object.entries(value).slice(0, 4).map(([key, item]) => ({
      label: capabilityLabels[key] || key,
      supported: typeof item === 'boolean' ? item : null,
    }))
  }
  return [{ label: formatJson(value), supported: null }]
}

function statusTone(status: string): 'success' | 'warning' | 'danger' | 'info' | 'neutral' {
  const normalized = status.trim().toLowerCase()
  if (verifiedStatuses.has(normalized)) return 'success'
  if (/failed|failure|error|invalid|revoked|失败|异常|失效/.test(normalized)) return 'danger'
  if (/unknown|pending|unverified|disabled|unavailable|待|未知|未验收|未验证|停用/.test(normalized)) return 'warning'
  return 'info'
}

function runtimeAuthorizationStatus(provider: ProviderItem) {
  if (provider.authMode === 'official-direct') return provider.capabilities.directAuthorization === true ? '直连已就绪' : '能力不可用'
  if (provider.authMode !== 'local-app') return '既有授权流程'
  return provider.capabilities.runtimeAuthorized === true ? '已授权' : '未授权'
}
function runtimeAuthorizationTone(provider: ProviderItem): 'success' | 'warning' | 'neutral' {
  if (provider.authMode === 'official-direct') return provider.capabilities.directAuthorization === true ? 'success' : 'warning'
  if (provider.authMode === 'local-app') return provider.capabilities.runtimeAuthorized === true ? 'success' : 'warning'
  return 'neutral'
}

async function loadProviders(showSuccess = false) {
  const sequence = ++requestSequence
  refreshing.value = true
  loadError.value = ''
  try {
    const items = await listProviders(true)
    if (sequence !== requestSequence) return false
    providers.value = items
    if (selectedProvider.value) {
      selectedProvider.value = items.find((item) => item.id === selectedProvider.value?.id) ?? null
    }
    if (showSuccess) ElMessage.success('已刷新真实 Provider 列表')
    return true
  } catch (error) {
    if (sequence === requestSequence) {
      loadError.value = error instanceof Error ? error.message : '真实 Provider 列表加载失败。'
      if (showSuccess) ElMessage.error(loadError.value)
    }
    return false
  } finally {
    if (sequence === requestSequence) refreshing.value = false
  }
}

async function loadPlugins() {
  pluginsLoading.value = true
  pluginsError.value = ''
  try {
    plugins.value = await getPlugins()
  } catch (error) {
    pluginsError.value = error instanceof Error ? error.message : '插件列表加载失败。'
  } finally {
    pluginsLoading.value = false
  }
}
function choosePlugin() { pluginInput.value?.click() }
function clearPluginFile() {
  pluginFile.value = null
  if (pluginInput.value) pluginInput.value.value = ''
}
function selectPlugin(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0] ?? null
  pluginError.value = ''
  pluginResult.value = null
  if (file && (!/\.zip$/i.test(file.name) || file.size === 0)) {
    pluginError.value = '请选择非空的 .zip 插件包。'
    clearPluginFile()
    return
  }
  pluginFile.value = file
}
async function installCurrentPlugin() {
  const file = pluginFile.value
  if (!file || pluginInstalling.value) return
  pluginInstalling.value = true
  pluginError.value = ''
  pluginResult.value = null
  try {
    const dataBase64 = await fileToBase64(file)
    const previous = plugins.value.find((item: PluginItem) => item.id === file.name.replace(/\.zip$/i, ''))
    /* 管理员手工导入即授权：按本地导入提交，服务端仍执行清单/摘要/路径安全/版本与 API 兼容性校验。 */
    const plugin = await installPlugin({ filename: file.name, dataBase64, allowUnsigned: true })
    pluginResult.value = { plugin, operation: previous ? 'updated' : 'installed' }
    clearPluginFile()
    await loadPlugins()
    ElMessage.success(previous ? '插件更新已安装，旧版本已保留' : '插件已安装')
  } catch (error) {
    pluginError.value = error instanceof Error ? error.message : '插件安装失败。'
  } finally {
    pluginInstalling.value = false
  }
}
async function reloadCurrentPlugin(plugin: PluginItem) {
  if (reloadingPluginIds.value.includes(plugin.id)) return
  reloadingPluginIds.value.push(plugin.id)
  try {
    await reloadPlugin(plugin.id)
    ElMessage.success(`插件「${plugin.name}」已重新加载`)
    await Promise.all([loadPlugins(), loadProviders()])
  } catch (error) {
    ElMessage.error(error instanceof Error ? error.message : '插件重新加载失败。')
  } finally {
    reloadingPluginIds.value = reloadingPluginIds.value.filter(id => id !== plugin.id)
  }
}
function pluginStatusLabel(plugin: PluginItem) {
  if (plugin.enabled) return '运行中'
  if (plugin.signatureStatus === 'LOCAL_UNSIGNED') return '已停用 · 本地未签名'
  return '已停用'
}

/* 关闭存储类型弹窗：仅禁止新增 / 同时使已有账号失效 */
function openDisableDialog(provider: ProviderItem) {
  disableTarget.value = provider
  disableMode.value = 'block-new'
  disableError.value = ''
  disableResult.value = null
  disableDialogVisible.value = true
}
async function confirmDisable() {
  const provider = disableTarget.value
  if (!provider || disableSubmitting.value) return
  disableSubmitting.value = true
  disableError.value = ''
  try {
    const result = await updateProvider(provider.id, {
      enabled: false,
      ...(disableMode.value === 'invalidate' ? { invalidateExisting: true } : { invalidateExisting: false }),
    })
    const impact = result.impact
    disableDialogVisible.value = false
    if (impact) {
      disableResult.value = { name: providerName(provider), accounts: impact.accounts, tasks: impact.tasks, invalidateExisting: impact.invalidateExisting }
      ElMessage.success(disableMode.value === 'invalidate'
        ? `「${providerName(provider)}」已关闭并使已有账号失效：影响账号 ${impact.accounts} 个、任务 ${impact.tasks} 个；在途操作允许本次完成。`
        : `「${providerName(provider)}」已关闭（仅禁止新增）：现有账号 ${impact.accounts} 个、任务 ${impact.tasks} 个继续可用。`)
    } else {
      ElMessage.success(disableMode.value === 'invalidate'
        ? `「${providerName(provider)}」已关闭；该类型已有账号将标记为类型已停用，在途操作允许本次完成。`
        : `「${providerName(provider)}」已关闭；仅禁止新增，已有账号、任务与恢复下载继续可用。`)
    }
    await loadProviders()
  } catch (error) {
    disableError.value = error instanceof Error ? error.message : '关闭存储类型失败。'
  } finally {
    disableSubmitting.value = false
  }
}

function openEditor(provider: ProviderItem) {
  selectedProvider.value = provider
  editForm.enabled = provider.enabled
  editForm.description = providerDescription(provider)
  editError.value = ''
  editVisible.value = true
}

async function saveEditor() {
  const provider = selectedProvider.value
  if (!provider || editSubmitting.value) return
  editSubmitting.value = true
  editError.value = ''
  try {
    await updateProvider(provider.id, { enabled: editForm.enabled, description: editForm.description.trim(), invalidateExisting: false })
    provider.enabled = editForm.enabled
    provider.description = editForm.description.trim()
    editVisible.value = false
    const refreshed = await loadProviders()
    if (refreshed) ElMessage.success('Provider 启用状态与描述已由服务端保存')
    else ElMessage.warning('Provider 配置已保存，但最新列表刷新失败；请稍后重试刷新。')
  } catch (error) {
    editError.value = error instanceof Error ? error.message : 'Provider 配置保存失败。'
    ElMessage.error(editError.value)
  } finally {
    editSubmitting.value = false
  }
}

async function toggleProvider(provider: ProviderItem, value: string | number | boolean) {
  if (savingIds.value.includes(provider.id)) return
  const enabled = Boolean(value)
  if (!enabled) {
    provider.enabled = true // 先恢复开关视觉状态，弹窗确认后再关闭
    openDisableDialog(provider)
    return
  }
  const previous = !enabled
  savingIds.value.push(provider.id)
  try {
    await updateProvider(provider.id, { enabled: true, invalidateExisting: false })
    if (selectedProvider.value?.id === provider.id) editForm.enabled = enabled
    const refreshed = await loadProviders()
    if (refreshed) ElMessage.success(`「${providerName(provider)}」已重新开启；既有凭据将重新核验后恢复使用。`)
    else ElMessage.warning('Provider 启用状态已保存，但最新状态刷新失败；请稍后重试。')
  } catch (error) {
    provider.enabled = previous
    ElMessage.error(error instanceof Error ? error.message : 'Provider 启用状态保存失败。')
  } finally {
    savingIds.value = savingIds.value.filter((id) => id !== provider.id)
  }
}

async function openDirectorySettings() {
  const sequence = ++directoryRequestSequence
  directoryVisible.value = true
  directoryLoading.value = true
  directoryError.value = ''
  try {
    const settings = await getOrganizationSettings()
    if (sequence !== directoryRequestSequence) return
    directorySettings.value = settings
    directoryForm.defaultBackupDirectory = settings.defaultBackupDirectory
  } catch (error) {
    if (sequence === directoryRequestSequence) directoryError.value = error instanceof Error ? error.message : '组织默认备份目录加载失败。'
  } finally {
    if (sequence === directoryRequestSequence) directoryLoading.value = false
  }
}

async function saveDirectorySettings() {
  if (directorySubmitting.value || directoryLoading.value) return
  if (directoryValidation.value) {
    directoryError.value = directoryValidation.value
    return
  }
  directorySubmitting.value = true
  directoryError.value = ''
  try {
    const settings = await updateOrganizationSettings(directoryForm.defaultBackupDirectory)
    directorySettings.value = settings
    directoryForm.defaultBackupDirectory = settings.defaultBackupDirectory
    directoryVisible.value = false
    ElMessage.success('组织默认备份目录已保存；既有账号、任务和历史路径未被改写')
  } catch (error) {
    directoryError.value = error instanceof Error ? error.message : '组织默认备份目录保存失败。'
  } finally {
    directorySubmitting.value = false
  }
}

function closeDirectorySettings() {
  if (!directorySubmitting.value) directoryRequestSequence += 1
}

onMounted(() => {
  void loadProviders()
  void loadPlugins()
})
</script>

<template>
  <div class="real-providers-page">
    <PageHeader title="存储类型">
      <template #actions><ElButton type="primary" plain :icon="FolderOpened" data-testid="open-directory-settings" @click="openDirectorySettings">组织默认备份目录</ElButton></template>
    </PageHeader>

    <ElAlert v-if="loadError" type="error" :closable="false" show-icon :title="loadError" class="page-alert">
      <template #default><ElButton text type="primary" :loading="refreshing" @click="loadProviders(true)">重试真实请求</ElButton></template>
    </ElAlert>


    <div class="stack provider-stack">
    <PanelCard title="真实 Provider" subtitle="可编辑启用状态与描述；结构化字段用于核对服务端契约" flush>
      <TableToolbar v-model:search="search" placeholder="搜索 Provider、驱动或状态" :refreshing="refreshing" @refresh="loadProviders(true)" />
      <ElTable v-loading="refreshing && !providers.length" :data="filteredProviders" row-key="id">
        <ElTableColumn label="Provider" min-width="220"><template #default="{ row }"><span class="provider-name"><span class="provider-icon"><ElIcon><Cloudy /></ElIcon></span><span><strong>{{ providerName(row) }}</strong><small class="code-text">{{ row.id }} · {{ cloudLabel(row) }}</small></span></span></template></ElTableColumn>
        <ElTableColumn label="后端状态" min-width="140"><template #default="{ row }"><StatusTag :status="statusLabel(row.status)" :type="statusTone(row.status)" /></template></ElTableColumn>
        <ElTableColumn label="认证 / 运行时" min-width="165"><template #default="{ row }"><span class="cell-title code-text">{{ row.authMode }}</span><span class="cell-sub"><StatusTag :status="runtimeAuthorizationStatus(row)" :type="runtimeAuthorizationTone(row)" /></span></template></ElTableColumn>
        <ElTableColumn label="启用" width="80"><template #default="{ row }"><ElSwitch v-model="row.enabled" :loading="savingIds.includes(row.id)" :disabled="savingIds.includes(row.id)" :aria-label="`${providerName(row)} 启用状态`" @change="toggleProvider(row, $event)" /></template></ElTableColumn>
        <ElTableColumn label="能力" min-width="230"><template #default="{ row }"><div class="capability-chips"><span v-for="item in capabilityItems(row.capabilities)" :key="item.label" :class="item.supported === false ? 'is-off' : item.supported === null ? 'is-unknown' : ''">{{ item.label }}</span></div></template></ElTableColumn>
        <ElTableColumn label="操作" width="115" :fixed="isMobile ? false : 'right'"><template #default="{ row }"><div class="table-actions"><ElButton text type="primary" :icon="Edit" @click="openEditor(row)">配置详情</ElButton></div></template></ElTableColumn>
        <template #empty><ElEmpty description="没有匹配的真实 Provider" :image-size="72" /></template>
      </ElTable>
      <div class="pagination-bar"><span>真实 Provider 快照</span></div>
    </PanelCard>
    </div>

    <ElDialog v-model="directoryVisible" title="组织默认备份目录" :width="isMobile ? '94%' : '560px'" :close-on-click-modal="false" :close-on-press-escape="!directorySubmitting" :show-close="!directorySubmitting" data-testid="directory-settings-dialog" @close="closeDirectorySettings">
      <ElAlert title="仅影响新创建的存储账号及其新任务默认路径；不会改写既有账号、任务、运行或版本路径。各存储类型的固定备份目录由其 Provider 元数据与服务端配置决定。" type="info" :closable="false" show-icon class="drawer-alert" />
      <ElForm label-position="top" @submit.prevent="saveDirectorySettings">
        <ElFormItem label="默认备份目录" for="organization-default-backup-directory" required :error="directoryValidation || undefined">
          <ElInput id="organization-default-backup-directory" v-model="directoryForm.defaultBackupDirectory" class="code-text" maxlength="1024" :disabled="directoryLoading || directorySubmitting" placeholder="/L2云备份" data-testid="default-backup-directory-input" @input="directoryError = ''" @keyup.enter="saveDirectorySettings" />
          <div class="form-note">必须是安全的 POSIX 绝对路径；不允许 /、.、..、控制字符、反斜杠、重复斜杠或末尾斜杠。</div>
        </ElFormItem>
      </ElForm>
      <ElAlert v-if="directoryError" type="error" :closable="false" show-icon :title="directoryError" class="drawer-alert" />
      <div v-if="directorySettings?.updatedAt" class="settings-meta">上次保存：{{ formatDateTime(directorySettings.updatedAt) }}</div>
      <template #footer><ElButton :disabled="directorySubmitting" @click="directoryVisible = false">取消</ElButton><ElButton type="primary" :loading="directorySubmitting || directoryLoading" :disabled="Boolean(directoryValidation) || directoryLoading" data-testid="save-default-backup-directory" @click="saveDirectorySettings">保存默认目录</ElButton></template>
    </ElDialog>

    <BaseDrawer v-model="editVisible" :title="selectedProvider ? `${providerName(selectedProvider)} · Provider 配置` : 'Provider 配置'" subtitle="真实服务端字段；仅 enabled 与 description 可编辑" :width="isMobile ? '94%' : '720px'">
      <template v-if="selectedProvider">
        <ElAlert v-if="isCloudProvider(selectedProvider) && !verifiedStatuses.has(selectedProvider.status.trim().toLowerCase())" type="warning" :closable="false" show-icon :title="`${providerName(selectedProvider)} 后端状态为${statusLabel(selectedProvider.status)}；启用配置与接口可用性分别核对，实际结果以授权与执行回执为准。`" class="drawer-alert" />
        <ElForm label-position="top" class="provider-form">
          <ElFormItem label="启用 Provider"><ElSwitch v-model="editForm.enabled" :disabled="editSubmitting" /></ElFormItem>
          <ElFormItem label="描述"><ElInput v-model="editForm.description" type="textarea" :rows="4" maxlength="1000" show-word-limit :disabled="editSubmitting" /></ElFormItem>
        </ElForm>
        <ElAlert v-if="editError" type="error" :closable="false" show-icon :title="editError" class="drawer-alert" />
        <dl class="description-grid detail-grid">
          <div class="description-item"><dt>Provider ID</dt><dd class="code-text">{{ selectedProvider.id }}</dd></div>
          <div class="description-item"><dt>Driver</dt><dd class="code-text">{{ selectedProvider.driver }}</dd></div>
          <div class="description-item"><dt>认证模式</dt><dd class="code-text">{{ selectedProvider.authMode }}</dd></div>
          <div class="description-item"><dt>运行时授权</dt><dd><StatusTag :status="runtimeAuthorizationStatus(selectedProvider)" :type="runtimeAuthorizationTone(selectedProvider)" /></dd></div>
          <div class="description-item"><dt>后端状态</dt><dd><StatusTag :status="statusLabel(selectedProvider.status)" :type="statusTone(selectedProvider.status)" /></dd></div>
          <div class="description-item"><dt>Cloud</dt><dd class="code-text structured-inline">{{ formatJson(selectedProvider.cloud) }}</dd></div>
        </dl>
        <section class="detail-section"><h3>认证结构 authSchema</h3><pre class="structured-field">{{ formatJson(selectedProvider.authSchema) }}</pre></section>
        <section class="detail-section"><h3>能力 capabilities</h3><pre class="structured-field">{{ formatJson(selectedProvider.capabilities) }}</pre></section>
      </template>
      <template #footer><ElButton @click="editVisible = false">取消</ElButton><ElButton type="primary" :loading="editSubmitting" :disabled="!selectedProvider" @click="saveEditor">保存真实配置</ElButton></template>
    </BaseDrawer>

    <PanelCard title="插件" flush class="plugin-panel">
      <div class="plugin-toolbar">
        <ElButton :loading="pluginsLoading" @click="loadPlugins">刷新</ElButton>
        <ElButton type="primary" :icon="UploadIcon" :disabled="pluginInstalling" @click="choosePlugin">导入插件 ZIP</ElButton>
        <input ref="pluginInput" class="real-file-input" type="file" accept=".zip,application/zip" aria-label="选择插件 ZIP" @change="selectPlugin">
      </div>
      <ElAlert type="info" :closable="false" show-icon class="plugin-note" title="每个网盘使用独立插件 ID 与独立 ZIP 包，可单独导入、升级或卸载；主程序更新保留已安装插件、配置与账号。" />
      <div v-if="pluginFile" class="plugin-file-row">
        <span class="code-text">{{ pluginFile.name }}</span>
        <ElButton type="primary" :loading="pluginInstalling" @click="installCurrentPlugin">安装</ElButton>
        <ElButton :disabled="pluginInstalling" @click="clearPluginFile">移除</ElButton>
      </div>
      <ElAlert v-if="pluginError" :title="pluginError" type="error" :closable="false" show-icon class="plugin-note" />
      <ElAlert v-else-if="pluginResult" type="success" :closable="false" show-icon class="plugin-note" :title="`插件「${pluginResult.plugin.name}」${pluginResult.operation === 'updated' ? '更新' : '安装'}成功 · 当前版本 ${pluginResult.plugin.currentVersion} · 接口版本 ${pluginResult.plugin.apiVersion}`" />
      <ElTable :data="plugins" row-key="id">
        <ElTableColumn label="插件" min-width="180" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ row.name }}</span></template></ElTableColumn>
        <ElTableColumn label="插件 ID" min-width="140" show-overflow-tooltip><template #default="{ row }"><code class="code-text">{{ row.id }}</code></template></ElTableColumn>
        <ElTableColumn label="当前版本" width="110"><template #default="{ row }"><span class="cell-main">{{ row.currentVersion }}</span></template></ElTableColumn>
        <ElTableColumn label="接口版本" width="100"><template #default="{ row }"><span class="cell-main">{{ row.apiVersion }}</span></template></ElTableColumn>
        <ElTableColumn label="签名" width="130"><template #default="{ row }"><StatusTag :status="row.signatureStatus === 'LOCAL_UNSIGNED' ? '本地未签名' : '已签名'" :type="row.signatureStatus === 'LOCAL_UNSIGNED' ? 'warning' : 'success'" /></template></ElTableColumn>
        <ElTableColumn label="状态" width="140"><template #default="{ row }"><StatusTag :status="pluginStatusLabel(row)" :type="row.enabled ? 'success' : 'neutral'" /></template></ElTableColumn>
        <ElTableColumn label="操作" width="110"><template #default="{ row }"><div class="table-actions"><ElButton text type="primary" :loading="reloadingPluginIds.includes(row.id)" @click="reloadCurrentPlugin(row)">重新加载</ElButton></div></template></ElTableColumn>
        <template #empty><ElEmpty description="尚未导入插件" :image-size="72" /></template>
      </ElTable>
    </PanelCard>

    <ElDialog v-model="disableDialogVisible" :title="`关闭存储类型 · ${disableTarget ? providerName(disableTarget) : ''}`" :width="isMobile ? '94%' : '560px'" :close-on-click-modal="false" append-to-body>
      <template v-if="disableTarget">
        <ElAlert title="关闭后新存储空间的选择器将隐藏该类型。请选择对已有账号的影响范围：" type="warning" :closable="false" show-icon />
        <ElRadioGroup v-model="disableMode" class="disable-options" aria-label="关闭影响范围">
          <div class="disable-option">
            <ElRadio value="block-new" data-testid="disable-block-new">仅禁止新增</ElRadio>
            <p>现有账号、任务和恢复下载继续工作；新空间不能再选择该类型。</p>
          </div>
          <div class="disable-option disable-option--danger">
            <ElRadio value="invalidate" data-testid="disable-invalidate">同时使已有账号失效</ElRadio>
            <p>已有账号将标记“类型已停用”，阻止后续运行、授权和下载；账号、凭据及批次记录保留。已开始的上传、授权和恢复下载允许本次操作完成。</p>
          </div>
        </ElRadioGroup>
        <dl v-if="disableResult" class="description-grid">
          <div class="description-item"><dt>受影响账号</dt><dd>{{ disableResult.accounts }} 个</dd></div>
          <div class="description-item"><dt>受影响任务</dt><dd>{{ disableResult.tasks }} 个</dd></div>
        </dl>
        <ElAlert v-if="disableError" :title="disableError" type="error" :closable="false" show-icon />
      </template>
      <template #footer>
        <ElButton :disabled="disableSubmitting" @click="disableDialogVisible = false">取消</ElButton>
        <ElButton type="danger" :loading="disableSubmitting" @click="confirmDisable">{{ disableMode === 'invalidate' ? '关闭并使已有账号失效' : '关闭并仅禁止新增' }}</ElButton>
      </template>
    </ElDialog>
  </div>
</template>

<style scoped>
.page-alert, .drawer-alert { margin-bottom: 16px; }
.plugin-panel { margin-bottom: 0; }
.plugin-toolbar { display: flex; align-items: center; gap: 12px; padding: 16px 20px; border-bottom: 1px solid var(--line); }
.plugin-note { margin: 16px 20px 0; }
.plugin-file-row { display: flex; align-items: center; gap: 14px; flex-wrap: wrap; padding: 14px 20px 0; }
.real-file-input { display: none; }
.provider-stack { margin-bottom: 20px; }
.disable-options { display: grid; gap: 10px; margin: 18px 0; }
.disable-option { padding: 12px 14px; border: 1px solid var(--line); border-radius: 6px; }
.disable-option--danger { background: var(--danger-soft); border-color: #f1c7c7; }
.disable-option :deep(.el-radio) { height: auto; min-height: 32px; font-weight: 600; white-space: normal; }
.disable-option p { margin: 4px 0 0 26px; color: var(--muted); font-size: 12px; line-height: 1.6; }
.provider-name { display: flex; align-items: center; gap: 10px; }
.provider-name strong, .provider-name small { display: block; }
.provider-name strong { font-weight: 500; }
.provider-name small { margin-top: 3px; color: var(--muted); }
.provider-icon { display: grid; place-items: center; width: 34px; height: 34px; flex: 0 0 34px; color: var(--accent); background: var(--accent-soft); border-radius: 7px; }
.capability-chips { display: flex; flex-wrap: wrap; gap: 5px; }
.capability-chips span { padding: 2px 7px; color: var(--success); background: var(--success-soft); border-radius: 5px; font-size: 12px; white-space: nowrap; }
.capability-chips span.is-off { color: var(--muted); background: var(--surface-subtle); }
.capability-chips span.is-unknown { color: var(--ink-secondary); background: var(--info-soft); }
.provider-description { color: var(--ink-secondary); line-height: 1.6; white-space: normal; overflow-wrap: anywhere; }
.provider-form { margin-bottom: 20px; }
.detail-grid { margin-top: 20px; }
.structured-field { max-height: 300px; margin: 0; padding: 14px; overflow: auto; color: var(--ink-secondary); background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 7px; font: 12px/1.7 var(--font-mono); white-space: pre-wrap; overflow-wrap: anywhere; }
.structured-inline { white-space: pre-wrap; overflow-wrap: anywhere; }
</style>
