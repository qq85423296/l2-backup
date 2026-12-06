<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import { Lock } from '@element-plus/icons-vue'
import { useMediaQuery } from '../composables/useMediaQuery'
import {
  buildDefaultAccountConfig,
  resolveProviderCapabilities,
  type ProviderItem,
} from '../services/provider-catalog'
import { createStorageAccount, listProviderCatalog, providerUnavailableReason } from '../services/storage'
import { statusLabel } from '../utils/status-label'

const visible = defineModel<boolean>({ default: false })
const emit = defineEmits<{ created: [account: Record<string, unknown>, provider: ProviderItem] }>()
const isMobile = useMediaQuery('(max-width: 767px)')
const name = ref('')
const submitting = ref(false)
const formError = ref('')
const providers = ref<ProviderItem[]>([])
const loadingProviders = ref(false)
const loadError = ref('')
const selectedProviderId = ref('')
let requestSequence = 0

const cloudProviders = computed(() => providers.value.filter(provider => provider.driver !== 'local-fs'))
const selectedProvider = computed(() => cloudProviders.value.find(provider => provider.id === selectedProviderId.value) ?? null)
const selectedProviderUi = computed(() => selectedProvider.value ? resolveProviderCapabilities(selectedProvider.value) : null)
const selectedUnavailableReason = computed(() => selectedProvider.value ? providerUnavailableReason(selectedProvider.value) : '')
const noAvailableProvider = computed(() => !loadingProviders.value && !loadError.value && cloudProviders.value.length > 0
  && !cloudProviders.value.some(provider => !providerUnavailableReason(provider)))
const dialogTitle = computed(() => selectedProvider.value
  ? `添加${selectedProvider.value.name}存储空间`
  : '添加存储空间')
const submitText = computed(() => selectedProviderUi.value?.requiresInteractiveAuth ? '创建并开始授权' : '创建存储空间')

function providerStatusText(provider: ProviderItem) {
  if (!provider.status) return '运行时未授权'
  return ({ UNVERIFIED: '待联调', READY: '已就绪', AUTH_REQUIRED: '待授权', enabled: '已启用', disabled: '已停用' } as Record<string, string>)[provider.status] || statusLabel(provider.status)
}

function optionLabel(provider: ProviderItem) {
  const base = `${provider.name} · ${provider.id}`
  if (!provider.enabled) return `${base} · 未启用`
  if (providerUnavailableReason(provider)) return `${base} · ${providerStatusText(provider)}`
  return base
}

async function loadProviders() {
  const sequence = ++requestSequence
  loadingProviders.value = true
  loadError.value = ''
  try {
    const items = await listProviderCatalog()
    if (sequence !== requestSequence) return
    providers.value = items
    const current = cloudProviders.value.find(provider => provider.id === selectedProviderId.value)
    if (!current || providerUnavailableReason(current)) {
      // 不预选任何特定类型；默认选择目录中第一个当前可用的 Provider。
      const firstAvailable = cloudProviders.value.find(provider => !providerUnavailableReason(provider))
      selectedProviderId.value = firstAvailable?.id ?? ''
    }
  } catch (error) {
    if (sequence === requestSequence) {
      providers.value = []
      selectedProviderId.value = ''
      loadError.value = error instanceof Error ? error.message : 'Provider 目录加载失败。'
    }
  } finally {
    if (sequence === requestSequence) loadingProviders.value = false
  }
}

async function submit() {
  if (submitting.value || loadingProviders.value) return
  formError.value = ''
  const provider = selectedProvider.value
  if (!provider) {
    formError.value = noAvailableProvider.value
      ? '当前没有可创建的 Provider。请查看下拉列表中的未启用或待联调状态。'
      : '请选择已启用且具备授权运行时能力的 Provider。'
    return
  }
  const unavailable = providerUnavailableReason(provider)
  if (unavailable) {
    formError.value = unavailable
    return
  }
  if (!name.value.trim()) {
    formError.value = '请填写存储空间名称。'
    return
  }

  submitting.value = true
  try {
    const account = await createStorageAccount({
      providerId: provider.driver,
      name: name.value.trim(),
      // 账号默认 config 完全由 Provider 的 authSchema 元数据驱动。
      config: buildDefaultAccountConfig(provider.authSchema),
    })
    visible.value = false
    emit('created', account, provider)
  } catch (error) {
    formError.value = error instanceof Error ? error.message : '存储空间创建失败。'
    ElMessage.error(formError.value)
  } finally {
    submitting.value = false
  }
}

watch(visible, (open) => {
  if (open) {
    name.value = ''
    formError.value = ''
    loadError.value = ''
    selectedProviderId.value = ''
    void loadProviders()
  } else {
    requestSequence += 1
  }
})
</script>

<template>
  <ElDialog v-model="visible" :title="dialogTitle" :width="isMobile ? '94%' : '560px'" :close-on-click-modal="false" :close-on-press-escape="!submitting" :show-close="!submitting" class="storage-create-dialog">
    <ElAlert v-if="loadingProviders" type="info" :closable="false" show-icon title="正在读取服务端 Provider 目录与运行时能力；不会把目录条目视为已授权。" />
    <ElAlert v-else-if="loadError" type="error" :closable="false" show-icon :title="loadError">
      <template #default><ElButton text type="primary" @click="loadProviders">重试加载目录</ElButton></template>
    </ElAlert>
    <ElAlert v-else-if="noAvailableProvider" type="warning" :closable="false" show-icon title="当前没有可创建的 Provider。展开 Provider 下拉列表可查看各项的未启用、待联调或运行时未授权状态。" />
    <ElAlert v-else-if="selectedUnavailableReason" type="warning" :closable="false" show-icon :title="selectedUnavailableReason" />
    <ElAlert v-else-if="selectedProviderUi?.authUi === 'interactive'" type="info" :closable="false" show-icon :title="`创建待授权账号后，服务端会调用 ${selectedProviderUi.displayName} 的授权模块并返回真实二维码或授权页。只有同一 authId 确认成功后，账号才会激活。`" />
    <ElAlert v-else-if="selectedProviderUi?.authUi === 'local-runtime'" type="info" :closable="false" show-icon title="该 Provider 使用本地应用授权。仅在服务端返回 enabled=true 且 capabilities.runtimeAuthorized=true 时可选；本页面不生成二维码。" />
    <ElAlert v-else-if="selectedProviderUi && !selectedProviderUi.requiresInteractiveAuth" type="info" :closable="false" show-icon title="该 Provider 无需交互授权；账号可用性以服务端校验结果为准。" />
    <ElAlert v-if="formError" type="error" :closable="false" show-icon :title="formError" class="form-alert" />

    <ElForm label-position="top" class="create-form" @submit.prevent="submit">
      <ElFormItem label="Provider" for="storage-account-provider" required>
        <ElSelect id="storage-account-provider" v-model="selectedProviderId" class="full-width" :disabled="submitting" :loading="loadingProviders" placeholder="选择已启用且运行时已授权的 Provider" @change="formError = ''">
          <ElOption v-for="provider in cloudProviders" :key="provider.id" :label="optionLabel(provider)" :value="provider.id" :disabled="Boolean(providerUnavailableReason(provider))" />
        </ElSelect>
        <div v-if="selectedProvider" class="provider-meta"><span class="code-text">{{ selectedProvider.authMode === 'official-direct' ? '官方直接授权' : selectedProvider.authMode === 'local-app' ? '本地应用授权' : selectedProvider.authMode }}</span><span>{{ providerStatusText(selectedProvider) }}</span></div>
      </ElFormItem>
      <ElFormItem label="存储空间名称" for="storage-account-name" required>
        <ElInput id="storage-account-name" v-model="name" :disabled="submitting || loadingProviders" maxlength="120" autocomplete="off" placeholder="例如：生产备份存储" @keyup.enter="submit" />
      </ElFormItem>
      <div class="credential-note"><ElIcon><Lock /></ElIcon><span>浏览器不收集该存储类型的密码、Cookie 或长期 Token。二维码和授权链接只来自服务端真实授权响应，等待或失败状态不会被展示为成功。</span></div>
    </ElForm>
    <template #footer>
      <ElButton :disabled="submitting" @click="visible = false">取消</ElButton>
      <ElButton type="primary" native-type="submit" :loading="submitting" :disabled="loadingProviders || !selectedProvider || Boolean(selectedUnavailableReason) || Boolean(loadError)" @click="submit">{{ submitText }}</ElButton>
    </template>
  </ElDialog>
</template>

<style scoped>
.form-alert { margin-top: 14px; }
.create-form { margin-top: 20px; }
.full-width { width: 100%; }
.provider-meta { display: flex; gap: 10px; margin-top: 7px; color: var(--muted); font-size: 12px; }
.credential-note { display: flex; align-items: flex-start; gap: 8px; padding: 12px; color: var(--ink-secondary); background: var(--surface-subtle); border-radius: 7px; font-size: 13px; line-height: 1.6; }
.credential-note .el-icon { margin-top: 3px; flex: 0 0 auto; }
@media (max-width: 767px) {
  :deep(.storage-create-dialog .el-dialog__footer) { display: flex; flex-wrap: wrap; gap: 8px; }
  :deep(.storage-create-dialog .el-dialog__footer .el-button) { min-height: 44px; margin-left: 0; }
}
</style>
