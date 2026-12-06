<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { FolderOpened } from '@element-plus/icons-vue'
import DirectoryPicker from './DirectoryPicker.vue'
import { workspaceState } from '../stores/workspace'
import { isAccountAuthorizedStatus, resolveAccountProviderUi, providerCatalogCache } from '../services/provider-catalog'

const visible = defineModel<boolean>({ default: false })
const props = withDefaults(defineProps<{ accountId?: string; rootPath?: string; title?: string }>(), {
  accountId: '', rootPath: '', title: '查看备份',
})
const route = useRoute()
const selectedAccountId = ref('')
const selectedPath = ref('')
/** 可浏览备份的账号：按 Provider 元数据判断是否支持备份浏览，与品牌无关。 */
const accounts = computed(() => workspaceState.accounts.filter(account => resolveAccountProviderUi(account, providerCatalogCache()).backupBrowse))
const selectedAccount = computed(() => accounts.value.find(account => account.id === selectedAccountId.value) ?? null)
const fixedRoot = computed(() => selectedAccount.value?.fixedBackupDirectory || '/L2云备份')
const initialPath = computed(() => props.rootPath || fixedRoot.value)

watch(visible, (open) => {
  if (!open) return
  const routeAccount = typeof route.params.accountId === 'string' ? route.params.accountId : ''
  const current = accounts.value.find(account => account.id === props.accountId)
    || accounts.value.find(account => account.id === routeAccount)
    || accounts.value.find(account => isAccountAuthorizedStatus(account.accountStatus || account.status))
    || accounts.value[0]
  selectedAccountId.value = current?.id ?? ''
  selectedPath.value = ''
})
</script>

<template>
  <ElDialog
    v-model="visible"
    :title="title"
    width="min(900px, calc(100vw - 32px))"
    align-center
    append-to-body
    class="backup-browser-dialog"
    :close-on-click-modal="false"
  >
    <div v-if="accounts.length" class="browser-toolbar">
      <ElIcon :size="18"><FolderOpened /></ElIcon>
      <ElSelect v-if="accounts.length > 1 && !props.accountId" v-model="selectedAccountId" aria-label="选择存储空间" class="account-select" @change="selectedPath = ''">
        <ElOption v-for="account in accounts" :key="account.id" :label="account.name" :value="account.id" />
      </ElSelect>
      <strong v-else>{{ selectedAccount?.name }}</strong>
      <code>{{ initialPath }}</code>
    </div>
    <DirectoryPicker
      v-if="visible && selectedAccountId"
      :key="selectedAccountId"
      v-model="selectedPath"
      mode="storage"
      :account-id="selectedAccountId"
      :fixed-root="fixedRoot"
      :initial-path="initialPath"
      :selection-enabled="false"
      :allow-create="false"
      :allow-delete="false"
    />
    <ElEmpty v-else-if="!accounts.length" description="暂无支持备份浏览的已授权存储空间" :image-size="72" />
    <template #footer><ElButton @click="visible = false">关闭</ElButton></template>
  </ElDialog>
</template>

<style scoped>
:global(.backup-browser-dialog) { display: flex; flex-direction: column; max-width: 900px; max-height: 86vh; overflow: hidden; }
:global(.backup-browser-dialog .el-dialog__body) { min-height: 0; overflow-y: auto; }
.browser-toolbar { display: flex; align-items: center; gap: 10px; margin-bottom: 16px; min-width: 0; }
.browser-toolbar code { margin-left: auto; color: var(--muted); font: 12px var(--font-mono); overflow-wrap: anywhere; }
.account-select { width: min(260px, 45vw); }
@media (max-width: 767px) {
  :global(.backup-browser-dialog) { width: calc(100vw - 24px) !important; max-width: none; max-height: 92dvh; }
  .browser-toolbar { flex-wrap: wrap; }
  .browser-toolbar code { flex-basis: 100%; margin-left: 28px; }
}
</style>
