<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { Delete, FolderOpened, Link, Plus, RefreshRight } from '@element-plus/icons-vue'
import PageHeader from '../../components/PageHeader.vue'
import PanelCard from '../../components/PanelCard.vue'
import StatusTag from '../../components/StatusTag.vue'
import TableToolbar from '../../components/TableToolbar.vue'
import BaseDrawer from '../../components/BaseDrawer.vue'
import StorageAccountCreateDialog from '../../components/StorageAccountCreateDialog.vue'
import DirectoryPicker from '../../components/DirectoryPicker.vue'
import StorageAuthorizationDialog from '../../components/StorageAuthorizationDialog.vue'
import { workspaceState, type StorageAccount } from '../../stores/workspace'
import { useMediaQuery } from '../../composables/useMediaQuery'
import { mockSuccess } from '../../utils/prototype'
import { statusLabel } from '../../utils/status-label'
import { ElMessage } from 'element-plus'
import { isRealMode } from '../../config/runtime'
import { liveState, refreshWorkspace } from '../../stores/live'
import { deleteStorageAccount as deleteStorageAccountApi, getResourceDeletion, storageOperationError, type ProviderItem } from '../../services/storage'
import { ensureProviderCatalog, isAccountAuthorizedStatus, providerCatalogCache, resolveAccountProviderUi } from '../../services/provider-catalog'

type AuthorizationTarget = { id: string; name: string; provider: string; providerName: string; authorizationId?: string | null }
type ResourceDeletion = {
  deletionId: string
  status: string
  error?: string | { code?: string; message?: string } | null
}
type ResourceDeletionResult = ResourceDeletion | { deletion: ResourceDeletion }

const router = useRouter()
const isMobile = useMediaQuery('(max-width: 767px)')
const search = ref('')
const refreshing = ref(false)
const createVisible = ref(false)
const authVisible = ref(false)
const authorizationAccount = ref<AuthorizationTarget | null>(null)
const deleteVisible = ref(false)
const deleteAccount = ref<StorageAccount | null>(null)
const deletion = ref<ResourceDeletion | null>(null)
const deleteError = ref('')
const deleting = ref(false)
const localBrowseVisible = ref(false)
const localBrowseAccount = ref<StorageAccount | null>(null)
const localBrowsePath = ref('')
const localBrowseNodeId = ref('')
let deletionTimer: number | undefined
let deletionAttempts = 0
let deletionSequence = 0

const storagePermissionNotice = computed(() => '')
const filteredAccounts = computed(() => workspaceState.accounts.filter(account => `${account.name} ${account.root}`.toLowerCase().includes(search.value.trim().toLowerCase())))
const linkedTasks = computed(() => deleteAccount.value
  ? workspaceState.tasks.filter(task => task.targetAccountId === deleteAccount.value?.id)
  : [])
const deletionPending = computed(() => ['PENDING', 'RUNNING'].includes(deletion.value?.status || ''))
const deletionBusy = computed(() => deleting.value || (deletionPending.value && !deleteError.value))
const deletionStatusText = computed(() => {
  if (deleting.value && !deletion.value) return '正在创建删除请求'
  const status = deletion.value?.status
  if (!status) return '等待确认'
  return ({
    PENDING: '等待联动删除',
    RUNNING: '正在联动删除',
    SUCCEEDED: '删除已完成',
    FAILED: '删除失败',
    EXPIRED: '删除记录已过期',
    UNKNOWN: '删除结果未知',
  } as Record<string, string>)[status] || statusLabel(status)
})

function errorMessage(error: unknown, fallback: string) {
  return error instanceof Error ? error.message : fallback
}
function resourceDeletionOf(result: ResourceDeletionResult): ResourceDeletion {
  return 'deletion' in result ? result.deletion : result
}
function isCloudAccountAuthorized(account: StorageAccount) {
  return isAccountAuthorizedStatus(account.accountStatus || account.status)
}
/** Provider 行为：优先账号内嵌元数据，其次目录快照；缺失时按通用外部插件默认值处理。 */
function providerUiOf(account: StorageAccount) {
  return resolveAccountProviderUi(account, providerCatalogCache())
}
function isAccountHealthy(account: StorageAccount) {
  if (!isRealMode) return account.status === '授权有效'
  const ui = providerUiOf(account)
  return ui.requiresInteractiveAuth ? isCloudAccountAuthorized(account) : true
}
function displayAccountStatus(account: StorageAccount) {
  if (!isRealMode) return account.status
  const status = account.accountStatus || account.status
  return ({
    'manual-test-ready': '已授权',
    active: '已授权',
    'pending-authorization': '待云盘授权',
    'pending-node': '待云盘授权',
    'pending-validation': '待服务端确认',
  } as Record<string, string>)[status] || statusLabel(status)
}
function fixedBackupDirectory(account: StorageAccount) {
  return account.fixedBackupDirectory || account.namePath || account.root || '/'
}
/** 类型显示名：账号 DTO 提供的 Provider 名称优先，其次为目录快照中的类型名。 */
function providerTypeLabel(account: StorageAccount) {
  return account.providerName || providerUiOf(account).displayName || '存储类型'
}
function authorizationTarget(account: StorageAccount): AuthorizationTarget {
  return {
    id: account.id,
    name: account.name,
    provider: account.provider,
    providerName: providerTypeLabel(account),
    authorizationId: account.authorizationId,
  }
}

function openCreate() {
  if (storagePermissionNotice.value) { ElMessage.warning(storagePermissionNotice.value); return }
  createVisible.value = true
  void ensureProviderCatalog().catch(() => undefined)
}
function openAuthorization(account: StorageAccount) {
  // 授权入口由 Provider 元数据推导；无交互授权的类型不显示该操作。
  if (!providerUiOf(account).requiresInteractiveAuth) return
  if (storagePermissionNotice.value) { ElMessage.warning(storagePermissionNotice.value); return }
  authorizationAccount.value = authorizationTarget(account)
  authVisible.value = true
}
function openWorkspace(account: StorageAccount) {
  const ui = providerUiOf(account)
  if (isRealMode && ui.requiresInteractiveAuth && !isCloudAccountAuthorized(account)) {
    openAuthorization(account)
    return
  }
  if (isRealMode && !ui.serverManagedTarget) {
    const nodeId = account.nodeIds?.[0]
    if (!nodeId) { ElMessage.warning('该本地存储空间尚未绑定节点，无法浏览目录'); return }
    localBrowseAccount.value = account
    localBrowseNodeId.value = nodeId
    localBrowsePath.value = ''
    localBrowseVisible.value = true
    return
  }
  void router.push({ name: 'cloud-workspace', params: { accountId: account.id } })
}
async function handleAccountCreated(account: Record<string, unknown>, createdProvider?: ProviderItem) {
  const accountId = typeof account.id === 'string' ? account.id : ''
  const providerId = typeof account.provider === 'string' ? account.provider : (createdProvider?.driver ?? '')
  const providerName = createdProvider?.name || '存储类型'
  if (!accountId) {
    ElMessage.error('存储空间已提交，但响应缺少账号 ID，无法继续授权；请刷新服务端快照。')
    return
  }
  try {
    await refreshWorkspace()
    ElMessage.success(`${providerName}存储空间已创建${createdProvider?.authMode === 'local-path' ? '' : '，请继续完成授权'}`)
  } catch (error) {
    ElMessage.warning(`存储空间已创建，但列表刷新失败：${errorMessage(error, '请稍后手动刷新')}`)
  }
  // 目录里已知的 Provider 元数据决定是否直接进入授权流程。
  let requiresAuth: boolean
  if (createdProvider) {
    requiresAuth = resolveAccountProviderUi({ provider: providerId }, providerCatalogCache()).requiresInteractiveAuth
  } else {
    try {
      const catalog = await ensureProviderCatalog()
      requiresAuth = resolveAccountProviderUi({ provider: providerId }, catalog).requiresInteractiveAuth
    } catch {
      requiresAuth = true
    }
  }
  if (!requiresAuth) return
  const existing: StorageAccount | undefined = workspaceState.accounts.find(item => item.id === accountId)
  if (existing) {
    authorizationAccount.value = authorizationTarget(existing)
  } else {
    authorizationAccount.value = {
      id: accountId,
      name: typeof account.name === 'string' ? account.name : '存储空间',
      provider: providerId,
      providerName: createdProvider?.name || '存储类型',
      authorizationId: typeof account.authorizationId === 'string' ? account.authorizationId : null,
    }
  }
  authVisible.value = true
}
async function handleAuthorizationSucceeded(accountId: string) {
  try {
    await refreshWorkspace()
    const current = workspaceState.accounts.find(account => account.id === accountId)
    if (current && authorizationAccount.value?.id === accountId) authorizationAccount.value = authorizationTarget(current)
    ElMessage.success(`${authorizationAccount.value?.providerName || '存储类型'}授权成功，存储账号已激活`)
  } catch (error) {
    ElMessage.warning(`授权已确认，但工作区快照刷新失败：${errorMessage(error, '请稍后手动刷新')}`)
  }
}
async function refresh() {
  if (!isRealMode) {
    refreshing.value = true
    window.setTimeout(() => { refreshing.value = false; mockSuccess('已刷新存储 DEMO 状态') }, 450)
    return
  }
  refreshing.value = true
  try {
    await refreshWorkspace()
    if (authorizationAccount.value) {
      const current = workspaceState.accounts.find(account => account.id === authorizationAccount.value?.id)
      if (current) authorizationAccount.value = authorizationTarget(current)
    }
    ElMessage.success('已刷新真实存储快照')
  } catch (error) {
    ElMessage.error(errorMessage(error, '刷新真实存储快照失败'))
  } finally {
    refreshing.value = false
  }
}

function clearDeletionTimer() {
  if (deletionTimer !== undefined) window.clearTimeout(deletionTimer)
  deletionTimer = undefined
}
function startDelete(account: StorageAccount) {
  if (storagePermissionNotice.value) { ElMessage.warning(storagePermissionNotice.value); return }
  if (deletionBusy.value) return
  deletionSequence += 1
  clearDeletionTimer()
  deletionAttempts = 0
  deleteAccount.value = account
  deletion.value = null
  deleteError.value = ''
  deleting.value = false
  deleteVisible.value = true
}
function closeDelete() {
  if (deletionBusy.value) return
  deletionSequence += 1
  clearDeletionTimer()
  deleteVisible.value = false
  deleting.value = false
}
function scheduleDeletionPoll(deletionId: string, sequence: number) {
  clearDeletionTimer()
  if (deletionAttempts >= 120) {
    deleteError.value = `删除 ${deletionId} 等待超时；不会将未完成状态当作成功，可使用同一删除记录重新检查。`
    return
  }
  deletionTimer = window.setTimeout(() => {
    deletionTimer = undefined
    void pollDeletion(deletionId, sequence)
  }, 1500)
}
async function finishDeletion(accountId: string, sequence: number) {
  try {
    await refreshWorkspace()
    if (sequence !== deletionSequence) return
    if (authorizationAccount.value?.id === accountId) {
      authorizationAccount.value = null
      authVisible.value = false
    }
    ElMessage.success('存储空间及其关联任务、版本已完成联动删除；源文件未被删除')
  } catch (error) {
    ElMessage.warning(`删除已确认，但快照刷新失败：${errorMessage(error, '请稍后手动刷新')}`)
  } finally {
    if (sequence === deletionSequence) deleteVisible.value = false
  }
}
async function handleDeletion(current: ResourceDeletion, accountId: string, sequence: number) {
  if (sequence !== deletionSequence) return
  deletion.value = current
  deleteError.value = ''
  if (['PENDING', 'RUNNING'].includes(current.status)) {
    deletionAttempts += 1
    scheduleDeletionPoll(current.deletionId, sequence)
    return
  }
  if (current.status === 'SUCCEEDED') {
    await finishDeletion(accountId, sequence)
    return
  }
  deleteError.value = storageOperationError(current.error) || (current.status === 'UNKNOWN'
    ? '删除结果未知，存储空间与关联资源会继续保留；请使用同一 deletionId 核查。'
    : current.status === 'EXPIRED' ? '删除记录已过期，请核查服务端状态。' : '存储空间联动删除失败，资源仍保留。')
}
async function pollDeletion(deletionId: string, sequence: number) {
  const accountId = deleteAccount.value?.id
  if (!accountId || sequence !== deletionSequence || deleting.value) return
  deleting.value = true
  try {
    const current = resourceDeletionOf(await getResourceDeletion(deletionId))
    if (sequence !== deletionSequence) return
    await handleDeletion(current, accountId, sequence)
  } catch (error) {
    if (sequence === deletionSequence) deleteError.value = errorMessage(error, '读取删除进度失败')
  } finally {
    if (sequence === deletionSequence) deleting.value = false
  }
}
async function confirmDelete() {
  const account = deleteAccount.value
  if (!account || deletionBusy.value) return
  const sequence = deletionSequence
  deleting.value = true
  deleteError.value = ''
  try {
    const current = resourceDeletionOf(await deleteStorageAccountApi(account.id))
    if (sequence !== deletionSequence) return
    await handleDeletion(current, account.id, sequence)
  } catch (error) {
    if (sequence === deletionSequence) deleteError.value = errorMessage(error, '创建存储空间删除请求失败')
  } finally {
    if (sequence === deletionSequence) deleting.value = false
  }
}
function recheckDeletion() {
  const current = deletion.value
  if (!current || deleting.value) return
  deletionAttempts = 0
  deleteError.value = ''
  void pollDeletion(current.deletionId, deletionSequence)
}
onMounted(() => {
  if (isRealMode) void ensureProviderCatalog().catch(() => undefined)
})
onBeforeUnmount(() => {
  deletionSequence += 1
  clearDeletionTimer()
})
</script>

<template>
  <div>
    <PageHeader title="存储空间">
      <template #actions>
        <ElTooltip v-if="isRealMode" :disabled="!storagePermissionNotice" :content="storagePermissionNotice"><span><ElButton type="primary" :icon="Plus" :disabled="Boolean(storagePermissionNotice)" @click="openCreate">添加存储空间</ElButton></span></ElTooltip>
        <ElButton :icon="RefreshRight" :loading="refreshing" @click="refresh">{{ isRealMode ? '刷新授权状态' : '检查授权状态' }}</ElButton>
      </template>
    </PageHeader>

    <PanelCard flush>
      <TableToolbar v-model:search="search" placeholder="搜索存储空间名称或目录" :refreshing="refreshing" @refresh="refresh" />
      <ElTable :data="filteredAccounts">
        <ElTableColumn label="名称" min-width="200" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ row.name }}</span></template></ElTableColumn>
        <ElTableColumn label="类型" width="120"><template #default="{ row }"><span class="provider-type" data-testid="storage-provider-type">{{ providerTypeLabel(row) }}</span></template></ElTableColumn>
        <ElTableColumn label="授权状态" width="130"><template #default="{ row }"><StatusTag :status="displayAccountStatus(row)" :type="row.tone" /></template></ElTableColumn>
        <ElTableColumn label="已用 / 总存储" width="160"><template #default="{ row }"><span class="cell-main">{{ isRealMode ? '未上报' : row.quota }}</span></template></ElTableColumn>
        <ElTableColumn label="固定备份目录" min-width="220" show-overflow-tooltip><template #default="{ row }"><code class="storage-path">{{ isRealMode ? fixedBackupDirectory(row) : row.root }}</code></template></ElTableColumn>
        <ElTableColumn label="操作" :width="isRealMode ? 320 : 110" :fixed="isMobile ? false : 'right'">
          <template #default="{ row }"><div class="table-actions">
            <ElButton text type="primary" :icon="FolderOpened" data-testid="manage-storage" @click="openWorkspace(row)">目录</ElButton>
            <template v-if="isRealMode">
              <ElButton v-if="providerUiOf(row).requiresInteractiveAuth && !isCloudAccountAuthorized(row)" text type="primary" :icon="Link" @click="openAuthorization(row)">继续授权</ElButton>
              <ElButton text type="danger" :icon="Delete" :disabled="deletionBusy" :loading="deleting && deleteAccount?.id === row.id" @click="startDelete(row)">删除</ElButton>
            </template>
          </div></template>
        </ElTableColumn>
        <template #empty><ElEmpty description="没有匹配的存储空间" :image-size="72" /></template>
      </ElTable>
      <div class="pagination-bar"><span>共 {{ filteredAccounts.length }} 个存储空间</span></div>
    </PanelCard>

    <ElDialog v-model="deleteVisible" title="删除存储空间" :width="isMobile ? '94%' : '580px'" :close-on-click-modal="false" :close-on-press-escape="!deletionBusy" :show-close="!deletionBusy" append-to-body class="storage-delete-dialog" @close="closeDelete">
      <template v-if="deleteAccount">
        <ElAlert title="删除存储空间会联动删除关联备份任务及其版本。所有云端删除确认后，中心才会隐藏这些资源；失败或结果未知时会保留资源与错误。" type="warning" :closable="false" show-icon />
        <dl class="description-grid delete-account-summary">
          <div class="description-item"><dt>存储空间</dt><dd>{{ deleteAccount.name }}</dd></div>
          <div class="description-item"><dt>固定备份目录</dt><dd><code>{{ fixedBackupDirectory(deleteAccount) }}</code></dd></div>
        </dl>
        <section class="delete-linked">
          <h3>联动删除的任务（{{ linkedTasks.length }}）</h3>
          <ul v-if="linkedTasks.length" class="linked-task-list">
            <li v-for="task in linkedTasks" :key="task.id"><div><strong>{{ task.name }}</strong><code>{{ task.id }}</code></div><StatusTag :status="task.enabled ? '启用中' : '已暂停'" :type="task.enabled ? 'warning' : 'neutral'" /></li>
          </ul>
          <p v-else class="form-note">当前工作区快照中没有引用此存储空间的任务。</p>
          <p class="delete-impact">任务及其历史版本会按同一删除请求处理；活动运行、锁定版本或活动恢复会阻止完成。节点和源文件不会被删除。</p>
        </section>
        <div v-if="deletion || deleting" class="deletion-progress">
          <div><span>删除进度</span><code v-if="deletion">{{ deletion.deletionId }}</code></div>
          <StatusTag :status="deletionStatusText" :type="deletion?.status === 'SUCCEEDED' ? 'success' : deleteError ? 'danger' : 'info'" />
        </div>
        <ElAlert v-if="deletionPending && !deleteError" type="info" :closable="false" show-icon title="删除请求已受理，正在使用同一 deletionId 轮询；确认成功前不会刷新或乐观移除存储空间。" class="delete-progress-alert" />
        <ElAlert v-if="deleteError" type="error" :closable="false" show-icon :title="deleteError" class="delete-progress-alert" />
      </template>
      <template #footer>
        <ElButton :disabled="deletionBusy" @click="closeDelete">{{ deletion ? '关闭' : '取消' }}</ElButton>
        <ElButton v-if="deletion && !deletionBusy" :loading="deleting" @click="recheckDeletion">重新检查删除</ElButton>
        <ElButton v-if="!deletion" type="danger" :icon="Delete" :loading="deleting" :disabled="Boolean(storagePermissionNotice)" @click="confirmDelete">确认联动删除</ElButton>
      </template>
    </ElDialog>

    <BaseDrawer v-if="localBrowseVisible" v-model="localBrowseVisible" :title="localBrowseAccount?.name || '目录浏览'" subtitle="本机授权根目录下的实际内容" :width="isMobile ? '94%' : '760px'">
      <DirectoryPicker
        v-model="localBrowsePath"
        mode="source"
        :node-id="localBrowseNodeId"
        :roots="workspaceState.nodes.find(node => node.id === localBrowseNodeId)?.roots || []"
        :selection-enabled="false"
      />
      <template #footer><ElButton @click="localBrowseVisible = false">关闭</ElButton></template>
    </BaseDrawer>
    <StorageAccountCreateDialog v-if="isRealMode" v-model="createVisible" @created="handleAccountCreated" />
    <StorageAuthorizationDialog v-if="isRealMode" v-model="authVisible" :account="authorizationAccount" @succeeded="handleAuthorizationSucceeded" />
  </div>
</template>

<style scoped>
.storage-path { font-family: var(--font-mono); font-size: 12px; overflow-wrap: anywhere; }
.provider-type { color: var(--ink-secondary); font-size: 13px; font-weight: 600; }
.delete-account-summary { margin: 18px 0; }
.delete-account-summary code { overflow-wrap: anywhere; }
.delete-linked { margin-bottom: 16px; }
.delete-linked h3 { margin: 0 0 12px; font-size: 14px; }
.linked-task-list { display: flex; flex-direction: column; gap: 8px; margin: 0; padding: 0; list-style: none; }
.linked-task-list li { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; padding: 12px; background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 6px; }
.linked-task-list strong, .linked-task-list code { display: block; overflow-wrap: anywhere; }
.linked-task-list code { margin-top: 4px; color: var(--muted); font: 12px/1.5 var(--font-mono); }
.delete-impact { margin: 12px 0 0; color: var(--ink-secondary); font-size: 13px; line-height: 1.7; }
.deletion-progress { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; padding: 12px; background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 7px; }
.deletion-progress span, .deletion-progress code { display: block; }
.deletion-progress code { margin-top: 5px; color: var(--muted); font: 12px/1.5 var(--font-mono); overflow-wrap: anywhere; }
.delete-progress-alert { margin-top: 14px; }
@media (max-width: 767px) {
  .linked-task-list li, .deletion-progress { flex-direction: column; }
  :deep(.storage-delete-dialog .el-dialog__footer) { display: flex; flex-wrap: wrap; gap: 8px; }
  :deep(.storage-delete-dialog .el-dialog__footer .el-button) { min-height: 44px; margin-left: 0; }
}
</style>
