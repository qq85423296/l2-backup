<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage } from 'element-plus'
import { Download, FolderOpened, Position, Refresh } from '@element-plus/icons-vue'
import PageHeader from '../../components/PageHeader.vue'
import PanelCard from '../../components/PanelCard.vue'
import StatusTag from '../../components/StatusTag.vue'
import TableToolbar from '../../components/TableToolbar.vue'
import BaseDrawer from '../../components/BaseDrawer.vue'
import { useMediaQuery } from '../../composables/useMediaQuery'
import { mockInfo, mockSuccess } from '../../utils/prototype'
import { workspaceState, type RecoveryItem } from '../../stores/workspace'
import { isRealMode } from '../../config/runtime'
import { apiFetch } from '../../services/api'
import { refreshWorkspace } from '../../stores/live'
import { statusLabel } from '../../utils/status-label'
import { formatDateTime } from '../../utils/format'
import {
  batchNeedsWholeBatch,
  batchObjectList,
  buildDownloadPayload,
  downloadRestorePath,
  downloadRootMissingReason,
} from '../../utils/download-restore'

const route = useRoute()
const isMobile = useMediaQuery('(max-width: 767px)')
const search = ref('')
const statusFilter = ref('全部状态')
const taskFilter = ref('全部任务')
const refreshing = ref(false)
const selected = ref<RecoveryItem | null>(null)
const drawerOpen = ref(false)

/* 执行还原向导状态 */
const wizardVisible = ref(false)
const wizardStep = ref(0)
const wizardSubmitting = ref(false)
const wizardError = ref('')
const wizard = reactive({
  taskId: '',
  batchId: '',
  targetNodeId: '',
  targetPath: '',
  /** 已选云端对象 id 列表（严格白名单来自 objects；不传 = 整批）。 */
  objectIds: [] as string[],
  confirmed: false,
})
let wizardSequence = 0

const recovery = computed(() => workspaceState.recovery)
const taskOptions = computed(() => ['全部任务', ...Array.from(new Set(recovery.value.map(item => item.taskName)))])
const statuses = computed(() => ['全部状态', ...new Set(recovery.value.map(item => item.status))])
const filteredRecovery = computed(() => {
  const keyword = search.value.trim().toLowerCase()
  return recovery.value.filter((item) => {
    const matchesKeyword = !keyword || `${item.id} ${item.versionId} ${item.taskName} ${item.targetNode} ${item.path}`.toLowerCase().includes(keyword)
    const matchesStatus = statusFilter.value === '全部状态' || item.status === statusFilter.value
    const matchesTask = taskFilter.value === '全部任务' || item.taskName === taskFilter.value
    return matchesKeyword && matchesStatus && matchesTask
  })
})

/** 任务选择列表：含已删除任务（其批次仍可下载）。 */
const selectableTasks = computed(() => {
  const byId = new Map<string, { id: string; name: string; deleted: boolean }>()
  for (const version of workspaceState.versions) {
    if (!byId.has(version.taskId)) {
      byId.set(version.taskId, { id: version.taskId, name: version.taskName, deleted: Boolean((version as { taskDeleted?: boolean }).taskDeleted) })
    }
  }
  return [...byId.values()]
})
const wizardTaskId = computed({
  get: () => wizard.taskId,
  set: (value: string) => {
    wizard.taskId = value
    wizard.batchId = ''
    wizard.objectIds = []
  },
})
/** 所选任务的备份批次。 */
const taskBatches = computed(() => workspaceState.versions.filter(version => version.taskId === wizard.taskId))
const selectedBatch = computed(() => taskBatches.value.find(version => version.id === wizard.batchId) ?? null)
const batchFiles = computed(() => {
  const batch = selectedBatch.value
  if (!batch) return []
  return batchObjectList(batch)
})
/** 对象清单不完整时禁止单选文件，只能整批下载。 */
const fileSelectionAvailable = computed(() => {
  const batch = selectedBatch.value
  if (!batch) return false
  return !batchNeedsWholeBatch(batch)
})
/** 可选目标节点：原任务所属节点在线时默认且仅列该节点；否则可选当前用户其他可用在线节点。 */
const targetNodes = computed(() => {
  const batch = selectedBatch.value
  const originalNode = batch ? workspaceState.nodes.find(node => node.id === batch.nodeId) : null
  if (originalNode && originalNode.status === '在线') return [originalNode]
  const online = workspaceState.nodes.filter(node => node.status === '在线')
  if (originalNode) return [originalNode, ...online.filter(node => node.id !== originalNode.id)]
  return online
})
const targetNode = computed(() => workspaceState.nodes.find(node => node.id === wizard.targetNodeId) ?? null)
const downloadRoot = computed(() => targetNode.value?.downloadRoot || '')
const downloadDirReady = computed(() => Boolean(downloadRoot.value))

function downloadStatusText(item: RecoveryItem) {
  const known: Record<string, string> = {
    QUEUED: '排队中', PENDING: '排队中', RUNNING: '下载中', DOWNLOADING: '下载中',
    VERIFYING: '校验中', SUCCEEDED: '已完成', FAILED: '失败', CANCELLED: '已取消',
  }
  const key = (item as { statusCode?: string }).statusCode || ''
  if (known[key]) return known[key]
  return item.status || '排队中'
}
function downloadStatusTone(item: RecoveryItem) {
  const status = downloadStatusText(item)
  if (status === '已完成') return 'success' as const
  if (status === '失败') return 'danger' as const
  if (status === '已取消') return 'neutral' as const
  return 'info' as const
}

function errorMessage(error: unknown, fallback: string) {
  return error instanceof Error ? error.message : fallback
}
function openDetail(item: RecoveryItem) {
  selected.value = item
  drawerOpen.value = true
}
async function refreshList() {
  if (!isRealMode) {
    refreshing.value = true
    window.setTimeout(() => { refreshing.value = false; mockSuccess('已刷新下载还原 DEMO 快照') }, 450)
    return
  }
  refreshing.value = true
  try {
    await refreshWorkspace()
    if (selected.value) selected.value = workspaceState.recovery.find(entry => entry.id === selected.value?.id) ?? null
    ElMessage.success('已刷新下载还原记录')
  } catch (error) {
    ElMessage.error(errorMessage(error, '刷新下载还原记录失败'))
  } finally {
    refreshing.value = false
  }
}

function openWizard() {
  const sequence = ++wizardSequence
  wizardStep.value = 0
  wizardError.value = ''
  wizard.confirmed = false
  const queryTask = typeof route.query.task === 'string' ? route.query.task : ''
  const queryBatch = typeof route.query.batch === 'string' ? route.query.batch : ''
  const task = queryTask || selectableTasks.value[0]?.id || ''
  wizardTaskId.value = task
  wizard.batchId = queryBatch || (queryTask ? '' : taskBatches.value[0]?.id || '')
  wizard.objectIds = []
  const batch = taskBatches.value.find(version => version.id === wizard.batchId)
  wizard.targetNodeId = batch ? batch.nodeId : (workspaceState.nodes.find(node => node.status === '在线')?.id || '')
  wizard.targetPath = ''
  wizardVisible.value = true
  if (sequence !== wizardSequence) return
  if (queryTask && !queryBatch) wizardStep.value = 0
  else if (queryBatch) wizardStep.value = 1
}
function batchFileName(version: (typeof workspaceState.versions)[number]) {
  return version.packagePath?.split('/').pop() || version.id
}

async function submitDownload() {
  const batch = selectedBatch.value
  const node = targetNode.value
  if (!batch || !node || wizardSubmitting.value) return
  if (!downloadDirReady.value) {
    wizardError.value = downloadRootMissingReason(node.name)
    return
  }
  wizard.confirmed = true
  wizardError.value = ''
  wizardSubmitting.value = true
  const sequence = wizardSequence
  try {
    if (isRealMode) {
      // files 严格使用云端对象白名单 [{objectId}]；未选择 = 整批（local-fs 按 descriptor 展开，
      // 旧多对象快照缺失时服务端会以 OBJECT_LOCATION_REQUIRED 拒绝伪清单）。
      const payload = buildDownloadPayload(batch.id, node.id, {
        objectIds: wizard.objectIds,
        targetPath: wizard.targetPath,
      })
      await apiFetch(downloadRestorePath(batch.id), {
        method: 'POST',
        headers: { 'Idempotency-Key': `download-${batch.id}-${Date.now()}` },
        json: payload,
      })
      ElMessage.success('下载还原请求已受理，进度见列表')
      wizardVisible.value = false
      await refreshList().catch(() => undefined)
      return
    }
    workspaceState.recovery.unshift({
      id: `DEMO-DL-${Date.now()}`,
      versionId: batch.id,
      versionLabel: `${formatDateTime(batch.createdAt)} · ${batch.verification}`,
      taskName: batch.taskName,
      targetNodeId: node.id,
      targetNode: node.name,
      path: `${downloadRoot.value}/${batch.id}`,
      status: '下载中',
      tone: 'info',
      startedAt: formatDateTime(new Date().toISOString()),
      finishedAt: '',
      operator: '演示·周启',
      reviewed: false,
      operation: 'download',
      files: wizard.objectIds.length ? batchObjectList(batch).filter(o => wizard.objectIds.includes(o.id)).map(o => o.name) : [batchFileName(batch)],
      checks: [],
      timeline: [],
    })
    wizardVisible.value = false
    mockSuccess('已创建 DEMO 下载请求')
  } catch (error) {
    if (sequence === wizardSequence) wizardError.value = errorMessage(error, '创建下载还原请求失败')
  } finally {
    if (sequence === wizardSequence) wizardSubmitting.value = false
  }
}

let pollTimer: number | undefined
let polling = false
onMounted(() => {
  if (route.query.task || route.query.batch) openWizard()
  if (isRealMode) {
    pollTimer = window.setInterval(async () => {
      if (polling || !workspaceState.recovery.some(entry => ['排队中', '下载中', '校验中', '等待节点受理'].includes(entry.status))) return
      polling = true
      try {
        await refreshWorkspace()
        if (selected.value) selected.value = workspaceState.recovery.find(entry => entry.id === selected.value?.id) ?? null
      } catch { /* 自动轮询失败保留当前快照 */ } finally { polling = false }
    }, 3000)
  }
})
onBeforeUnmount(() => {
  wizardSequence += 1
  if (pollTimer !== undefined) window.clearInterval(pollTimer)
})
</script>

<template>
  <div class="recovery-page">
    <PageHeader title="恢复中心">
      <template #actions>
        <ElButton :icon="Refresh" :loading="refreshing" @click="refreshList">刷新</ElButton>
        <ElButton type="primary" :icon="Download" data-testid="open-download-wizard" @click="openWizard">执行还原</ElButton>
      </template>
    </PageHeader>

    <PanelCard title="下载还原记录" flush>
      <TableToolbar v-model:search="search" placeholder="搜索任务、批次、节点或目录" :refreshing="refreshing" @refresh="refreshList">
        <template #filters>
          <ElSelect v-model="taskFilter" aria-label="按任务筛选"><ElOption v-for="task in taskOptions" :key="task" :label="task" :value="task" /></ElSelect>
          <ElSelect v-model="statusFilter" aria-label="按还原状态筛选"><ElOption v-for="status in statuses" :key="status" :label="status" :value="status" /></ElSelect>
        </template>
      </TableToolbar>
      <ElTable :data="filteredRecovery" row-key="id">
        <ElTableColumn label="任务名称" min-width="180" show-overflow-tooltip prop="taskName" />
        <ElTableColumn label="备份批次" min-width="170" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ row.versionLabel }}</span></template></ElTableColumn>
        <ElTableColumn label="备份文件" min-width="180" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ (row.files && row.files.length) ? row.files.join('；') : row.versionId }}</span></template></ElTableColumn>
        <ElTableColumn label="目标节点" min-width="140" prop="targetNode" />
        <ElTableColumn label="下载目录" min-width="220" show-overflow-tooltip><template #default="{ row }"><code class="cell-main code-text">{{ row.path }}</code></template></ElTableColumn>
        <ElTableColumn label="还原状态" width="110"><template #default="{ row }"><StatusTag :status="downloadStatusText(row)" :type="downloadStatusTone(row)" /></template></ElTableColumn>
        <ElTableColumn label="开始 / 完成时间" width="180"><template #default="{ row }"><span class="cell-main">{{ row.startedAt || '—' }}</span><span class="cell-sub">{{ row.finishedAt || '进行中' }}</span></template></ElTableColumn>
        <ElTableColumn label="操作" width="100" :fixed="isMobile ? false : 'right'"><template #default="{ row }"><div class="table-actions"><ElButton text type="primary" @click="openDetail(row)">详情</ElButton></div></template></ElTableColumn>
        <template #empty><ElEmpty description="暂无下载还原记录" :image-size="72" /></template>
      </ElTable>
      <div class="pagination-bar"><span>共 {{ filteredRecovery.length }} 条还原记录</span></div>
    </PanelCard>

    <BaseDrawer v-model="drawerOpen" :title="selected ? `还原详情 · ${selected.id}` : '还原详情'">
      <template v-if="selected">
        <div class="drawer-tags"><StatusTag :status="downloadStatusText(selected)" :type="downloadStatusTone(selected)" /></div>
        <dl class="description-grid detail-section">
          <div class="description-item"><dt>任务名称</dt><dd>{{ selected.taskName }}</dd></div>
          <div class="description-item"><dt>备份批次</dt><dd>{{ selected.versionLabel }}</dd></div>
          <div class="description-item"><dt>目标节点</dt><dd>{{ selected.targetNode }}</dd></div>
          <div class="description-item"><dt>下载目录</dt><dd><code class="code-text">{{ selected.path }}</code></dd></div>
          <div class="description-item"><dt>开始时间</dt><dd>{{ selected.startedAt || '—' }}</dd></div>
          <div class="description-item"><dt>完成时间</dt><dd>{{ selected.finishedAt || '进行中' }}</dd></div>
          <div class="description-item"><dt>备份文件</dt><dd>{{ (selected.files && selected.files.length) ? selected.files.join('；') : selected.versionId }}</dd></div>
          <div class="description-item"><dt>完整路径</dt><dd><code class="code-text">{{ selected.path }}</code></dd></div>
        </dl>
        <ElAlert v-if="downloadStatusText(selected) === '失败'" type="error" :closable="false" show-icon title="下载失败；详情目录中的失败原因由服务端回执写入，可稍后重试。" />
      </template>
      <template #footer><ElButton @click="drawerOpen = false">关闭</ElButton></template>
    </BaseDrawer>

    <ElDialog v-model="wizardVisible" title="执行还原" :width="isMobile ? '94%' : '640px'" :close-on-click-modal="false" class="download-wizard-dialog">
      <ElSteps :active="wizardStep" align-center class="wizard-steps">
        <ElStep title="选择批次" />
        <ElStep title="确认下载位置" />
      </ElSteps>
      <div v-if="wizardStep === 0" class="wizard-panel">
        <ElForm label-position="top">
          <ElFormItem label="备份任务" required>
            <ElSelect v-model="wizardTaskId" class="full-width" aria-label="备份任务">
              <ElOption v-for="task in selectableTasks" :key="task.id" :label="task.deleted ? `${task.name}（已删除任务）` : task.name" :value="task.id" />
            </ElSelect>
          </ElFormItem>
          <ElFormItem label="备份批次" required>
            <ElSelect v-model="wizard.batchId" class="full-width" aria-label="备份批次">
              <ElOption v-for="batch in taskBatches" :key="batch.id" :label="`${formatDateTime(batch.createdAt)} · ${batch.verification} · ${batch.size}`" :value="batch.id" />
            </ElSelect>
          </ElFormItem>
          <ElFormItem v-if="fileSelectionAvailable && batchFiles.length > 1" label="备份文件（可多选，默认整批）">
            <ElCheckboxGroup v-model="wizard.objectIds" class="file-check-list">
              <ElCheckbox v-for="object in batchFiles" :key="object.id" :value="object.id" :label="object.name" class="file-check" />
            </ElCheckboxGroup>
          </ElFormItem>
          <ElAlert v-if="selectedBatch && !fileSelectionAvailable" type="warning" :closable="false" show-icon class="wizard-note" :title="`该批次的对象清单不完整（${selectedBatch.objectLocationReason || '中心缺少该旧多对象批次的快照'}）；只能整批下载，不支持按文件选择。`" />
        </ElForm>
        <p v-if="selectedBatch" class="form-note">批次对象 {{ batchFiles.length > 1 ? `${batchFiles.length} 个对象` : batchFiles[0]?.name || batchFileName(selectedBatch) }} · 大小 {{ selectedBatch.size }} · 核验 {{ selectedBatch.verification }}；文件选择使用云端对象白名单，绝不解包。</p>
      </div>
      <div v-else class="wizard-panel">
        <ElForm label-position="top">
          <ElFormItem label="目标节点" required>
            <ElSelect v-model="wizard.targetNodeId" class="full-width" aria-label="目标节点">
              <ElOption v-for="node in targetNodes" :key="node.id" :label="node.name" :value="node.id" />
            </ElSelect>
          </ElFormItem>
          <ElFormItem v-if="downloadDirReady" label="批次下载子目录（可选，默认使用批次 ID）">
            <ElInput v-model="wizard.targetPath" placeholder="留空则在下载根下为每个批次建立独立子目录" />
          </ElFormItem>
        </ElForm>
        <ElAlert v-if="downloadDirReady" type="info" :closable="false" show-icon :title="`文件将下载到节点「${targetNode?.name}」的备份下载目录：${downloadRoot}。下载完成后保留原文件名，你自行解压和处理。`" />
        <ElAlert v-else type="warning" :closable="false" show-icon :title="`节点 ${targetNode?.name || '未选择'} 尚未上报可写的备份下载目录。请在该节点本机配置下载根目录（须在备份源扫描范围以外），等待节点上报后再执行。`" />
        <ElCheckbox v-model="wizard.confirmed" :disabled="!downloadDirReady">我确认下载到上述目录</ElCheckbox>
      </div>
      <ElAlert v-if="wizardError" :title="wizardError" type="error" :closable="false" show-icon class="wizard-error" />
      <template #footer>
        <ElButton :disabled="wizardSubmitting" @click="wizardVisible = false">取消</ElButton>
        <ElButton v-if="wizardStep === 1" :disabled="wizardSubmitting" @click="wizardStep = 0">上一步</ElButton>
        <ElButton v-if="wizardStep === 0" type="primary" :disabled="!wizard.taskId || !wizard.batchId" @click="wizardStep = 1">下一步</ElButton>
        <ElButton v-if="wizardStep === 1" type="primary" :loading="wizardSubmitting" :disabled="!downloadDirReady || !wizard.confirmed" data-testid="submit-download" @click="submitDownload">执行还原</ElButton>
      </template>
    </ElDialog>
  </div>
</template>

<style scoped>
.page-alert { margin-bottom: 20px; }
.wizard-steps { margin-bottom: 24px; }
.wizard-panel { max-width: 640px; margin: 0 auto; }
.full-width { width: 100%; }
.file-check-list { display: flex; flex-direction: column; gap: 4px; max-height: 220px; overflow-y: auto; }
.file-check { height: auto; }
.wizard-error { margin-top: 16px; }
.drawer-tags { display: flex; gap: 8px; }
.detail-section { margin-top: 16px; }
@media (max-width: 767px) {
  .download-wizard-dialog .el-dialog__footer { display: flex; flex-wrap: wrap; gap: 8px; }
  .download-wizard-dialog .el-dialog__footer .el-button { min-height: 44px; margin-left: 0; }
}
</style>
