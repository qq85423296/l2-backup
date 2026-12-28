<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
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
import { formatBytes, formatDateTime } from '../../utils/format'
import {
  batchNeedsWholeBatch,
  batchObjectList,
  buildDownloadPayload,
  downloadRestorePath,
  downloadRootMissingReason,
} from '../../utils/download-restore'
import {
  ORIGINAL_RESTORE_MAX_PATHS,
  buildOriginalRestorePayload,
  createOriginalManifestLoader,
  createOriginalManifestState,
  createOriginalRestoreIdempotencyTracker,
  describeOriginalFiles,
  expandOriginalSelection,
  isOriginalRestoreOperation,
  manifestListLabelMap,
  originalFailedPaths,
  originalManifestPath,
  originalManifestUsableForBatch,
  originalRestoreErrorMessage,
  originalRestorePath,
  originalRestoreResultSummary,
  originalRestoreStatusText,
  originalRestoreStatusTone,
  originalTargetDir,
} from '../../utils/original-restore'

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
  /** 恢复方式：下载备份包（默认，保留旧流程）/ 恢复原文件（1.1.0，走明文清单）。 */
  mode: 'download' as 'download' | 'original',
  targetNodeId: '',
  targetPath: '',
  /** 已选云端对象 id 列表（严格白名单来自 objects；不传 = 整批）。 */
  objectIds: [] as string[],
  /** 已选明文清单原始路径（目录选择包含全部后代）。 */
  paths: [] as string[],
  confirmed: false,
})
let wizardSequence = 0

/* 原文件恢复：明文清单加载（切换批次/方式时丢弃过时结果）。 */
const manifestState = reactive(createOriginalManifestState())
const manifestLoader = createOriginalManifestLoader(
  batchId => apiFetch(originalManifestPath(batchId)),
  manifestState,
)
const manifestSearch = ref('')
const MANIFEST_PAGE_SIZE = 200
const manifestVisibleLimit = ref(MANIFEST_PAGE_SIZE)
const originalIdempotency = createOriginalRestoreIdempotencyTracker()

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
    if (value === wizard.taskId) return
    wizard.taskId = value
    wizard.batchId = ''
    wizard.objectIds = []
    wizard.paths = []
    wizard.targetPath = ''
    wizard.confirmed = false
    wizardError.value = ''
    manifestSearch.value = ''
    originalIdempotency.reset()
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
const targetNode = computed(() => targetNodes.value.find(node => node.id === wizard.targetNodeId) ?? null)
const downloadRoot = computed(() => targetNode.value?.downloadRoot || '')
const downloadDirReady = computed(() => Boolean(downloadRoot.value))
function defaultTargetNodeId(batch: (typeof workspaceState.versions)[number] | null): string {
  if (batch) {
    const originalNode = workspaceState.nodes.find(node => node.id === batch.nodeId)
    if (originalNode && targetNodes.value.some(node => node.id === originalNode.id)) return originalNode.id
  }
  return targetNodes.value[0]?.id || ''
}

/** 明文清单展示：搜索过滤后按页加载更多，跨页选择仍保留在 wizard.paths。 */
const filteredManifestEntries = computed(() => {
  const entries = manifestState.manifest?.entries ?? []
  const keyword = manifestSearch.value.trim().toLowerCase()
  if (!keyword) return entries
  return entries.filter(entry => entry.path.toLowerCase().includes(keyword))
})
const manifestLabelMap = computed(() => manifestListLabelMap(manifestState.manifest))
const manifestList = computed(() =>
  filteredManifestEntries.value.slice(0, manifestVisibleLimit.value).map(entry => ({
    path: entry.path,
    label: manifestLabelMap.value.get(entry.path) ?? '',
  })),
)
const manifestHasMore = computed(() => filteredManifestEntries.value.length > manifestVisibleLimit.value)
function loadMoreManifest() {
  manifestVisibleLimit.value += MANIFEST_PAGE_SIZE
}
const selectedPathSet = computed(() => new Set(wizard.paths))
const selectionAtLimit = computed(() => wizard.paths.length >= ORIGINAL_RESTORE_MAX_PATHS)
/** 选择展开统计：目录包含全部后代，交叠只计一次。 */
const selectionStats = computed(() => {
  if (!originalManifestUsableForBatch(manifestState, wizard.batchId)) return null
  const manifest = manifestState.manifest
  if (!manifest) return null
  return expandOriginalSelection(manifest, wizard.paths)
})
const selectionError = computed(() => (selectionStats.value && !selectionStats.value.ok ? selectionStats.value.error : ''))
const selectionDetail = computed(() => (selectionStats.value?.ok ? selectionStats.value.stats : null))
/** 原文件恢复可提交：清单已加载且选择有效（1 至 1000 个路径）。 */
const canSubmitOriginal = computed(() => {
  if (wizard.mode !== 'original') return false
  if (!originalManifestUsableForBatch(manifestState, wizard.batchId)) return false
  const detail = selectionDetail.value
  return Boolean(detail && detail.paths.length >= 1 && detail.paths.length <= ORIGINAL_RESTORE_MAX_PATHS)
})
const wizardStepTwoTitle = computed(() => (wizard.mode === 'original' ? '确认恢复位置' : '确认下载位置'))
/** 加密批次：节点执行前核验恢复密钥（旧格式快照按原格式核验）。 */
const encryptionNote = computed(() => {
  const batch = selectedBatch.value
  if (!batch || wizard.mode !== 'original') return ''
  if (batch.encrypted === true) return '该批次为加密备份；节点执行前会核验恢复密钥，密钥不符将明确失败。'
  if (batch.encrypted !== false) return '该批次为旧格式快照；节点按原格式核验恢复密钥，核验失败将明确报告。'
  return ''
})

function resetManifestView() {
  manifestSearch.value = ''
  manifestVisibleLimit.value = MANIFEST_PAGE_SIZE
}
function clearSelectionsForContextChange(clearTargetPath: boolean) {
  wizard.objectIds = []
  wizard.paths = []
  if (clearTargetPath) wizard.targetPath = ''
  wizard.confirmed = false
  wizardError.value = ''
  resetManifestView()
  originalIdempotency.reset()
}

function ensureManifestLoaded() {
  if (!isRealMode || wizard.mode !== 'original' || !wizard.batchId) {
    manifestLoader.reset()
    return
  }
  manifestVisibleLimit.value = MANIFEST_PAGE_SIZE
  void manifestLoader.load(wizard.batchId)
}

/** 改选批次：清除文件与对象选择，目标节点回落到新批次可选范围，重载清单。 */
watch(() => wizard.batchId, () => {
  clearSelectionsForContextChange(true)
  wizard.targetNodeId = defaultTargetNodeId(selectedBatch.value)
  ensureManifestLoaded()
})
/** 切换恢复方式：清除两侧选择与确认并重载清单；过时请求一律丢弃。 */
watch(() => wizard.mode, () => {
  clearSelectionsForContextChange(false)
  ensureManifestLoaded()
})
/** 目标节点失效或不在可选范围内时回落到当前可选节点。 */
watch(targetNodes, nodes => {
  if (!nodes.some(node => node.id === wizard.targetNodeId)) {
    wizard.targetNodeId = defaultTargetNodeId(selectedBatch.value)
  }
}, { immediate: true })
/** 目标节点、目标路径、所选内容变化后必须重新确认，并使旧幂等意图失效。 */
watch(() => wizard.targetNodeId, () => {
  wizard.confirmed = false
  originalIdempotency.reset()
})
watch(() => wizard.targetPath, () => {
  wizard.confirmed = false
  originalIdempotency.reset()
})
watch(() => wizard.paths, () => {
  wizard.confirmed = false
  originalIdempotency.reset()
}, { deep: true })
watch(() => wizard.objectIds, () => {
  wizard.confirmed = false
  originalIdempotency.reset()
}, { deep: true })
watch(manifestSearch, () => {
  manifestVisibleLimit.value = MANIFEST_PAGE_SIZE
})
/** 关闭或重开向导时使在途提交失效，避免旧响应关闭新弹窗。 */
watch(wizardVisible, visible => {
  if (!visible) {
    wizardSequence += 1
    wizardSubmitting.value = false
    manifestLoader.reset()
    originalIdempotency.reset()
  }
})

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
/** 还原状态：原文件恢复作业使用 §11.7.5 中文状态，下载作业沿用原映射。 */
function statusTextOf(item: RecoveryItem) {
  return isOriginalRestoreOperation(item) ? originalRestoreStatusText(item) : downloadStatusText(item)
}
function statusToneOf(item: RecoveryItem) {
  return isOriginalRestoreOperation(item) ? originalRestoreStatusTone(item) : downloadStatusTone(item)
}
/** 具体目录：原文件恢复取成功回执 targetDir（或上报根 + 相对目录），下载沿用原值。 */
function directoryOf(item: RecoveryItem) {
  return isOriginalRestoreOperation(item) ? originalTargetDir(item) : item.path
}
function filesTextOf(item: RecoveryItem) {
  if (isOriginalRestoreOperation(item)) return describeOriginalFiles(item.files) || item.versionId
  return (item.files && item.files.length) ? item.files.join('；') : item.versionId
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
  wizard.objectIds = []
  wizard.paths = []
  wizard.targetPath = ''
  manifestSearch.value = ''
  manifestVisibleLimit.value = MANIFEST_PAGE_SIZE
  originalIdempotency.reset()
  manifestLoader.reset()
  const queryTask = typeof route.query.task === 'string' ? route.query.task : ''
  const queryBatch = typeof route.query.batch === 'string' ? route.query.batch : ''
  const task = queryTask || selectableTasks.value[0]?.id || ''
  wizard.taskId = task
  wizard.batchId = queryBatch || (queryTask ? '' : taskBatches.value[0]?.id || '')
  wizard.mode = 'download'
  const batch = taskBatches.value.find(version => version.id === wizard.batchId)
  wizard.targetNodeId = defaultTargetNodeId(batch ?? null)
  wizardVisible.value = true
  if (sequence !== wizardSequence) return
  if (queryTask && !queryBatch) wizardStep.value = 0
  else if (queryBatch) wizardStep.value = 1
}
function previousStep() {
  wizard.confirmed = false
  wizardError.value = ''
  wizardStep.value = 0
}
function batchFileName(version: (typeof workspaceState.versions)[number]) {
  return version.packagePath?.split('/').pop() || version.id
}

async function submitDownload() {
  const batch = selectedBatch.value
  const node = targetNode.value
  if (!batch || !node || wizardSubmitting.value) return
  const mode = wizard.mode
  const targetPath = wizard.targetPath
  if (!wizard.confirmed) {
    wizardError.value = mode === 'original' ? '请先确认恢复原文件到上述独立目录。' : '请先确认下载到上述目录。'
    return
  }
  if (mode === 'original') {
    if (!isRealMode) {
      wizardError.value = '原文件恢复仅在真实模式可用；原型预览请使用“下载备份包”。'
      return
    }
    if (manifestState.loading) {
      wizardError.value = '正在加载批次明文清单，请等待加载完成后再执行恢复。'
      return
    }
    if (!canSubmitOriginal.value) {
      wizardError.value = selectionError.value || manifestState.unavailableReason || manifestState.loadError || '请先在明文清单中选择要恢复的文件或目录。'
      return
    }
    if (!originalManifestUsableForBatch(manifestState, batch.id)) {
      wizardError.value = manifestState.unavailableReason || manifestState.loadError || '批次明文清单尚未就绪，请重新加载后再执行恢复。'
      return
    }
  }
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
      if (mode === 'original') {
        // 恢复原文件（§11.7.2）：paths 为清单内 1 至 1000 个规范相对路径，
        // manifestDigest 来自 GET 清单；目录展开与 selectionDigest 由控制面和节点各自复核。
        const manifest = manifestState.manifest
        const detail = selectionDetail.value
        if (!manifest || !detail || manifestState.batchId !== batch.id) {
          wizardError.value = '批次明文清单尚未就绪，请重新加载后再执行恢复。'
          return
        }
        const payload = buildOriginalRestorePayload(node.id, {
          targetPath,
          manifestDigest: manifest.manifestDigest,
          paths: detail.paths,
        })
        // 同一向导内相同意图重试复用幂等键；响应丢失后人工重试不会重复创建作业，也不自动重发。
        const idempotencyKey = originalIdempotency.keyFor(batch.id, payload)
        await apiFetch(originalRestorePath(batch.id), {
          method: 'POST',
          headers: { 'Idempotency-Key': idempotencyKey },
          json: payload,
        })
        if (sequence !== wizardSequence) return
        ElMessage.success('恢复原文件请求已受理，原文件将写入独立目录，进度见列表')
        wizardVisible.value = false
        await refreshList().catch(() => undefined)
        return
      }
      // files 严格使用云端对象白名单 [{objectId}]；未选择 = 整批（local-fs 按 descriptor 展开，
      // 旧多对象快照缺失时服务端会以 OBJECT_LOCATION_REQUIRED 拒绝伪清单）。
      const payload = buildDownloadPayload(batch.id, node.id, {
        objectIds: wizard.objectIds,
        targetPath,
      })
      await apiFetch(downloadRestorePath(batch.id), {
        method: 'POST',
        headers: { 'Idempotency-Key': `download-${batch.id}-${Date.now()}` },
        json: payload,
      })
      if (sequence !== wizardSequence) return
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
    if (sequence === wizardSequence) wizardError.value = errorMessage(error, '创建恢复请求失败')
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
      if (polling || !workspaceState.recovery.some(entry => ['排队中', '下载中', '校验中', '恢复执行中', '等待节点受理'].includes(entry.status))) return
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
  manifestLoader.reset()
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
        <ElTableColumn label="备份文件" min-width="180" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ filesTextOf(row) }}</span></template></ElTableColumn>
        <ElTableColumn label="目标节点" min-width="140" prop="targetNode" />
        <ElTableColumn label="下载目录" min-width="220" show-overflow-tooltip><template #default="{ row }"><code class="cell-main code-text">{{ directoryOf(row) }}</code></template></ElTableColumn>
        <ElTableColumn label="还原状态" width="110"><template #default="{ row }"><StatusTag :status="statusTextOf(row)" :type="statusToneOf(row)" /></template></ElTableColumn>
        <ElTableColumn label="开始 / 完成时间" width="180"><template #default="{ row }"><span class="cell-main">{{ row.startedAt || '—' }}</span><span class="cell-sub">{{ row.finishedAt || '进行中' }}</span></template></ElTableColumn>
        <ElTableColumn label="操作" width="100" :fixed="isMobile ? false : 'right'"><template #default="{ row }"><div class="table-actions"><ElButton text type="primary" @click="openDetail(row)">详情</ElButton></div></template></ElTableColumn>
        <template #empty><ElEmpty description="暂无下载还原记录" :image-size="72" /></template>
      </ElTable>
      <div class="pagination-bar"><span>共 {{ filteredRecovery.length }} 条还原记录</span></div>
    </PanelCard>

    <BaseDrawer v-model="drawerOpen" :title="selected ? `还原详情 · ${selected.id}` : '还原详情'">
      <template v-if="selected">
        <div class="drawer-tags"><StatusTag :status="statusTextOf(selected)" :type="statusToneOf(selected)" /></div>
        <dl class="description-grid detail-section">
          <div class="description-item"><dt>恢复方式</dt><dd>{{ isOriginalRestoreOperation(selected) ? '恢复原文件（明文清单选择）' : '下载备份包' }}</dd></div>
          <div class="description-item"><dt>任务名称</dt><dd>{{ selected.taskName }}</dd></div>
          <div class="description-item"><dt>备份批次</dt><dd>{{ selected.versionLabel }}</dd></div>
          <div class="description-item"><dt>目标节点</dt><dd>{{ selected.targetNode }}</dd></div>
          <div class="description-item"><dt>{{ isOriginalRestoreOperation(selected) ? '恢复目录' : '下载目录' }}</dt><dd><code class="code-text">{{ directoryOf(selected) }}</code></dd></div>
          <div class="description-item"><dt>开始时间</dt><dd>{{ selected.startedAt || '—' }}</dd></div>
          <div class="description-item"><dt>完成时间</dt><dd>{{ selected.finishedAt || '进行中' }}</dd></div>
          <div class="description-item"><dt>备份文件</dt><dd>{{ filesTextOf(selected) }}</dd></div>
          <div v-if="originalRestoreResultSummary(selected)" class="description-item"><dt>完成统计</dt><dd>{{ originalRestoreResultSummary(selected) }}</dd></div>
        </dl>
        <ElAlert
          v-if="isOriginalRestoreOperation(selected) && ['恢复失败', '结果未知'].includes(statusTextOf(selected))"
          type="error" :closable="false" show-icon class="detail-section"
          :title="originalRestoreErrorMessage(selected) || (statusTextOf(selected) === '结果未知' ? '恢复结果未知：节点未回报终态，请稍后刷新或核查节点状态。' : '恢复失败；失败原因见服务端回执。')">
          <div v-if="originalFailedPaths(selected).length" class="failed-paths">
            <p>缺失或损坏项（最多列出 20 项，均为批次清单内相对路径）：</p>
            <ul>
              <li v-for="path in originalFailedPaths(selected)" :key="path"><code class="code-text">{{ path }}</code></li>
            </ul>
          </div>
        </ElAlert>
        <ElAlert v-else-if="!isOriginalRestoreOperation(selected) && downloadStatusText(selected) === '失败'" type="error" :closable="false" show-icon title="下载失败；详情目录中的失败原因由服务端回执写入，可稍后重试。" />
      </template>
      <template #footer><ElButton @click="drawerOpen = false">关闭</ElButton></template>
    </BaseDrawer>

    <ElDialog v-model="wizardVisible" title="执行还原" :width="isMobile ? '94%' : '640px'" :close-on-click-modal="false" class="download-wizard-dialog">
      <ElSteps :active="wizardStep" align-center class="wizard-steps">
        <ElStep title="选择批次" />
        <ElStep :title="wizardStepTwoTitle" />
      </ElSteps>
      <div v-if="wizardStep === 0" class="wizard-panel">
        <ElForm label-position="top">
          <ElFormItem label="备份任务" required>
            <ElSelect v-model="wizardTaskId" class="full-width" aria-label="备份任务" :disabled="wizardSubmitting">
              <ElOption v-for="task in selectableTasks" :key="task.id" :label="task.deleted ? `${task.name}（已删除任务）` : task.name" :value="task.id" />
            </ElSelect>
          </ElFormItem>
          <ElFormItem label="备份批次" required>
            <ElSelect v-model="wizard.batchId" class="full-width" aria-label="备份批次" :disabled="wizardSubmitting">
              <ElOption v-for="batch in taskBatches" :key="batch.id" :label="`${formatDateTime(batch.createdAt)} · ${batch.verification} · ${batch.size}`" :value="batch.id" />
            </ElSelect>
          </ElFormItem>
          <ElFormItem label="恢复方式" required>
            <ElRadioGroup v-model="wizard.mode" :disabled="wizardSubmitting">
              <ElRadio value="download">下载备份包（默认）</ElRadio>
              <ElRadio value="original" :disabled="!isRealMode">恢复原文件{{ isRealMode ? '' : '（仅真实模式）' }}</ElRadio>
            </ElRadioGroup>
          </ElFormItem>
          <ElFormItem v-if="wizard.mode === 'download' && fileSelectionAvailable && batchFiles.length > 1" label="备份文件（云端对象，可多选，默认整批）">
            <ElCheckboxGroup v-model="wizard.objectIds" class="file-check-list">
              <ElCheckbox v-for="object in batchFiles" :key="object.id" :value="object.id" :label="object.name" class="file-check" />
            </ElCheckboxGroup>
          </ElFormItem>
          <ElAlert v-if="wizard.mode === 'download' && selectedBatch && !fileSelectionAvailable" type="warning" :closable="false" show-icon class="wizard-note" :title="`该批次的对象清单不完整（${selectedBatch.objectLocationReason || '中心缺少该旧多对象批次的快照'}）；只能整批下载，不支持按文件选择。`" />
          <template v-if="wizard.mode === 'original'">
            <ElAlert v-if="manifestState.loading" type="info" :closable="false" show-icon class="wizard-note" title="正在加载批次明文清单……" />
            <ElAlert v-else-if="manifestState.unavailableReason" type="warning" :closable="false" show-icon class="wizard-note" :title="manifestState.unavailableReason" />
            <ElAlert v-else-if="manifestState.loadError" type="error" :closable="false" show-icon class="wizard-note" :title="manifestState.loadError" />
            <div v-if="manifestState.loadError" class="manifest-retry">
              <ElButton text type="primary" :disabled="manifestState.loading" @click="ensureManifestLoaded">重试加载清单</ElButton>
            </div>
            <template v-if="manifestState.manifest">
              <ElFormItem label="原文件清单（明文路径，含空目录与零字节文件）" required>
                <ElInput v-model="manifestSearch" class="full-width" placeholder="搜索清单路径" clearable aria-label="搜索清单路径" />
                <ElCheckboxGroup v-model="wizard.paths" class="file-check-list manifest-list" :disabled="wizardSubmitting">
                  <ElCheckbox
                    v-for="entry in manifestList"
                    :key="entry.path"
                    :value="entry.path"
                    :disabled="selectionAtLimit && !selectedPathSet.has(entry.path)"
                    class="file-check"
                  >
                    <span class="manifest-entry">
                      <span class="manifest-path" :title="entry.path">{{ entry.path }}</span>
                      <span class="manifest-meta">{{ entry.label }}</span>
                    </span>
                  </ElCheckbox>
                </ElCheckboxGroup>
                <p v-if="manifestHasMore" class="form-note manifest-more">
                  清单匹配 {{ filteredManifestEntries.length }} 项，当前显示前 {{ manifestList.length }} 项，已选 {{ wizard.paths.length }} 个路径仍保留。
                  <ElButton text type="primary" :disabled="wizardSubmitting" @click="loadMoreManifest">加载更多</ElButton>
                </p>
                <p v-else-if="filteredManifestEntries.length > MANIFEST_PAGE_SIZE" class="form-note">清单匹配 {{ filteredManifestEntries.length }} 项，已全部显示。</p>
              </ElFormItem>
              <p class="form-note">
                已选 {{ selectionDetail ? selectionDetail.paths.length : 0 }} 个路径：文件 {{ selectionDetail?.fileCount ?? 0 }} 个 · 目录 {{ selectionDetail?.directoryCount ?? 0 }} 个 · {{ selectionDetail ? formatBytes(selectionDetail.sizeBytes) : '—' }}；目录选择包含全部后代，交叠只计一次。
              </p>
              <p v-if="selectionError" class="form-error">{{ selectionError }}</p>
              <p v-if="canSubmitOriginal && selectionDetail && selectionDetail.paths.length >= ORIGINAL_RESTORE_MAX_PATHS" class="form-note">已达单次 {{ ORIGINAL_RESTORE_MAX_PATHS }} 个路径上限，更多内容请分批恢复。</p>
            </template>
          </template>
        </ElForm>
        <p v-if="selectedBatch && wizard.mode === 'download'" class="form-note">批次对象 {{ batchFiles.length > 1 ? `${batchFiles.length} 个对象` : batchFiles[0]?.name || batchFileName(selectedBatch) }} · 大小 {{ selectedBatch.size }} · 核验 {{ selectedBatch.verification }}；文件选择使用云端对象白名单，绝不解包。</p>
      </div>
      <div v-else class="wizard-panel">
        <ElForm label-position="top">
          <ElFormItem label="目标节点" required>
            <ElSelect v-model="wizard.targetNodeId" class="full-width" aria-label="目标节点" :disabled="wizardSubmitting">
              <ElOption v-for="node in targetNodes" :key="node.id" :label="node.name" :value="node.id" />
            </ElSelect>
          </ElFormItem>
          <ElFormItem v-if="downloadDirReady && wizard.mode === 'download'" label="批次下载子目录（可选，默认使用批次 ID）">
            <ElInput v-model="wizard.targetPath" :disabled="wizardSubmitting" placeholder="留空则在下载根下为每个批次建立独立子目录" />
          </ElFormItem>
          <ElFormItem v-if="downloadDirReady && wizard.mode === 'original'" label="恢复子目录（可选，默认 original-<作业ID>）">
            <ElInput v-model="wizard.targetPath" :disabled="wizardSubmitting" placeholder="留空则使用 original-<作业ID> 独立目录" />
          </ElFormItem>
        </ElForm>
        <template v-if="wizard.mode === 'download'">
          <ElAlert v-if="downloadDirReady" type="info" :closable="false" show-icon :title="`文件将下载到节点「${targetNode?.name}」的备份下载目录：${downloadRoot}。下载完成后保留原文件名，你自行解压和处理。`" />
          <ElAlert v-else type="warning" :closable="false" show-icon :title="`节点 ${targetNode?.name || '未选择'} 尚未上报可写的备份下载目录。请在该节点本机配置下载根目录（须在备份源扫描范围以外），等待节点上报后再执行。`" />
        </template>
        <template v-else>
          <ElAlert v-if="downloadDirReady" type="info" :closable="false" show-icon :title="`原文件将恢复到节点「${targetNode?.name}」的备份下载目录：${downloadRoot}，写入独立目录（默认 original-<作业ID>）。指定目录也必须是全新的相对子目录。`" />
          <ElAlert v-else type="warning" :closable="false" show-icon :title="`节点 ${targetNode?.name || '未选择'} 尚未上报可写的备份下载目录。请在该节点本机配置下载根目录（须在备份源扫描范围以外），等待节点上报后再执行。`" />
          <ElAlert v-if="downloadDirReady" type="warning" :closable="false" show-icon class="wizard-note" title="执行前节点将预检目标目录权限、剩余空间、恢复密钥与重名冲突：目录已存在或同名冲突时直接失败，不覆盖、不自动改名，也不会改走其他恢复流程。" />
          <ElAlert v-if="encryptionNote" type="info" :closable="false" show-icon class="wizard-note" :title="encryptionNote" />
        </template>
        <ElCheckbox v-model="wizard.confirmed" :disabled="!downloadDirReady || wizardSubmitting">
          {{ wizard.mode === 'original' ? '我确认恢复原文件到上述独立目录' : '我确认下载到上述目录' }}
        </ElCheckbox>
      </div>
      <ElAlert v-if="wizardError" :title="wizardError" type="error" :closable="false" show-icon class="wizard-error" />
      <template #footer>
        <ElButton :disabled="wizardSubmitting" @click="wizardVisible = false">取消</ElButton>
        <ElButton v-if="wizardStep === 1" :disabled="wizardSubmitting" @click="previousStep">上一步</ElButton>
        <ElButton v-if="wizardStep === 0" type="primary" :disabled="wizardSubmitting || !wizard.taskId || !wizard.batchId || (wizard.mode === 'original' && !canSubmitOriginal)" @click="wizardStep = 1">下一步</ElButton>
        <ElButton v-if="wizardStep === 1" type="primary" :loading="wizardSubmitting" :disabled="wizardSubmitting || !downloadDirReady || !wizard.confirmed || (wizard.mode === 'original' && !canSubmitOriginal)" data-testid="submit-download" @click="submitDownload">执行还原</ElButton>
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
.manifest-list { max-height: 260px; }
.manifest-entry { display: flex; gap: 8px; align-items: baseline; min-width: 0; }
.manifest-path { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.manifest-meta { flex: none; color: var(--el-text-color-secondary); font-size: 12px; }
.manifest-retry { margin: 4px 0 8px; }
.form-error { color: var(--el-color-danger); font-size: 12px; margin: 4px 0 0; }
.wizard-note { margin-bottom: 12px; }
.wizard-error { margin-top: 16px; }
.drawer-tags { display: flex; gap: 8px; }
.detail-section { margin-top: 16px; }
.failed-paths p { margin: 4px 0; font-size: 13px; }
.failed-paths ul { margin: 0; padding-left: 18px; }
.failed-paths li { margin: 2px 0; }
@media (max-width: 767px) {
  .download-wizard-dialog .el-dialog__footer { display: flex; flex-wrap: wrap; gap: 8px; }
  .download-wizard-dialog .el-dialog__footer .el-button { min-height: 44px; margin-left: 0; }
}
</style>
