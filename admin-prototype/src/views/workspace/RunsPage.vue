<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Close, Download } from '@element-plus/icons-vue'
import PageHeader from '../../components/PageHeader.vue'
import PanelCard from '../../components/PanelCard.vue'
import StatusTag from '../../components/StatusTag.vue'
import TableToolbar from '../../components/TableToolbar.vue'
import BaseDrawer from '../../components/BaseDrawer.vue'
import ProviderOperationCard from '../../components/ProviderOperationCard.vue'
import type { ProviderOperation, ProviderConfirmationResult, ProviderOperationResponse } from '../../types/provider-operation'
import { workspaceState, type RunItem, type RunNote } from '../../stores/workspace'
import { useMediaQuery } from '../../composables/useMediaQuery'
import { downloadCsv, mockInfo, mockSuccess } from '../../utils/prototype'
import { isRealMode } from '../../config/runtime'
import { apiFetch } from '../../services/api'
import { liveState, refreshWorkspace } from '../../stores/live'
import { packageTargetText, resolveArtifactPackageTarget } from '../../utils/package-target'
import { createRequestId } from '../../utils/id'
import { statusLabel } from '../../utils/status-label'
import { formatDateTime } from '../../utils/format'
import { appPath } from '../../utils/app-path.ts'

const route = useRoute()
const isMobile = useMediaQuery('(max-width: 767px)')
const search = ref('')
const result = ref('全部结果')
const mode = ref('all')
const refreshing = ref(false)
const detailVisible = ref(false)
const selectedRunId = ref<string | null>(null)
const selectedRun = computed(() => workspaceState.runs.find(item => item.id === selectedRunId.value) ?? null)
const selectedTask = computed(() => workspaceState.tasks.find(item => item.id === selectedRun.value?.taskId) ?? null)
const selectedAccount = computed(() => workspaceState.accounts.find(item => item.id === (selectedRun.value?.targetAccountId || selectedTask.value?.targetAccountId)) ?? null)
const selectedRunTarget = computed(() => selectedRun.value ? resolveArtifactPackageTarget(selectedRun.value) : null)
const selectedRunTargetText = computed(() => packageTargetText(selectedRunTarget.value))
function runTarget(run: RunItem) {
  return packageTargetText(resolveArtifactPackageTarget(run))
}
const providerOperation = ref<ProviderOperation | null>(null)
const providerOperationLoading = ref(false)
const confirmationOperation = ref<ProviderOperation | null>(null)
let providerOperationRequest = 0
const confirmDialogVisible = ref(false)
const confirmingProviderOperation = ref(false)
let confirmationKey = ''
const cancellingRunIds = ref<string[]>([])
let pollTimer: number | undefined
let polling = false
function runStatusKey(status: string) {
  return status.trim().toUpperCase()
}
function displayRunStatus(run: RunItem) {
  const status = runStatusKey(run.status)
  if (['PENDING', 'QUEUED'].includes(status)) return '待执行'
  if (status === 'RUNNING') return '运行中'
  if (status === 'UNKNOWN') return '结果未知'
  if (['SUCCEEDED', 'SUCCESS', 'COMPLETED'].includes(status)) return '已完成'
  if (['FAILED', 'FAILURE'].includes(status)) return '失败'
  if (['CANCELLED', 'CANCELED'].includes(status)) return '已取消'
  return run.status === '成功' ? '已完成' : run.status === '排队中' ? '待执行' : statusLabel(run.status)
}
function isNonterminalRun(run: RunItem) {
  return ['PENDING', 'QUEUED', 'RUNNING', 'UNKNOWN'].includes(runStatusKey(run.status)) || ['排队中', '运行中', '结果未知'].includes(run.status)
}
function isCancellableRun(run: RunItem) {
  return ['PENDING', 'QUEUED', 'RUNNING'].includes(runStatusKey(run.status)) || ['排队中', '运行中'].includes(run.status)
}
const filteredRuns = computed(() => workspaceState.runs.filter((run) => {
  const matchesSearch = `${run.id} ${run.taskName} ${run.nodeName}`.toLowerCase().includes(search.value.trim().toLowerCase())
  const matchesResult = result.value === '全部结果' || displayRunStatus(run) === result.value
  const matchesMode = mode.value === 'all' || (mode.value === 'active' ? isNonterminalRun(run) : !isNonterminalRun(run))
  return matchesSearch && matchesResult && matchesMode
}))
const canWriteProvider = computed(() => ['admin'].includes(liveState.user?.role ?? ''))
const canWriteNotes = computed(() => isRealMode && ['admin'].includes(liveState.user?.role ?? ''))
const runNotes = ref<RunNote[]>([])
const notesLoading = ref(false)
const notesError = ref('')
const newNoteBody = ref('')
const creatingNote = ref(false)
const editingNoteId = ref<string | null>(null)
const editingNoteBody = ref('')
const mutatingNoteIds = ref<string[]>([])
let notesRequest = 0

async function loadRunNotes(runId: string) {
  if (!isRealMode) { runNotes.value = []; return }
  const request = ++notesRequest
  notesLoading.value = true
  notesError.value = ''
  try {
    const result = await apiFetch<{ items: RunNote[] }>(`/api/v1/backup-runs/${encodeURIComponent(runId)}/notes`)
    if (request === notesRequest && selectedRunId.value === runId) runNotes.value = result.items
  } catch (error) {
    if (request === notesRequest && selectedRunId.value === runId) {
      notesError.value = error instanceof Error ? error.message : '读取运行备注失败'
    }
  } finally {
    if (request === notesRequest) notesLoading.value = false
  }
}
function canMutateNote(note: RunNote) {
  return canWriteNotes.value && note.canEdit
}
async function createRunNote() {
  const runId = selectedRunId.value
  const body = newNoteBody.value.trim()
  if (!runId || !canWriteNotes.value || creatingNote.value) return
  if (!body) { ElMessage.warning('请输入备注内容'); return }
  creatingNote.value = true
  try {
    const result = await apiFetch<{ note: RunNote }>(`/api/v1/backup-runs/${encodeURIComponent(runId)}/notes`, {
      method: 'POST',
      headers: { 'Idempotency-Key': createRequestId() },
      body: JSON.stringify({ body }),
    })
    if (selectedRunId.value === runId) {
      runNotes.value = [result.note, ...runNotes.value]
      newNoteBody.value = ''
    }
    ElMessage.success('备注已保存；原始审计事件未改变')
  } catch (error) {
    ElMessage.error(error instanceof Error ? error.message : '新增运行备注失败')
  } finally {
    creatingNote.value = false
  }
}
function startEditNote(note: RunNote) {
  if (!canMutateNote(note)) return
  editingNoteId.value = note.id
  editingNoteBody.value = note.body
}
function cancelEditNote() {
  editingNoteId.value = null
  editingNoteBody.value = ''
}
async function saveRunNote(note: RunNote) {
  const body = editingNoteBody.value.trim()
  if (!canMutateNote(note) || editingNoteId.value !== note.id || mutatingNoteIds.value.includes(note.id)) return
  if (!body) { ElMessage.warning('备注内容不能为空'); return }
  mutatingNoteIds.value.push(note.id)
  try {
    const result = await apiFetch<{ note?: RunNote }>(`/api/v1/run-notes/${encodeURIComponent(note.id)}`, {
      method: 'PATCH', body: JSON.stringify({ body }),
    })
    if (result.note) runNotes.value = runNotes.value.map(item => item.id === note.id ? result.note! : item)
    else if (selectedRunId.value) await loadRunNotes(selectedRunId.value)
    cancelEditNote()
    ElMessage.success('备注已更新；原始审计事件未改变')
  } catch (error) {
    ElMessage.error(error instanceof Error ? error.message : '编辑运行备注失败')
  } finally {
    mutatingNoteIds.value = mutatingNoteIds.value.filter(id => id !== note.id)
  }
}
async function deleteRunNote(note: RunNote) {
  if (!canMutateNote(note) || mutatingNoteIds.value.includes(note.id)) return
  try {
    await ElMessageBox.confirm('仅删除这条备注，不会删除或修改原始审计事件。', '删除运行备注', {
      confirmButtonText: '删除备注', cancelButtonText: '取消', type: 'warning',
    })
  } catch { return }
  mutatingNoteIds.value.push(note.id)
  try {
    await apiFetch(`/api/v1/run-notes/${encodeURIComponent(note.id)}`, { method: 'DELETE' })
    runNotes.value = runNotes.value.filter(item => item.id !== note.id)
    if (editingNoteId.value === note.id) cancelEditNote()
    ElMessage.success('备注已删除；原始审计事件未改变')
  } catch (error) {
    ElMessage.error(error instanceof Error ? error.message : '删除运行备注失败')
  } finally {
    mutatingNoteIds.value = mutatingNoteIds.value.filter(id => id !== note.id)
  }
}

async function loadProviderOperation(runId: string) {
  if (!isRealMode) { providerOperation.value = null; return }
  const request = ++providerOperationRequest
  providerOperationLoading.value = true
  try {
    const result = await apiFetch<ProviderOperationResponse>(`/api/v1/backup-runs/${encodeURIComponent(runId)}/provider-operation`)
    if (request === providerOperationRequest && selectedRunId.value === runId) providerOperation.value = result.operation
  } catch (error) {
    if (request === providerOperationRequest && selectedRunId.value === runId) {
      providerOperation.value = null
      ElMessage.error(error instanceof Error ? error.message : '读取云盘等待计划失败')
    }
  } finally {
    if (request === providerOperationRequest) providerOperationLoading.value = false
  }
}
async function openRun(run: RunItem) {
  selectedRunId.value = run.id
  providerOperation.value = null
  runNotes.value = []
  notesError.value = ''
  newNoteBody.value = ''
  cancelEditNote()
  detailVisible.value = true
  await Promise.all([loadProviderOperation(run.id), loadRunNotes(run.id)])
}
function openProviderConfirmation() {
  if (!canWriteProvider.value || !providerOperation.value?.canConfirm) return
  confirmationKey = createRequestId()
  confirmationOperation.value = JSON.parse(JSON.stringify(providerOperation.value)) as ProviderOperation
  confirmDialogVisible.value = true
}
async function submitProviderConfirmation() {
  if (confirmingProviderOperation.value) return
  const operation = confirmationOperation.value
  if (!operation) return
  const current = providerOperation.value
  if (!current || !current.canConfirm || current.waitState !== 'WAITING_CONFIRMATION'
    || current.runId !== operation.runId || current.expired !== operation.expired
    || current.operationRef !== operation.operationRef || current.planHash !== operation.planHash
    || current.phase !== operation.phase || current.targetCommandId !== operation.targetCommandId) {
    confirmDialogVisible.value = false
    confirmationOperation.value = null
    ElMessage.warning('云盘计划已变化，本次未提交；请刷新后重新核对')
    return
  }
  confirmingProviderOperation.value = true
  try {
    await apiFetch<ProviderConfirmationResult>(`/api/v1/backup-runs/${encodeURIComponent(operation.runId)}/provider-confirmation`, {
      method: 'POST',
      headers: { 'Idempotency-Key': confirmationKey },
      body: JSON.stringify({
        operationRef: operation.operationRef,
        planHash: operation.planHash,
        confirmation: 'CONFIRM',
        replanExpired: operation.expired,
      }),
    })
    confirmDialogVisible.value = false
    ElMessage.success(operation.expired ? '重计划请求已受理；新计划仍需重新核对确认' : '本次计划确认已受理；下一阶段仍需单独确认')
    try { await refreshWorkspace() } catch (error) {
      ElMessage.warning(`确认已受理，但快照刷新失败：${error instanceof Error ? error.message : '请稍后手动刷新'}`)
    }
    const selectedId = selectedRun.value?.id
    if (selectedId) {
      await loadProviderOperation(selectedId)
    }
  } catch (error) {
    ElMessage.error(error instanceof Error ? error.message : '提交云盘确认失败')
  } finally {
    confirmingProviderOperation.value = false
  }
}
async function refresh() {
  if (!isRealMode) { refreshing.value = true; window.setTimeout(() => { refreshing.value = false; mockSuccess('已刷新执行 DEMO 快照') }, 450); return }
  refreshing.value = true
  try {
    await refreshWorkspace()
    const selectedId = selectedRunId.value
    if (selectedId) await Promise.all([loadProviderOperation(selectedId), loadRunNotes(selectedId)])
    ElMessage.success('已刷新真实运行快照')
  } catch (error) {
    ElMessage.error(error instanceof Error ? error.message : '刷新真实运行快照失败')
  } finally {
    refreshing.value = false
  }
}
async function cancelRun(run: RunItem) {
  if (!isCancellableRun(run)) { mockInfo(isRealMode ? '只有待执行或运行中的真实请求可以取消；结果未知需等待对账' : '只有待执行或运行中的 DEMO 请求可以取消'); return }
  try {
    await ElMessageBox.confirm(
      isRealMode ? `请求取消 ${run.id}？取消回执与节点或上传副作用仍需分别核查。` : `取消 ${run.id} 的前端演示请求？真实产品的取消回执与外部上传副作用仍需分别核查。`,
      '取消运行',
      { confirmButtonText: isRealMode ? '确认取消真实运行' : '确认取消 DEMO 运行', cancelButtonText: '返回', type: 'warning' },
    )
  } catch { return }
  if (isRealMode) {
    if (cancellingRunIds.value.includes(run.id)) return
    cancellingRunIds.value.push(run.id)
    try {
      await apiFetch(`/api/v1/backup-runs/${encodeURIComponent(run.id)}/cancel`, { method: 'POST' })
      await refreshWorkspace()
      ElMessage.success('取消请求已提交，运行状态与外部副作用以真实快照为准')
      detailVisible.value = false
    } catch (error) {
      ElMessage.error(error instanceof Error ? error.message : '取消真实运行失败')
    } finally {
      cancellingRunIds.value = cancellingRunIds.value.filter(id => id !== run.id)
    }
    return
  }
  run.status = '已取消'
  run.tone = 'neutral'
  run.stage = '用户取消（DEMO）'
  run.message = '用户取消了前端演示请求；没有真实 Agent 进程或上传会话受到影响。'
  run.logs.push('09:30:00 用户取消 DEMO 请求；未声称外部副作用已消失')
  const task = workspaceState.tasks.find((item) => item.id === run.taskId)
  if (task?.lastResult === '排队中') { task.lastResult = '已取消'; task.lastTone = 'neutral' }
  mockSuccess('DEMO 运行已标记取消')
}
function downloadRealCsv(filename: string, headers: string[], rows: Array<Array<string | number>>) {
  const escape = (value: string | number) => `"${String(value).replaceAll('"', '""')}"`
  const blob = new Blob([`\uFEFF${[headers, ...rows].map(row => row.map(escape).join(',')).join('\n')}`], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  URL.revokeObjectURL(url)
  ElMessage.success('已从真实快照导出脱敏日志')
}
function exportLogs(run: RunItem) {
  if (isRealMode) { downloadRealCsv(`${run.id}-脱敏日志.csv`, ['时间或阶段', '日志'], run.logs.map((log, index) => [String(index + 1), log])); return }
  downloadCsv(`${run.id}-脱敏日志.csv`, ['时间或阶段', 'DEMO 日志'], run.logs.map((log, index) => [String(index + 1), log]))
}
let runEventSource: EventSource | undefined
let runEventRefreshTimer: number | undefined
function stopRunEventStream() {
  runEventSource?.close()
  runEventSource = undefined
  if (runEventRefreshTimer !== undefined) window.clearTimeout(runEventRefreshTimer)
  runEventRefreshTimer = undefined
}
watch(selectedRunId, runId => {
  stopRunEventStream()
  if (!isRealMode || !runId) return
  const source = new EventSource(appPath(`/api/v1/backup-runs/${encodeURIComponent(runId)}/events/stream`))
  runEventSource = source
  source.addEventListener('run-event', () => {
    if (runEventRefreshTimer !== undefined) return
    runEventRefreshTimer = window.setTimeout(() => {
      runEventRefreshTimer = undefined
      void refreshWorkspace()
    }, 500)
  })
  source.onerror = () => { source.close() }
})

onMounted(() => {
  const run = workspaceState.runs.find((item) => item.id === route.query.run)
  if (run) openRun(run)
  if (isRealMode) {
    pollTimer = window.setInterval(async () => {
      if (polling || !workspaceState.runs.some(isNonterminalRun)) return
      polling = true
      try {
        await refreshWorkspace()
        const selectedId = selectedRunId.value
        if (selectedId) await loadProviderOperation(selectedId)
      } catch { /* 手动刷新可查看错误，自动轮询不打断页面 */ } finally {
        polling = false
      }
    }, 3000)
  }
})
onBeforeUnmount(() => {
  notesRequest += 1
  if (pollTimer !== undefined) window.clearInterval(pollTimer)
  stopRunEventStream()
})
</script>

<template>
  <div>
    <PageHeader title="调度监控">

    </PageHeader>
    <PanelCard flush>
      <ElTabs v-model="mode" class="runs-tabs"><ElTabPane label="全部运行" name="all" /><ElTabPane label="待执行（含结果未知）" name="active" /><ElTabPane label="已完成 / 失败等终态" name="history" /></ElTabs>
      <TableToolbar v-model:search="search" placeholder="搜索运行 ID、任务或节点" :refreshing="refreshing" @refresh="refresh">
        <template #filters><ElSelect v-model="result" aria-label="运行结果"><ElOption label="全部结果" value="全部结果" /><ElOption label="待执行" value="待执行" /><ElOption label="运行中" value="运行中" /><ElOption label="已完成" value="已完成" /><ElOption label="失败" value="失败" /><ElOption label="结果未知" value="结果未知" /><ElOption label="已取消" value="已取消" /></ElSelect></template>
      </TableToolbar>
      <ElTable :data="filteredRuns">
        <ElTableColumn label="任务名称" min-width="200" show-overflow-tooltip prop="taskName" />
        <ElTableColumn label="节点名称" min-width="160" show-overflow-tooltip prop="nodeName" />
        <ElTableColumn label="触发方式" width="100" prop="trigger" />
        <ElTableColumn label="计划时间" width="170" prop="plannedAt" />
        <ElTableColumn label="开始时间" width="170" prop="startedAt" />
        <ElTableColumn label="结束时间" width="170"><template #default="{ row }"><span class="cell-main">{{ row.finishedAt || '—' }}</span></template></ElTableColumn>
        <ElTableColumn label="执行阶段 / 进度" min-width="170"><template #default="{ row }"><span class="cell-main">{{ row.stage }}</span></template></ElTableColumn>
        <ElTableColumn label="执行结果" width="110"><template #default="{ row }"><StatusTag :status="displayRunStatus(row)" :type="row.tone" /></template></ElTableColumn>
        <ElTableColumn label="操作" width="165" :fixed="isMobile ? false : 'right'"><template #default="{ row }"><div class="table-actions"><ElButton text type="primary" @click="openRun(row)">详情</ElButton><ElButton v-if="isCancellableRun(row)" text type="danger" :loading="cancellingRunIds.includes(row.id)" @click="cancelRun(row)">取消</ElButton></div></template></ElTableColumn>
        <template #empty><ElEmpty description="当前筛选下没有运行记录" :image-size="72" /></template>
      </ElTable>
      <div class="pagination-bar"><span>共 {{ filteredRuns.length }} 条运行记录</span></div>
    </PanelCard>

    <BaseDrawer v-model="detailVisible" :title="selectedRun?.id ?? '运行详情'" :subtitle="selectedRun?.taskName">
      <template v-if="selectedRun">
        <div class="run-detail-head"><StatusTag :status="displayRunStatus(selectedRun)" :type="selectedRun.tone" /><span>{{ selectedRun.stage }}</span></div>
        <ElAlert :title="selectedRun.message" :type="selectedRun.tone === 'danger' ? 'error' : selectedRun.tone === 'success' ? 'success' : 'info'" :closable="false" show-icon />
        <section v-if="isRealMode" class="detail-section run-package-target">
          <h3>备份 ZIP 路径</h3>
          <code data-testid="run-detail-target">{{ selectedRunTargetText }}</code>
        </section>
        <ProviderOperationCard v-if="isRealMode && !providerOperationLoading" :operation="providerOperation" :can-write="canWriteProvider" :confirming="confirmingProviderOperation" @confirm="openProviderConfirmation" />
        <dl class="description-grid run-detail-grid">
          <div class="description-item"><dt>执行节点</dt><dd>{{ selectedRun.nodeName }}</dd></div><div class="description-item"><dt>触发方式</dt><dd>{{ selectedRun.trigger }}</dd></div>
          <div class="description-item"><dt>开始时间</dt><dd>{{ formatDateTime(selectedRun.startedAt) }}</dd></div><div class="description-item"><dt>持续时长</dt><dd>{{ selectedRun.duration }}</dd></div>
          <div class="description-item"><dt>处理数据</dt><dd>{{ selectedRun.size }} · {{ selectedRun.files }} 文件</dd></div><div class="description-item"><dt>核验状态</dt><dd>{{ selectedRun.verification }}</dd></div>
        </dl>
        <section class="detail-section"><h3>阶段日志</h3><ol class="run-log"><li v-for="(log, index) in selectedRun.logs" :key="`${index}-${log}`"><span>{{ String(index + 1).padStart(2, '0') }}</span><code>{{ log }}</code></li></ol></section>
        <ElCollapse v-if="isRealMode" class="run-notes-collapse">
          <ElCollapseItem name="notes" data-testid="run-notes">
            <template #title>运行备注（可选）<span v-if="runNotes.length" class="notes-count">{{ runNotes.length }}</span></template>
            <div class="notes-heading"><ElButton text type="primary" :loading="notesLoading" @click="loadRunNotes(selectedRun.id)">刷新备注</ElButton></div>
          <ElForm v-if="canWriteNotes" label-position="top" class="note-compose">
            <ElFormItem label="新增备注"><ElInput v-model="newNoteBody" type="textarea" :rows="3" maxlength="4000" show-word-limit placeholder="补充人工核查结论或后续处理上下文" data-testid="run-note-new-body" /></ElFormItem>
            <ElButton type="primary" :loading="creatingNote" :disabled="!newNoteBody.trim()" data-testid="run-note-create" @click="createRunNote">保存备注</ElButton>
          </ElForm>
          <p v-else class="notes-permission">当前为普通用户查看权限，只能查看备注。</p>
          <ElSkeleton v-if="notesLoading" :rows="4" animated class="notes-loading" />
          <ElAlert v-else-if="notesError" :title="notesError" type="error" :closable="false" show-icon class="notes-status">
            <ElButton text type="primary" @click="loadRunNotes(selectedRun.id)">重试</ElButton>
          </ElAlert>
          <p v-else-if="!runNotes.length" class="notes-empty">暂无备注</p>
          <ol v-else class="run-notes">
            <li v-for="note in runNotes" :key="note.id" class="run-note">
              <div class="run-note__meta"><strong>{{ note.author }}</strong><time :datetime="note.createdAt">{{ formatDateTime(note.createdAt) }}</time><span v-if="note.updatedAt !== note.createdAt">已编辑 <time :datetime="note.updatedAt">{{ formatDateTime(note.updatedAt) }}</time></span></div>
              <template v-if="editingNoteId === note.id">
                <ElInput v-model="editingNoteBody" type="textarea" :rows="3" maxlength="4000" show-word-limit aria-label="编辑备注内容" data-testid="run-note-edit-body" />
                <div class="run-note__actions"><ElButton :disabled="mutatingNoteIds.includes(note.id)" @click="cancelEditNote">取消</ElButton><ElButton type="primary" :loading="mutatingNoteIds.includes(note.id)" :disabled="!editingNoteBody.trim()" data-testid="run-note-save" @click="saveRunNote(note)">保存修改</ElButton></div>
              </template>
              <template v-else>
                <p class="run-note__body">{{ note.body }}</p>
                <div v-if="canMutateNote(note)" class="run-note__actions"><ElButton text type="primary" :disabled="mutatingNoteIds.includes(note.id)" data-testid="run-note-edit" @click="startEditNote(note)">编辑</ElButton><ElButton text type="danger" :loading="mutatingNoteIds.includes(note.id)" data-testid="run-note-delete" @click="deleteRunNote(note)">删除</ElButton></div>
              </template>
            </li>
          </ol>
          </ElCollapseItem>
        </ElCollapse>
      </template>
      <template #footer><ElButton @click="detailVisible = false">关闭</ElButton><ElButton :icon="Download" @click="selectedRun && exportLogs(selectedRun)">导出脱敏日志</ElButton><ElButton v-if="selectedRun && isCancellableRun(selectedRun)" type="danger" plain :icon="Close" :loading="cancellingRunIds.includes(selectedRun.id)" @click="selectedRun && cancelRun(selectedRun)">取消运行</ElButton></template>
    </BaseDrawer>
    <ElDialog v-model="confirmDialogVisible" :title="confirmationOperation?.expired ? '过期计划重计划确认' : '云盘写入确认'" width="460px" :close-on-click-modal="false" :close-on-press-escape="!confirmingProviderOperation" :show-close="!confirmingProviderOperation" class="provider-confirm-dialog" @closed="confirmationOperation = null">
      <template v-if="confirmationOperation">
        <ElAlert :title="confirmationOperation.summary" :type="confirmationOperation.expired ? 'warning' : 'info'" :closable="false" show-icon />
        <p class="provider-confirm-copy">账号：{{ selectedAccount?.name || selectedRun?.targetAccountId || selectedTask?.targetAccountId }} · 运行：{{ confirmationOperation.runId }}</p>
        <p class="provider-confirm-copy">{{ confirmationOperation.expired ? '只归档尚未执行的旧计划并生成新计划；新计划会再次要求人工确认。' : '确认只绑定当前计划，不会自动批准下一阶段，也不会覆盖同名对象。计划引用和摘要由服务端再次比对。' }}</p>
      </template>
      <template #footer><ElButton :disabled="confirmingProviderOperation" @click="confirmDialogVisible = false">返回核对</ElButton><ElButton type="primary" :loading="confirmingProviderOperation" data-testid="provider-confirm-submit" @click="submitProviderConfirmation">{{ confirmationOperation?.expired ? '提交重计划' : '提交确认' }}</ElButton></template>
    </ElDialog>
  </div>
</template>

<style scoped>
.runs-tabs { padding: 0 20px; }
.runs-tabs :deep(.el-tabs__header) { margin-bottom: 0; }
.run-detail-head { display: flex; align-items: center; gap: 12px; margin-bottom: 16px; color: var(--muted); }
.run-detail-grid { margin: 20px 0; }
.run-package-target code, .run-package-path { display: block; font-family: var(--font-mono); font-size: 12px; line-height: 1.6; overflow-wrap: anywhere; }
.run-package-target code { padding: 12px; background: var(--surface-subtle); border-radius: 6px; }
@media (max-width: 767px) {
  :deep(.provider-confirm-dialog .el-dialog__footer) { display: flex; flex-wrap: wrap; gap: 8px; }
  :deep(.provider-confirm-dialog .el-dialog__footer .el-button) { min-height: 44px; margin-left: 0; }
}
.run-log { display: flex; flex-direction: column; gap: 0; margin: 0; padding: 0; list-style: none; }
.run-log li { display: grid; grid-template-columns: 28px minmax(0, 1fr); gap: 10px; padding: 10px 0; border-bottom: 1px solid var(--line); }
.run-log li > span { color: var(--muted); font-family: var(--font-mono); font-size: 12px; }
.run-log code { font-family: var(--font-mono); font-size: 12px; line-height: 1.6; overflow-wrap: anywhere; }
.run-notes-collapse { margin-top: 20px; border-top: 1px solid var(--line); }
.run-notes-collapse :deep(.el-collapse-item__header) { font-weight: 500; }
.notes-count { margin-left: 6px; color: var(--muted); font-size: 12px; }
.notes-empty { margin: 0; color: var(--muted); font-size: 12px; line-height: 1.6; }
.run-boundary { color: var(--ink-secondary); line-height: 1.7; }
.notes-heading { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; margin-bottom: 12px; }
.notes-heading h3 { margin: 0 0 4px; }
.notes-heading p { margin: 0; }
.note-compose { margin-top: 20px; padding-bottom: 20px; border-bottom: 1px solid var(--line); }
.notes-permission { margin: 16px 0 0; color: var(--ink-secondary); line-height: 1.6; }
.notes-loading, .notes-status { margin-top: 16px; }
.run-notes { display: flex; flex-direction: column; gap: 0; margin: 8px 0 0; padding: 0; list-style: none; }
.run-note { padding: 16px 0; border-bottom: 1px solid var(--line); }
.run-note:last-child { border-bottom: 0; }
.run-note__meta { display: flex; align-items: baseline; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; color: var(--muted); font-size: 12px; }
.run-note__meta strong { color: var(--ink); font-size: 14px; }
.run-note__meta time { font-family: var(--font-mono); }
.run-note__body { margin: 0; color: var(--ink-secondary); line-height: 1.7; white-space: pre-wrap; overflow-wrap: anywhere; }
.run-note__actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 8px; }
.provider-confirm-copy { color: var(--ink-secondary); line-height: 1.7; margin: 16px 0; }
@media (max-width: 767px) { .runs-tabs { padding-inline: 16px; } }
</style>
