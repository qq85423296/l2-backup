<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { AlarmClock, CircleCheck, Delete, EditPen, List, Plus, VideoPause, VideoPlay, Warning } from '@element-plus/icons-vue'
import PageHeader from '../../components/PageHeader.vue'
import MetricCard from '../../components/MetricCard.vue'
import PanelCard from '../../components/PanelCard.vue'
import StatusTag from '../../components/StatusTag.vue'
import TableToolbar from '../../components/TableToolbar.vue'
import BaseDrawer from '../../components/BaseDrawer.vue'
import TaskWizard from '../../components/TaskWizard.vue'
import RunLogsDrawer from '../../components/RunLogsDrawer.vue'
import BackupBrowserDialog from '../../components/BackupBrowserDialog.vue'
import { createDemoRun, workspaceState, type BackupTask } from '../../stores/workspace'
import { useMediaQuery } from '../../composables/useMediaQuery'
import { mockInfo, mockSuccess } from '../../utils/prototype'
import { isRealMode } from '../../config/runtime'
import { apiFetch } from '../../services/api'
import { refreshWorkspace } from '../../stores/live'
import { deleteBackupTask, getResourceDeletion, storageOperationError, type ResourceDeletion } from '../../services/storage'
import { isAccountAuthorizedStatus, providerCatalogCache, resolveAccountProviderUi } from '../../services/provider-catalog'
import { packageTargetDescription, packageTargetText, resolveTaskPackageTarget } from '../../utils/package-target'
import { createRequestId } from '../../utils/id'

const route = useRoute()
const router = useRouter()
const isMobile = useMediaQuery('(max-width: 767px)')
const search = ref('')
const status = ref('全部状态')
const refreshing = ref(false)
const wizardVisible = ref(false)
const detailVisible = ref(false)
const logVisible = ref(false)
const backupBrowserVisible = ref(false)
const browseTask = ref<BackupTask | null>(null)
const selectedLogRunId = ref<string | null>(null)
const selectedLogRun = computed(() => workspaceState.runs.find(run => run.id === selectedLogRunId.value) ?? null)
const selectedTask = ref<BackupTask | null>(null)
const applyingTaskIds = ref<string[]>([])
const changingTaskIds = ref<string[]>([])
const runningTaskIds = ref<string[]>([])
let applySequence = 0

const filteredTasks = computed(() => workspaceState.tasks.filter((task) => {
  const matchesSearch = `${task.name} ${task.nodeName} ${task.target}`.toLowerCase().includes(search.value.trim().toLowerCase())
  const stateLabel = taskStateLabel(task)
  const matchesStatus = status.value === '全部状态'
    || (status.value === '已启用' ? task.enabled : status.value === '已暂停' ? !task.enabled : stateLabel === status.value)
  return matchesSearch && matchesStatus
}))
const activeCount = computed(() => workspaceState.tasks.filter(task => task.enabled).length)
const strongCount = computed(() => workspaceState.tasks.filter(task => task.verification === '完整密文回读').length)
const attentionCount = computed(() => workspaceState.tasks.filter(task => task.lastResult === '结果未知' || task.configStatus === '待应用').length)

function taskBlockReason(task: BackupTask, enabling = false, applying = false) {
  const node = workspaceState.nodes.find(item => item.id === task.nodeId)
  const account = workspaceState.accounts.find(item => item.id === task.targetAccountId)
  if (enabling && task.manualOnly) return '手动测试任务不能启用定时调度'
  if (!account) return '存储空间不存在或已删除，请刷新快照'
  if (account.providerEnabled === false) return '存储类型已被管理员停用'
  const providerUi = resolveAccountProviderUi(account, providerCatalogCache())
  if (providerUi.requiresInteractiveAuth && !isAccountAuthorizedStatus(account.accountStatus || account.status)) {
    return '该存储空间尚未完成授权'
  }
  if (!node || node.status === '状态未知') return '节点状态未知，不能伪造执行受理'
  if (node.status !== '在线') return '节点不在线，不能请求执行或应用配置'
  if (!applying && node.configVersion !== node.appliedVersion) return '节点配置尚未应用，先处理配置边界'
  if (!node.roots.length) return '节点尚未设置本机授权根'
  return ''
}
function runBlockReason(task: BackupTask) {
  if (!task.manualOnly && !task.enabled) return '计划任务已暂停；请先启用计划，再创建普通手动运行'
  return taskBlockReason(task, false, task.configStatus !== '已应用')
}
/** 服务端托管目标路径（按 Provider 元数据推导，与品牌无关）。 */
function hasServerManagedTarget(task: BackupTask) {
  const account = workspaceState.accounts.find(account => account.id === task.targetAccountId)
  return Boolean(account && resolveAccountProviderUi(account, providerCatalogCache()).serverManagedTarget)
}
function taskTarget(task: BackupTask) {
  return packageTargetText(resolveTaskPackageTarget(task))
}
function taskTargetDescription(task: BackupTask) {
  return packageTargetDescription(task, resolveTaskPackageTarget(task))
}
function taskPackageSummary(task: BackupTask) {
  if (typeof task.encrypted !== 'boolean') return task.package
  const packaging = task.package.split(' · ').filter(part => !/^AES-256(?:-GCM)?$/.test(part) && !['未加密', '标准 ZIP（未加密）'].includes(part))
  return [...packaging, task.encrypted ? 'AES-256-GCM' : '标准 ZIP（未加密）'].join(' · ')
}
/** 周期类型：手动 / 定时（具体周期在详情查看）。 */
function cycleTypeLabel(task: BackupTask) {
  if (task.manualOnly) return '手动'
  return task.scheduleConfig ? '定时' : '手动'
}
/** 最近结果：尚未执行、运行中、成功、失败、已取消、结果未知。 */
function lastResultLabel(task: BackupTask) {
  const value = (task.lastResult || '').trim()
  if (!value || value === '等待首次运行' || value === '尚未执行') return '尚未执行'
  if (['排队中', '运行中'].includes(value)) return value
  if (['强核验', '已暂停', '配置待应用', '等待首次运行'].includes(value)) return value
  return value
}
/** 任务状态：启用、暂停、配置应用中、资源不可用、删除中。 */
function taskStateLabel(task: BackupTask) {
  if (task.configStatus === '待应用') return '配置应用中'
  const account = workspaceState.accounts.find(item => item.id === task.targetAccountId)
  if (!account || account.providerEnabled === false) return '资源不可用'
  if (!task.enabled) return '暂停'
  return '启用'
}
function taskStateTone(task: BackupTask) {
  const label = taskStateLabel(task)
  if (label === '启用') return 'success' as const
  if (label === '配置应用中') return 'warning' as const
  if (label === '资源不可用') return 'danger' as const
  return 'neutral' as const
}
function accountName(accountId: string) {
  const account = workspaceState.accounts.find(item => item.id === accountId)
  return account?.name || '未知空间'
}
/** 任务的备份批次列表，从共享快照 versions 过滤。 */
function taskBatches(task: BackupTask) {
  return workspaceState.versions.filter(version => version.taskId === task.id).slice(0, 20)
}
function batchFileName(version: (typeof workspaceState.versions)[number]) {
  return version.packagePath?.split('/').pop() || version.id
}
function goRecovery(task: BackupTask) {
  detailVisible.value = false
  void router.push({ path: '/app/recovery', query: { task: task.id } })
}
function goRecoveryBatch(version: (typeof workspaceState.versions)[number]) {
  detailVisible.value = false
  void router.push({ path: '/app/recovery', query: { task: version.taskId, batch: version.id } })
}
function openTask(task: BackupTask) {
  selectedTask.value = task
  detailVisible.value = true
}
async function refresh() {
  if (!isRealMode) {
    refreshing.value = true
    window.setTimeout(() => { refreshing.value = false; mockSuccess('已刷新任务 DEMO 快照') }, 450)
    return
  }
  refreshing.value = true
  try {
    await refreshWorkspace()
    if (selectedTask.value) selectedTask.value = workspaceState.tasks.find(task => task.id === selectedTask.value?.id) ?? null
    ElMessage.success('已刷新真实任务快照')
  } catch (error) {
    ElMessage.error(error instanceof Error ? error.message : '刷新真实任务快照失败')
  } finally {
    refreshing.value = false
  }
}
async function pollAppliedTask(taskId: string, sequence: number) {
  for (let attempt = 0; attempt < 12; attempt += 1) {
    await new Promise(resolve => window.setTimeout(resolve, 1500))
    if (sequence !== applySequence) return
    try {
      await refreshWorkspace()
      const current = workspaceState.tasks.find(task => task.id === taskId)
      if (selectedTask.value?.id === taskId && current) selectedTask.value = current
      if (current?.configStatus === '已应用') {
        ElMessage.success('Agent 已确认应用配置，可再次点击“立即执行”或启用计划')
        return
      }
      if (current && /拒绝|失败/.test(current.lastResult)) {
        ElMessage.error(current.lastResult)
        return
      }
    } catch {
      return
    }
  }
  ElMessage.info('配置仍在等待 Agent 确认，请稍后刷新；不会静默创建运行')
}
async function requestApply(task: BackupTask) {
  const reason = taskBlockReason(task, false, true)
  if (reason) { mockInfo(reason); return }
  if (!isRealMode) {
    task.configStatus = '已应用'
    task.lastResult = '等待首次运行'
    task.lastTone = 'info'
    mockSuccess('DEMO 已模拟应用任务配置')
    return
  }
  if (applyingTaskIds.value.includes(task.id)) return
  applyingTaskIds.value.push(task.id)
  const sequence = ++applySequence
  try {
    await apiFetch(`/api/v1/backup-tasks/${encodeURIComponent(task.id)}/apply`, { method: 'POST' })
    ElMessage.info('配置应用请求已受理，正在等待 Agent ACK；确认前不会创建运行，确认后请再次操作')
    await refreshWorkspace()
    void pollAppliedTask(task.id, sequence)
  } catch (error) {
    ElMessage.error(error instanceof Error ? error.message : '提交配置应用请求失败')
  } finally {
    applyingTaskIds.value = applyingTaskIds.value.filter(id => id !== task.id)
  }
}
async function toggleTask(task: BackupTask, value: string | number | boolean) {
  const enabled = Boolean(value)
  if (task.manualOnly) {
    task.enabled = false
    mockInfo('手动测试任务不能启用定时调度')
    return
  }
  if (enabled && task.configStatus !== '已应用') {
    await requestApply(task)
    return
  }
  if (isRealMode) {
    if (changingTaskIds.value.includes(task.id)) return
    const reason = enabled ? taskBlockReason(task, true) : ''
    if (reason) { mockInfo(reason); return }
    changingTaskIds.value.push(task.id)
    try {
      await apiFetch(`/api/v1/backup-tasks/${encodeURIComponent(task.id)}/${enabled ? 'enable' : 'disable'}`, { method: 'POST' })
      await refreshWorkspace()
      ElMessage.success(enabled ? '任务已启用，计划状态以真实快照为准' : '任务已停用；中心不再发起新调度')
    } catch (error) {
      ElMessage.error(error instanceof Error ? error.message : '更新任务启停状态失败')
    } finally {
      changingTaskIds.value = changingTaskIds.value.filter(id => id !== task.id)
    }
    return
  }
  task.enabled = enabled
  task.nextRun = enabled ? task.plannedNextRun : '已暂停，不自动调度'
  mockSuccess(`DEMO 任务已${enabled ? '启用' : '暂停'}；未下发真实 Agent`)
}
async function runTask(task: BackupTask) {
  if (!task.manualOnly && !task.enabled) {
    mockInfo(runBlockReason(task))
    return
  }
  if (task.configStatus !== '已应用') {
    await requestApply(task)
    return
  }
  const reason = taskBlockReason(task)
  if (reason) { mockInfo(reason); return }
  try {
    await ElMessageBox.confirm(
      isRealMode ? `将为“${task.name}”创建真实运行请求。受理不代表成功，结果以 Agent 回执为准。` : `将为“${task.name}”创建 DEMO 运行请求，不会调用真实 Agent。`,
      '立即执行备份',
      { confirmButtonText: isRealMode ? '创建真实运行' : '创建 DEMO 运行', cancelButtonText: '取消', type: 'info' },
    )
  } catch { return }
  if (isRealMode) {
    if (runningTaskIds.value.includes(task.id)) return
    runningTaskIds.value.push(task.id)
    try {
      const result = await apiFetch<{ id?: string; runId?: string; run?: { id: string } }>(`/api/v1/backup-tasks/${encodeURIComponent(task.id)}/${task.manualOnly ? 'test-runs' : 'runs'}`, {
        method: 'POST', headers: { 'Idempotency-Key': createRequestId() },
      })
      const runId = result.run?.id ?? result.runId ?? result.id
      detailVisible.value = false
      ElMessage.info('真实运行请求已受理，等待节点执行与终态回执')
      try { await refreshWorkspace() } catch (error) {
        ElMessage.warning(`运行已受理，但快照刷新失败：${error instanceof Error ? error.message : '请稍后刷新'}`)
      }
      selectedLogRunId.value = runId || null
      logVisible.value = Boolean(runId)
    } catch (error) {
      ElMessage.error(error instanceof Error ? error.message : '创建真实运行请求失败')
    } finally {
      runningTaskIds.value = runningTaskIds.value.filter(id => id !== task.id)
    }
    return
  }
  const run = createDemoRun(task)
  detailVisible.value = false
  mockSuccess('DEMO 运行请求已创建')
  selectedLogRunId.value = run.id
  logVisible.value = true
}
function openTaskLogs(task: BackupTask) {
  const run = [...workspaceState.runs]
    .filter(item => item.taskId === task.id)
    .sort((a, b) => b.startedAt.localeCompare(a.startedAt))[0]
  if (!run) {
    ElMessage.info('该任务尚无执行日志')
    return
  }
  selectedLogRunId.value = run.id
  logVisible.value = true
}

function taskBackupRoot(task: BackupTask) {
  const account = workspaceState.accounts.find(item => item.id === task.targetAccountId)
  const base = account?.fixedBackupDirectory || '/L2云备份'
  return `${base.replace(/\/+$/, '')}/${task.nodeName}/${account?.name || '未命名存储'}/${task.name}`
}
function canBrowseTask(task: BackupTask) {
  const account = workspaceState.accounts.find(item => item.id === task.targetAccountId)
  return Boolean(isRealMode && task.targetAccountId && account
    && resolveAccountProviderUi(account, providerCatalogCache()).backupBrowse)
}
function browseTaskBackups(task: BackupTask) {
  browseTask.value = task
  backupBrowserVisible.value = true
}

const editVisible = ref(false)
const editTask = ref<BackupTask | null>(null)
const editSaving = ref(false)
const editError = ref('')
const editForm = reactive({
  include: '', exclude: '', maxFileSizeMiB: 0, stableWindowSeconds: 0,
  keepLast: 14, minDays: 14, protectLatest: true,
})
const editAccount = computed(() => workspaceState.accounts.find(account => account.id === editTask.value?.targetAccountId) ?? null)
const editFixedBackupDirectory = computed(() => editAccount.value?.fixedBackupDirectory || editAccount.value?.root || '—')
function startEdit(task: BackupTask) {
  if (task.enabled) return
  const filters = task.filters
  const retention = task.retentionPolicy ?? workspaceState.retention.find(item => item.taskId === task.id)
  editTask.value = task
  editForm.include = (filters?.include ?? ['**/*']).join('\n')
  editForm.exclude = (filters?.exclude ?? []).join('\n')
  editForm.maxFileSizeMiB = (filters?.maxFileSizeBytes ?? 1024 * 1024 * 1024 * 1024) / (1024 * 1024)
  editForm.stableWindowSeconds = (filters?.stableWindowMs ?? 0) / 1000
  editForm.keepLast = retention?.keepLast ?? 14
  editForm.minDays = retention?.minDays ?? 14
  editForm.protectLatest = retention?.protectLatest ?? true
  editError.value = ''
  editVisible.value = true
}
function closeEdit() {
  if (!editSaving.value) editVisible.value = false
}
function globLines(value: string) {
  return value.split(/\r?\n/).map(item => item.trim()).filter(Boolean)
}
function editValidationError(task: BackupTask) {
  if (!Number.isSafeInteger(task.desiredVersion) || (task.desiredVersion ?? -1) < 0) return '任务缺少有效的 desiredVersion，请刷新后重试'
  if (!task.scheduleConfig) return '任务缺少执行计划配置，请刷新后重试'
  if (!Number.isFinite(editForm.maxFileSizeMiB) || editForm.maxFileSizeMiB <= 0 || editForm.maxFileSizeMiB > 1048576
    || !Number.isSafeInteger(editForm.maxFileSizeMiB * 1024 * 1024)) return '单文件大小上限必须大于 0 且不超过 1 TiB'
  if (!Number.isFinite(editForm.stableWindowSeconds) || editForm.stableWindowSeconds < 0 || editForm.stableWindowSeconds > 86400
    || !Number.isSafeInteger(editForm.stableWindowSeconds * 1000)) return '文件稳定窗口必须在 0 到 86400 秒之间'
  if (!Number.isInteger(editForm.keepLast) || editForm.keepLast < 1 || editForm.keepLast > 10000) return '保留最近合格版本数必须在 1 到 10000 之间'
  if (!Number.isInteger(editForm.minDays) || editForm.minDays < 0 || editForm.minDays > 36500) return '最短保留天数必须在 0 到 36500 之间'
  return ''
}
async function saveEdit() {
  const task = editTask.value
  if (!task || editSaving.value) return
  editError.value = editValidationError(task)
  if (editError.value) return
  const currentFilters = task.filters ?? {
    include: ['**/*'], exclude: [], maxFileSizeBytes: 1024 * 1024 * 1024 * 1024,
    stableWindowMs: 0, watchEnabled: false, watchDebounceMs: 60000,
  }
  editSaving.value = true
  let updated = false
  try {
    await apiFetch(`/api/v1/backup-tasks/${encodeURIComponent(task.id)}`, {
      method: 'PATCH',
      headers: { 'If-Match': String(task.desiredVersion) },
      json: {
        name: task.name,
        taskType: task.taskType || '普通目录完整快照',
        nodeId: task.nodeId,
        sourcePaths: [...task.sourcePaths],
        targetAccountId: task.targetAccountId,
        manualOnly: Boolean(task.manualOnly),
        subdirectory: task.subdirectory || '',
        schedule: task.scheduleConfig,
        verification: task.verification,
        package: task.package,
        encrypted: Boolean(task.encrypted),
        ...(task.encryptionLegacy === true ? { encryptionLegacy: true } : {}),
        retention: { keepLast: editForm.keepLast, minDays: editForm.minDays, protectLatest: editForm.protectLatest },
        filters: {
          ...currentFilters,
          include: globLines(editForm.include),
          exclude: globLines(editForm.exclude),
          maxFileSizeBytes: Math.round(editForm.maxFileSizeMiB * 1024 * 1024),
          stableWindowMs: Math.round(editForm.stableWindowSeconds * 1000),
        },
        timezone: task.timezone,
        revisionScope: 'runtime',
      },
    })
    updated = true
    await refreshWorkspace()
    if (selectedTask.value?.id === task.id) selectedTask.value = workspaceState.tasks.find(item => item.id === task.id) ?? null
    editVisible.value = false
    ElMessage.success('任务配置已保存')
  } catch (error) {
    const message = error instanceof Error ? error.message : '更新任务配置失败'
    if (updated) {
      editVisible.value = false
      ElMessage.warning(`任务配置已保存，但工作区刷新失败：${message}`)
    } else {
      editError.value = message
    }
  } finally {
    editSaving.value = false
  }
}

const deleteVisible = ref(false)
const deleteTarget = ref<BackupTask | null>(null)
const deletion = ref<ResourceDeletion | null>(null)
const deleteLoading = ref(false)
const deleteError = ref('')
const deleteContents = ref(false)
let deleteSequence = 0
let deleteTimer: number | undefined
let deleteAttempts = 0
const deletePending = computed(() => ['PENDING', 'RUNNING'].includes(deletion.value?.status || ''))
const deleteBusy = computed(() => deleteLoading.value || (deletePending.value && !deleteError.value))
const linkedVersions = computed(() => deleteTarget.value ? workspaceState.versions.filter(version => version.taskId === deleteTarget.value?.id) : [])
const deletionStatus = computed(() => {
  const status = deletion.value?.status
  if (deleteLoading.value && !status) return deleteContents.value ? '正在创建任务及云端内容删除请求' : '正在创建任务删除请求（保留云端备份内容）'
  if (deleteLoading.value) return deleteContents.value ? '正在查询任务及云端内容删除进度' : '正在查询任务配置删除进度（云端内容保留）'
  const statusCopy = deleteContents.value
    ? { PENDING: '删除已受理，等待任务配置及未锁定云端版本处理', RUNNING: '删除执行中，等待未锁定云端版本删除 ACK', SUCCEEDED: '任务配置及未锁定云端版本删除已完成' }
    : { PENDING: '删除已受理，仅处理任务配置并保留云端备份内容', RUNNING: '任务配置删除执行中，云端备份内容保留', SUCCEEDED: '任务配置删除已完成，云端备份内容已保留' }
  return ({ ...statusCopy, FAILED: '删除失败', UNKNOWN: '删除结果未知', EXPIRED: '删除记录已过期' } as Record<string, string>)[status || ''] || '等待确认'
})
function clearDeleteTimer() {
  if (deleteTimer !== undefined) window.clearTimeout(deleteTimer)
  deleteTimer = undefined
}
function startDelete(task: BackupTask) {
  const sequence = ++deleteSequence
  clearDeleteTimer()
  if (!isRealMode) {
    void ElMessageBox.confirm(`仅删除 DEMO 任务“${task.name}”及本地演示版本，不影响真实云端。`, '删除 DEMO 任务', { type: 'warning' })
      .then(() => {
        if (sequence !== deleteSequence) return
        workspaceState.tasks = workspaceState.tasks.filter(item => item.id !== task.id)
        workspaceState.versions = workspaceState.versions.filter(version => version.taskId !== task.id)
        if (selectedTask.value?.id === task.id) {
          selectedTask.value = null
          detailVisible.value = false
        }
        mockSuccess('DEMO 任务及演示版本已删除')
      }).catch(() => undefined)
    return
  }
  deleteTarget.value = task
  deletion.value = null
  deleteLoading.value = false
  deleteError.value = ''
  deleteContents.value = false
  deleteAttempts = 0
  deleteVisible.value = true
}
function closeDelete() {
  if (deleteBusy.value) return
  deleteVisible.value = false
}
function scheduleDeletePoll(id: string, sequence: number) {
  if (sequence !== deleteSequence) return
  if (deleteAttempts >= 120) {
    deleteError.value = '删除进度轮询等待超时；任务未从前端移除，可使用同一 deletionId 重新检查。'
    return
  }
  clearDeleteTimer()
  deleteTimer = window.setTimeout(() => {
    deleteTimer = undefined
    void pollDeletion(id, sequence)
  }, 1500)
}
async function handleDeletion(current: ResourceDeletion, sequence: number) {
  const target = deleteTarget.value
  const targetId = target?.id
  const targetName = target?.name || targetId || '目标任务'
  const contentsDeleted = deleteContents.value
  if (sequence !== deleteSequence || !targetId) return
  deletion.value = current
  deleteError.value = ''
  if (['PENDING', 'RUNNING'].includes(current.status)) {
    deleteAttempts += 1
    scheduleDeletePoll(current.deletionId, sequence)
    return
  }
  if (current.status === 'SUCCEEDED') {
    deleteVisible.value = false
    try {
      await refreshWorkspace()
      if (sequence !== deleteSequence || deleteTarget.value?.id !== targetId) return
      if (selectedTask.value?.id === targetId) {
        selectedTask.value = null
        detailVisible.value = false
      }
      const successCopy = contentsDeleted
        ? `任务“${targetName}”的配置与定时调度已由服务端确认删除，所有未锁定云端版本已收到删除 ACK；运行历史以最新快照为准`
        : `任务“${targetName}”的配置与定时调度已由服务端确认删除；云端备份版本仍可用于恢复或手动删除，运行历史以最新快照为准`
      ElMessage.success(successCopy)
    } catch (error) {
      if (sequence !== deleteSequence || deleteTarget.value?.id !== targetId) return
      const refreshCopy = contentsDeleted
        ? `任务“${targetName}”的配置及未锁定云端版本删除已确认`
        : `任务“${targetName}”的配置删除已确认，云端备份内容保留`
      ElMessage.warning(`${refreshCopy}，但快照刷新失败：${error instanceof Error ? error.message : '请手动刷新'}`)
    }
    return
  }
  const fallback = current.status === 'UNKNOWN'
    ? '删除结果未知，任务和版本仍按服务端快照保留；请使用同一 deletionId 重新检查。'
    : current.status === 'EXPIRED'
      ? '删除进度记录已过期，不能据此判定任务已删除；请刷新任务快照核查。'
      : contentsDeleted
        ? '联动删除失败，任务和版本仍按服务端快照保留。'
        : '任务配置删除失败，未请求删除云端备份内容；任务和版本仍按服务端快照保留。'
  deleteError.value = storageOperationError(current.error) || fallback
}
async function pollDeletion(id: string, sequence: number) {
  if (sequence !== deleteSequence || deleteLoading.value) return
  deleteLoading.value = true
  try {
    const current = await getResourceDeletion(id)
    await handleDeletion(current, sequence)
  } catch (error) {
    if (sequence === deleteSequence) deleteError.value = `查询任务删除进度失败：${error instanceof Error ? error.message : '未知错误'}`
  } finally {
    if (sequence === deleteSequence) deleteLoading.value = false
  }
}
async function confirmDelete() {
  const task = deleteTarget.value
  if (!task || deleteBusy.value) return
  const sequence = deleteSequence
  const contentsDeleted = deleteContents.value
  deleteLoading.value = true
  try {
    const current = await deleteBackupTask(task.id, contentsDeleted)
    await handleDeletion(current, sequence)
  } catch (error) {
    if (sequence === deleteSequence) deleteError.value = `创建任务删除请求失败：${error instanceof Error ? error.message : '未知错误'}`
  } finally {
    if (sequence === deleteSequence) deleteLoading.value = false
  }
}
function recheckDeletion() {
  const current = deletion.value
  if (!current || deleteBusy.value) return
  deleteAttempts = 0
  deleteError.value = ''
  void pollDeletion(current.deletionId, deleteSequence)
}
function formatBytes(bytes: number) {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let value = bytes
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1 }
  return `${unit ? value.toFixed(1) : value} ${units[unit]}`
}
function onCreated(task: BackupTask) {
  selectedTask.value = task
  detailVisible.value = true
}
onMounted(() => { if (route.query.create === '1') wizardVisible.value = true })
onBeforeUnmount(() => {
  applySequence += 1
  deleteSequence += 1
  clearDeleteTimer()
})
</script>

<template>
  <div>
    <PageHeader title="任务管理">
      <template #actions><ElButton type="primary" :icon="Plus" @click="wizardVisible = true">新建备份任务</ElButton></template>
    </PageHeader>

    <PanelCard flush>
      <TableToolbar v-model:search="search" placeholder="搜索任务、节点或目标" :refreshing="refreshing" @refresh="refresh">
        <template #filters><ElSelect v-model="status" aria-label="任务状态"><ElOption label="全部状态" value="全部状态" /><ElOption label="已启用" value="已启用" /><ElOption label="已暂停" value="已暂停" /><ElOption label="配置应用中" value="配置应用中" /><ElOption label="删除中" value="删除中" /></ElSelect></template>
      </TableToolbar>
      <ElTable :data="filteredTasks">
        <ElTableColumn label="任务名称" min-width="190" show-overflow-tooltip><template #default="{ row }"><button class="text-link cell-main" @click="openTask(row)">{{ row.name }}</button></template></ElTableColumn>
        <ElTableColumn label="周期类型" width="110"><template #default="{ row }"><span class="cell-main">{{ cycleTypeLabel(row) }}</span></template></ElTableColumn>
        <ElTableColumn label="节点名称" min-width="150" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ row.nodeName }}</span></template></ElTableColumn>
        <ElTableColumn label="备份源路径" min-width="200" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ row.sourcePaths.join('；') || '—' }}</span></template></ElTableColumn>
        <ElTableColumn label="存储空间" min-width="150" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ accountName(row.targetAccountId) }}</span></template></ElTableColumn>
        <ElTableColumn label="备份目标路径" min-width="240" show-overflow-tooltip><template #default="{ row }"><code class="cell-main task-target-path" data-testid="task-target">{{ taskTarget(row) }}</code></template></ElTableColumn>
        <ElTableColumn label="最近结果" width="110"><template #default="{ row }"><StatusTag :status="lastResultLabel(row)" :type="row.lastTone" /></template></ElTableColumn>
        <ElTableColumn label="任务状态" width="110"><template #default="{ row }"><StatusTag :status="taskStateLabel(row)" :type="taskStateTone(row)" /></template></ElTableColumn>
        <ElTableColumn label="操作" width="440" :fixed="isMobile ? false : 'right'">
          <template #default="{ row }"><div class="table-actions">
            <ElButton v-if="isRealMode && !row.manualOnly" text :type="row.enabled ? 'warning' : 'success'" :loading="changingTaskIds.includes(row.id)" :icon="row.enabled ? VideoPause : VideoPlay" @click="toggleTask(row, !row.enabled)">{{ row.enabled ? '暂停' : '启用' }}</ElButton>
            <ElTooltip :disabled="!runBlockReason(row)" :content="runBlockReason(row)"><span><ElButton text type="primary" :disabled="Boolean(runBlockReason(row))" :loading="runningTaskIds.includes(row.id) || applyingTaskIds.includes(row.id)" :icon="VideoPlay" @click="runTask(row)">立即执行</ElButton></span></ElTooltip>
            <ElTooltip v-if="isRealMode" :disabled="!row.enabled" content="仅已暂停任务可编辑配置"><span><ElButton text type="primary" :icon="EditPen" :disabled="row.enabled" @click="startEdit(row)">编辑</ElButton></span></ElTooltip>
            <ElButton v-if="canBrowseTask(row)" text @click="browseTaskBackups(row)">查看备份</ElButton>
            <ElButton text @click="openTaskLogs(row)">详情</ElButton>
            <ElButton text type="danger" :icon="Delete" @click="startDelete(row)">删除</ElButton>
          </div></template>
        </ElTableColumn>
        <template #empty><ElEmpty description="没有匹配的备份任务" :image-size="72" /></template>
      </ElTable>
      <div class="pagination-bar"><span>共 {{ filteredTasks.length }} 个任务</span></div>
    </PanelCard>

    <TaskWizard v-model="wizardVisible" @created="onCreated" />
    <RunLogsDrawer v-model="logVisible" :run="selectedLogRun" />
    <BackupBrowserDialog
      v-model="backupBrowserVisible"
      :account-id="browseTask?.targetAccountId || ''"
      :root-path="browseTask ? taskBackupRoot(browseTask) : ''"
      :title="browseTask ? `查看备份 · ${browseTask.name}` : '查看备份'"
    />

    <BaseDrawer v-model="detailVisible" :title="selectedTask?.name ?? '任务详情'">
      <template v-if="selectedTask">
        <div class="task-detail-head"><StatusTag :status="`最近结果：${lastResultLabel(selectedTask)}`" :type="selectedTask.lastTone" /><StatusTag :status="`任务状态：${taskStateLabel(selectedTask)}`" :type="taskStateTone(selectedTask)" /></div>
        <dl class="description-grid">
          <div class="description-item"><dt>执行节点</dt><dd>{{ selectedTask.nodeName }}</dd></div><div class="description-item"><dt>任务类型</dt><dd>{{ selectedTask.taskType || selectedTask.source }}</dd></div>
          <div class="description-item"><dt>执行计划</dt><dd>{{ selectedTask.schedule }} · {{ selectedTask.timezone }}</dd></div><div class="description-item"><dt>下次执行</dt><dd>{{ selectedTask.nextRun }}</dd></div>
          <div class="description-item"><dt>最低核验</dt><dd>{{ selectedTask.verification }}</dd></div><div class="description-item"><dt>最近合格备份</dt><dd>{{ selectedTask.lastSuccess }}</dd></div>
          <div class="description-item"><dt>打包与加密</dt><dd data-testid="task-package-mode">{{ taskPackageSummary(selectedTask) }}</dd></div><div class="description-item"><dt>保留策略</dt><dd>{{ selectedTask.retention }}</dd></div>
        </dl>
        <section class="detail-section"><h3>备份源路径</h3><div v-for="path in selectedTask.sourcePaths" :key="path" class="task-path"><code>{{ path }}</code></div></section>
        <section v-if="isRealMode && selectedTask.filters" class="detail-section"><h3>任务过滤</h3><dl class="description-grid"><div class="description-item"><dt>单文件上限 / 稳定窗口</dt><dd>{{ formatBytes(selectedTask.filters.maxFileSizeBytes) }} · {{ selectedTask.filters.stableWindowMs / 1000 }} 秒</dd></div><div class="description-item"><dt>文件变更监听</dt><dd>{{ selectedTask.filters.watchEnabled ? '已启用' : '未启用' }}</dd></div></dl></section>
        <section class="detail-section"><h3>{{ hasServerManagedTarget(selectedTask) ? '备份目标路径' : '存储目标' }}</h3><div class="task-path"><code data-testid="task-detail-target">{{ taskTarget(selectedTask) }}</code></div><p class="form-note">{{ hasServerManagedTarget(selectedTask) ? taskTargetDescription(selectedTask) : `目标子目录：${selectedTask.subdirectory || '（账号根目录）'}` }}</p></section>
        <section class="detail-section">
          <div class="task-batch-head">
            <h3>备份批次</h3>
            <ElButton text type="primary" @click="goRecovery(selectedTask)">去恢复中心下载</ElButton>
          </div>
          <ElTable :data="taskBatches(selectedTask)" size="small">
            <ElTableColumn label="时间" width="170" prop="createdAt" />
            <ElTableColumn label="文件名" min-width="200" show-overflow-tooltip><template #default="{ row }"><code class="task-batch-name">{{ batchFileName(row) }}</code></template></ElTableColumn>
            <ElTableColumn label="大小" width="100" prop="size" />
            <ElTableColumn label="结果" width="90"><template #default="{ row }"><StatusTag :status="row.verification" :type="row.tone" /></template></ElTableColumn>
            <ElTableColumn label="操作" width="90"><template #default="{ row }"><div class="table-actions"><ElButton text type="primary" @click="goRecoveryBatch(row)">恢复</ElButton></div></template></ElTableColumn>
            <template #empty><ElEmpty description="该任务尚无备份批次" :image-size="48" /></template>
          </ElTable>
        </section>
        <ElAlert v-if="selectedTask.configStatus !== '已应用'" title="配置尚未应用；点击“立即执行”会先请求应用并等待 Agent ACK，不会静默创建运行。" type="info" :closable="false" show-icon />
      </template>
      <template #footer><ElButton @click="detailVisible = false">关闭</ElButton></template>
    </BaseDrawer>

    <ElDialog
      v-model="editVisible"
      :title="editTask ? `编辑配置 · ${editTask.name}` : '编辑配置'"
      width="720px"
      align-center
      :close-on-click-modal="false"
      :close-on-press-escape="!editSaving"
      :show-close="!editSaving"
      class="task-edit-dialog"
    >
      <ElForm v-if="editTask" label-position="top" @submit.prevent="saveEdit">
        <div class="task-edit-grid">
          <ElFormItem label="执行节点"><ElInput :model-value="editTask.nodeName" readonly data-testid="task-edit-node" /></ElFormItem>
          <ElFormItem label="存储账号"><ElInput :model-value="editAccount?.name || editTask.targetAccountId" readonly data-testid="task-edit-account" /></ElFormItem>
        </div>
        <ElFormItem label="来源路径"><ElInput :model-value="editTask.sourcePaths.join('\n')" type="textarea" :autosize="{ minRows: 2, maxRows: 4 }" readonly data-testid="task-edit-sources" /></ElFormItem>
        <ElFormItem label="固定备份目录"><ElInput :model-value="editFixedBackupDirectory" readonly data-testid="task-edit-directory" /></ElFormItem>
        <div class="task-edit-grid">
          <ElFormItem label="包含规则（每行一项）"><ElInput v-model="editForm.include" type="textarea" :rows="4" data-testid="task-edit-include" /></ElFormItem>
          <ElFormItem label="排除规则（每行一项）"><ElInput v-model="editForm.exclude" type="textarea" :rows="4" data-testid="task-edit-exclude" /></ElFormItem>
        </div>
        <div class="task-edit-grid">
          <ElFormItem label="单文件大小上限（MiB）" required><ElInputNumber v-model="editForm.maxFileSizeMiB" :min="1 / 1048576" :max="1048576" :step="1" class="full-control" data-testid="task-edit-max-size" /></ElFormItem>
          <ElFormItem label="文件稳定窗口（秒）" required><ElInputNumber v-model="editForm.stableWindowSeconds" :min="0" :max="86400" :step="1" class="full-control" data-testid="task-edit-stable-window" /></ElFormItem>
        </div>
        <div class="task-edit-grid">
          <ElFormItem label="保留最近合格版本数" required><ElInputNumber v-model="editForm.keepLast" :min="1" :max="10000" :step="1" step-strictly class="full-control" data-testid="task-edit-keep-last" /></ElFormItem>
          <ElFormItem label="最短保留天数" required><ElInputNumber v-model="editForm.minDays" :min="0" :max="36500" :step="1" step-strictly class="full-control" data-testid="task-edit-min-days" /></ElFormItem>
        </div>
        <ElFormItem><ElCheckbox v-model="editForm.protectLatest" data-testid="task-edit-protect-latest">保护最新合格版本</ElCheckbox></ElFormItem>
        <ElAlert title="保留份数与最短天数同时生效；最短天数设为 0 时仅按份数清理。" type="info" :closable="false" show-icon />
        <ElAlert v-if="editError" :title="editError" type="error" :closable="false" show-icon data-testid="task-edit-error" />
      </ElForm>
      <template #footer><ElButton :disabled="editSaving" @click="closeEdit">取消</ElButton><ElButton type="primary" :loading="editSaving" data-testid="task-edit-save" @click="saveEdit">保存配置</ElButton></template>
    </ElDialog>

    <ElDialog v-model="deleteVisible" title="删除备份任务" width="580px" :close-on-click-modal="false" :close-on-press-escape="!deleteBusy" :show-close="!deleteBusy" class="task-delete-dialog" @close="closeDelete">
      <template v-if="deleteTarget">
        <ElAlert title="两种模式都会删除任务配置并停止定时调度。失败或结果未知会继续显示，最终以服务端保护检查、回执和最新快照为准。" type="info" :closable="false" show-icon />
        <ElRadioGroup v-model="deleteContents" :disabled="deleteBusy || Boolean(deletion)" class="delete-mode-options" aria-label="删除范围">
          <div class="delete-mode-option">
            <ElRadio :value="false" data-testid="delete-preserve-mode">仅删除任务配置，保留云端备份内容</ElRadio>
            <p>保留全部云端备份版本，之后仍可用于恢复，也可在“备份版本”中手动删除。</p>
          </div>
          <div class="delete-mode-option delete-mode-option--danger">
            <ElRadio :value="true" data-testid="delete-contents-mode">同时删除云端备份内容</ElRadio>
            <p>明确选择后才会请求删除云端内容；未锁定版本将在云端删除 ACK 后移除。</p>
          </div>
        </ElRadioGroup>
        <ElAlert v-if="!deleteContents" title="本模式不请求删除云端内容；保留版本仍可恢复或手动删除。活动运行等任务级服务端保护仍然有效。" type="success" :closable="false" show-icon class="delete-mode-alert" />
        <ElAlert v-else title="危险：所有未锁定版本将在云端 ACK 后被永久删除，且无法恢复。服务端仍会检查活动运行、锁定版本和活动恢复；这些保护不会被隐藏或绕过。" type="error" :closable="false" show-icon class="delete-mode-alert" />
        <dl class="description-grid delete-summary"><div class="description-item"><dt>任务</dt><dd>{{ deleteTarget.name }}</dd></div><div class="description-item"><dt>任务 ID</dt><dd><code>{{ deleteTarget.id }}</code></dd></div><div class="description-item"><dt>执行节点</dt><dd>{{ deleteTarget.nodeName }}</dd></div><div class="description-item"><dt>关联云端版本</dt><dd>{{ linkedVersions.length }} 份<span v-if="deleteContents">（锁定 {{ linkedVersions.filter(version => version.locked).length }} 份）</span></dd></div></dl>
        <div v-if="deletion || deleteLoading" class="delete-progress"><span>{{ deletionStatus }}</span><code v-if="deletion">{{ deletion.deletionId }}</code></div>
        <ElAlert v-if="deletePending && !deleteError" :title="deleteContents ? '正在使用同一 deletionId 轮询；收到全部未锁定版本的删除 ACK 前不会从列表乐观移除任务。' : '正在使用同一 deletionId 轮询；收到任务配置删除 ACK 前不会从列表乐观移除任务，云端备份内容不参与本次删除。'" type="info" :closable="false" show-icon class="delete-status" />
        <ElAlert v-if="deleteError" :title="deleteError" type="error" :closable="false" show-icon class="delete-status" />
      </template>
      <template #footer><ElButton :disabled="deleteBusy" @click="closeDelete">取消</ElButton><ElButton v-if="deletion && !deleteBusy" @click="recheckDeletion">重新检查删除</ElButton><ElButton v-if="!deletion" type="danger" :loading="deleteLoading" @click="confirmDelete">{{ deleteContents ? '确认删除任务及云端内容' : '确认删除任务配置' }}</ElButton></template>
    </ElDialog>
  </div>
</template>

<style scoped>
.task-batch-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.task-batch-head h3 { margin: 0; }
.task-batch-name { font-family: var(--font-mono); font-size: 12px; overflow-wrap: anywhere; }
.task-detail-head { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 20px; }
.task-target-path { font-family: var(--font-mono); font-size: 12px; line-height: 1.6; overflow-wrap: anywhere; }
.task-path { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 12px; background: var(--surface-subtle); border-radius: 6px; }
.task-path code { font-family: var(--font-mono); font-size: 12px; overflow-wrap: anywhere; }
.task-edit-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
.delete-summary { margin: 18px 0; }
.delete-summary code { overflow-wrap: anywhere; }
.delete-mode-options { display: grid; gap: 10px; margin: 18px 0; }
.delete-mode-option { padding: 12px 14px; border: 1px solid var(--line); border-radius: 6px; }
.delete-mode-option--danger { background: var(--danger-soft); border-color: #f1c7c7; }
.delete-mode-option :deep(.el-radio) { height: auto; min-height: 32px; font-weight: 600; white-space: normal; }
.delete-mode-option :deep(.el-radio__label) { line-height: 1.5; }
.delete-mode-option p { margin: 4px 0 0 26px; color: var(--muted); font-size: 12px; line-height: 1.6; }
.delete-mode-alert { margin-bottom: 18px; }
.delete-progress { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 12px; background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 6px; }
.delete-progress code { color: var(--muted); font: 12px var(--font-mono); overflow-wrap: anywhere; }
.delete-status { margin-top: 14px; }
@media (max-width: 767px) {
  :deep(.task-delete-dialog), :deep(.task-edit-dialog) { width: 94vw; }
  .task-edit-grid { grid-template-columns: 1fr; gap: 0; }
  .delete-progress { align-items: flex-start; flex-direction: column; }
  :deep(.task-delete-dialog .el-dialog__footer .el-button) { min-height: 44px; }
}
</style>
