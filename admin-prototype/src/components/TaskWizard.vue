<script setup lang="ts">
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { CircleCheck, Search } from '@element-plus/icons-vue'
import { workspaceState, type BackupTask, type BackupTaskFilters } from '../stores/workspace'
import { mockInfo, mockSuccess } from '../utils/prototype'
import { ElMessage } from 'element-plus'
import { isRealMode } from '../config/runtime'
import { apiFetch } from '../services/api'
import { providerCatalogCache, resolveAccountProviderUi, type ResolvedProviderUi } from '../services/provider-catalog'
import { refreshWorkspace } from '../stores/live'
import DirectoryPicker from './DirectoryPicker.vue'
import { createRequestId } from '../utils/id'
import { statusLabel } from '../utils/status-label'

const visible = defineModel<boolean>({ default: false })
const emit = defineEmits<{ created: [task: BackupTask] }>()
const step = ref(0)
const scanning = ref(false)
const scanned = ref(false)
const creating = ref(false)
interface WizardScanResult {
  fileCount: number
  directoryCount: number
  totalBytes: number
  scannedAt: string
  finishedAt?: string
  limits: { maxFiles: number; maxBytes: number }
  truncated: boolean
  entries: Array<{ type: string; path: string; sizeBytes?: number }>
}
const scanResult = ref<WizardScanResult | null>(null)
const scanError = ref('')
let scanTimer: number | undefined
let demoScanTimer: number | undefined
let demoCreateTimer: number | undefined
let scanRequestSerial = 0
let demoSequence = 0
let demoTaskCounter = 0
function stopScanPolling() {
  if (scanTimer !== undefined) window.clearTimeout(scanTimer)
  scanTimer = undefined
}
function stopDemoScanTimer() {
  if (demoScanTimer !== undefined) window.clearTimeout(demoScanTimer)
  demoScanTimer = undefined
}
function stopDemoCreateTimer() {
  if (demoCreateTimer !== undefined) window.clearTimeout(demoCreateTimer)
  demoCreateTimer = undefined
}
function invalidateScans() {
  scanRequestSerial += 1
  demoSequence += 1
  scanning.value = false
  stopScanPolling()
  stopDemoScanTimer()
  stopDemoCreateTimer()
  if (!isRealMode) creating.value = false
}
const steps = ['基本信息', '备份来源', '执行计划', '存储目标', '打包与保留', '确认创建']
const form = reactive({
  name: 'DEMO-我的新备份任务', type: '普通目录完整快照', nodeId: 'demo-node-hz-01',
  sourcePath: '/www/backup', exclusions: '*.tmp\n*.part', scanSample: '',
  inclusions: '**/*', maxFileSizeMiB: 1048576, stableWindowSeconds: 0, watchEnabled: false, watchDebounceMs: 60000,
  frequency: '每天', time: '03:00', weekday: '星期日', mergeMissed: true,
  accountId: 'demo-storage-prod', subdirectory: '我的新任务', verification: '完整密文回读', executionMode: 'scheduled',
  packageMode: '复用已有压缩包', compression: 'zstd 3', encrypted: false,
  keepLast: 14, minDays: 14, protectLatest: true, notifyFailure: true,
})
const selectedNode = computed(() => workspaceState.nodes.find((node) => node.id === form.nodeId))
const selectedAccount = computed(() => workspaceState.accounts.find((account) => account.id === form.accountId))
/** 选中存储账号的 Provider 行为（由类型元数据推导，不识别任何具体品牌）。 */
const selectedProviderUi = computed<ResolvedProviderUi | null>(() => selectedAccount.value
  ? resolveAccountProviderUi(selectedAccount.value, providerCatalogCache())
  : null)
const availableNodes = computed(() => workspaceState.nodes.filter((node) => node.status === '在线' && node.roots.length > 0 && node.configVersion === node.appliedVersion))
const availableAccounts = computed(() => workspaceState.accounts.filter((account) => {
  if (account.providerEnabled === false) return false
  const ui = resolveAccountProviderUi(account, providerCatalogCache())
  if (!ui.requiresInteractiveAuth) return true
  const accountStatus = (account.accountStatus || account.status).toLowerCase()
  return ['manual-test-ready', 'active', 'authorized', 'available', 'ready', '可用', '授权有效'].includes(accountStatus)
}))
const isCloudAccount = computed(() => selectedProviderUi.value?.serverManagedTarget === true)
const isEncryptionFixed = computed(() => isRealMode && selectedProviderUi.value?.encryptionPolicy === 'fixed')
const fixedEncryptionDescription = computed(() => `${selectedAccount.value?.providerName || selectedAccount.value?.provider || '当前存储类型'} 任务固定使用 AES-256-GCM，不能提交标准 ZIP 或未加密配置。只有获得授权且持有主密钥（master key）的平台或 Agent 才能还原原始数据，仅有 ZIP 文件无法读取明文。`)
const isCloudManualOnly = computed(() => isCloudAccount.value && form.executionMode === 'manual')
/** 该存储类型是否提供显式手动测试任务（按元数据推导）。 */
const supportsManualTest = computed(() => selectedProviderUi.value?.manualTestTasks === true)
const scheduleText = computed(() => form.frequency === '每天' ? `每天 ${form.time}` : form.frequency === '每周' ? `每${form.weekday} ${form.time}` : `每 6 小时（从 ${form.time} 起）`)
const packageSummary = computed(() => [
  form.packageMode,
  ...(form.packageMode === '目录重新打包' ? [form.compression] : []),
  form.encrypted ? 'AES-256-GCM' : '标准 ZIP（未加密）',
].join(' · '))
const cloudTargetBase = computed(() => {
  const account = selectedAccount.value
  const base = account?.fixedBackupDirectory || '/L2云备份'
  const nodeName = selectedNode.value?.name || '<节点名称>'
  const accountName = account?.name || '<存储空间名称>'
  const taskName = form.name.trim() || '<任务名称>'
  return `${base.replace(/\/+$/, '')}/${nodeName}/${accountName}/${taskName}/`
})
const targetPath = computed(() => {
  const account = selectedAccount.value
  if (isRealMode && isCloudAccount.value) return `${cloudTargetBase.value}<时间戳>.zip`
  const base = account?.fixedBackupDirectory || account?.root || '未选择存储'
  const relative = form.subdirectory.replace(/^\/+|\/+$/g, '')
  return `${base.replace(/\/+$/, '')}${relative ? `/${relative}` : ''}`
})
/** 该存储类型是否支持文件变更监听（按元数据推导）。 */
const supportsWatch = computed(() => selectedProviderUi.value?.taskWatch === true)
function globLines(value: string) {
  return value.split(/\r?\n/).map(item => item.trim()).filter(Boolean)
}
function buildRealFilters(): BackupTaskFilters {
  return {
    include: globLines(form.inclusions),
    exclude: globLines(form.exclusions),
    maxFileSizeBytes: Math.round(form.maxFileSizeMiB * 1024 * 1024),
    stableWindowMs: Math.round(form.stableWindowSeconds * 1000),
    watchEnabled: form.watchEnabled,
    watchDebounceMs: Math.round(form.watchDebounceMs),
  }
}
function realFiltersError() {
  if (!Number.isFinite(form.maxFileSizeMiB) || form.maxFileSizeMiB <= 0 || form.maxFileSizeMiB > 1048576
    || !Number.isSafeInteger(form.maxFileSizeMiB * 1024 * 1024)) return '单文件大小上限必须大于 0 且不超过 1 TiB'
  if (!Number.isFinite(form.stableWindowSeconds) || form.stableWindowSeconds < 0 || form.stableWindowSeconds > 86400
    || !Number.isSafeInteger(form.stableWindowSeconds * 1000)) return '文件稳定窗口必须在 0 到 86400 秒之间'
  if (!Number.isSafeInteger(form.watchDebounceMs) || form.watchDebounceMs < 1000 || form.watchDebounceMs > 3600000) return '监听防抖必须在 1000 到 3600000 毫秒之间'
  return ''
}
function resetEncryptionForProvider() {
  if (isRealMode) form.encrypted = isEncryptionFixed.value
}
watch(visible, (open) => {
  invalidateScans()
  if (!open) {
    scanned.value = false
    scanResult.value = null
    scanError.value = ''
    return
  }
  step.value = 0
  scanned.value = false
  scanResult.value = null
  scanError.value = ''
  form.encrypted = false
  if (isRealMode) {
    form.name = ''
    form.nodeId = availableNodes.value[0]?.id ?? ''
    form.sourcePath = ''
    form.inclusions = '**/*'
    form.exclusions = ''
    form.maxFileSizeMiB = 1048576
    form.stableWindowSeconds = 0
    form.watchEnabled = false
    form.watchDebounceMs = 60000
    form.accountId = availableAccounts.value[0]?.id ?? ''
    form.subdirectory = ''
    form.verification = '完整密文回读'
    form.packageMode = '目录重新打包'
    form.compression = 'gzip'
    resetEncryptionForProvider()
  }
})
watch(() => form.nodeId, () => {
  invalidateScans()
  form.sourcePath = isRealMode ? '' : selectedNode.value?.roots[0] ?? ''
  scanned.value = false
  scanResult.value = null
  scanError.value = ''
})
watch(() => form.accountId, () => {
  demoSequence += 1
  stopDemoCreateTimer()
  if (!isRealMode) creating.value = false
  if (isRealMode) {
    form.subdirectory = ''
    resetEncryptionForProvider()
  }
  if (!supportsWatch.value) form.watchEnabled = false
})
watch(() => form.sourcePath, () => {
  invalidateScans()
  scanned.value = false
  scanResult.value = null
  scanError.value = ''
})

function formatDemoDate(timestamp: number) {
  const date = new Date(timestamp)
  const pad = (value: number) => String(value).padStart(2, '0')
  return `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}`
}
function computeDemoNextRun() {
  const [hours, minutes] = (form.time || '03:00').split(':').map(Number)
  const reference = Date.UTC(2026, 10, 17, 9, 30)
  let candidate = Date.UTC(2026, 10, 17, hours, minutes)
  if (form.frequency === '每周') {
    const weekdays = ['星期日', '星期一', '星期二', '星期三', '星期四', '星期五', '星期六']
    const targetDay = Math.max(0, weekdays.indexOf(form.weekday))
    const deltaDays = (targetDay - new Date(candidate).getUTCDay() + 7) % 7
    candidate += deltaDays * 86400000
    if (candidate <= reference) candidate += 7 * 86400000
  } else if (form.frequency === '每 6 小时') {
    while (candidate <= reference) candidate += 6 * 3600000
  } else if (candidate <= reference) candidate += 86400000
  return `${formatDemoDate(candidate)}（DEMO）`
}
function unsafeSubdirectory(value: string) {
  const path = value.trim()
  return path.startsWith('/') || path.includes('\\') || path.includes('\0') || path.split('/').includes('..')
}
function validateStep() {
  if (step.value === 0 && (!form.name.trim() || !selectedNode.value)) { mockInfo('请填写任务名称并选择可用节点'); return false }
  if (step.value === 1 && !form.sourcePath) { mockInfo('请在目录树中选择最终来源目录'); return false }
  if (step.value === 1 && isRealMode && realFiltersError()) { mockInfo(realFiltersError()); return false }
  if (step.value === 3 && !availableAccounts.value.some(account => account.id === form.accountId)) { mockInfo('请选择已授权且可用的存储空间；执行节点与存储空间可以独立选择'); return false }
  if (step.value === 3 && ((!isRealMode && !form.subdirectory.trim()) || unsafeSubdirectory(form.subdirectory))) { mockInfo('目标子目录必须是固定根下的安全相对路径；留空使用默认运行目录'); return false }
  if (step.value === 3 && selectedAccount.value?.providerEnabled === false) { mockInfo('该存储类型已被管理员停用，请刷新后选择已启用类型'); return false }
  return true
}
function next() { if (validateStep()) step.value = Math.min(5, step.value + 1) }
function formatBytes(bytes: number) {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${(bytes / 1024 / 1024).toFixed(1)} MiB`
}
async function pollRealScan(id: string, serial: number, nodeId: string, sourcePath: string) {
  if (serial !== scanRequestSerial || nodeId !== form.nodeId || sourcePath !== form.sourcePath) return
  try {
    const response = await apiFetch<{ preview: { id: string; status: string; finishedAt?: string; result?: WizardScanResult; error?: { message?: string } } }>(`/api/v1/scan-previews/${encodeURIComponent(id)}`)
    if (serial !== scanRequestSerial || nodeId !== form.nodeId || sourcePath !== form.sourcePath) return
    const status = response.preview.status.trim().toUpperCase()
    if (status === 'SUCCEEDED') {
      if (!response.preview.result) throw new Error('扫描预览 API 协议错误：成功状态的响应缺少 result。')
      scanResult.value = { ...response.preview.result, finishedAt: response.preview.finishedAt }
      scanned.value = true
      scanning.value = false
      return
    }
    if (status === 'UNKNOWN') {
      scanError.value = response.preview.error?.message || 'Agent 扫描结果未知，请人工核查，未继续轮询'
      scanning.value = false
      return
    }
    if (status === 'FAILED') {
      scanError.value = response.preview.error?.message || 'Agent 扫描失败'
      scanning.value = false
      return
    }
    if (!['PENDING', 'RUNNING'].includes(status)) throw new Error('扫描预览返回了未识别的状态，已停止轮询，请核查服务端状态。')
  } catch (error) {
    if (serial === scanRequestSerial && nodeId === form.nodeId && sourcePath === form.sourcePath) {
      scanError.value = error instanceof Error ? error.message : '读取扫描预览失败'
      scanning.value = false
    }
    return
  }
  if (serial !== scanRequestSerial || nodeId !== form.nodeId || sourcePath !== form.sourcePath) return
  scanTimer = window.setTimeout(() => {
    scanTimer = undefined
    void pollRealScan(id, serial, nodeId, sourcePath)
  }, 1200)
}
async function scanPreview() {
  if (!form.sourcePath) { mockInfo('请先选择来源目录'); return }
  const serial = ++scanRequestSerial
  const nodeId = form.nodeId
  const sourcePath = form.sourcePath
  scanning.value = true
  scanned.value = false
  scanResult.value = null
  scanError.value = ''
  stopScanPolling()
  stopDemoScanTimer()
  if (isRealMode) {
    try {
      const response = await apiFetch<{ preview: { id: string } }>('/api/v1/scan-previews', {
        method: 'POST',
        body: JSON.stringify({ nodeId, sourcePaths: [sourcePath], maxFiles: 10000, maxBytes: 1024 * 1024 * 1024 * 1024 }),
      })
      if (serial !== scanRequestSerial || nodeId !== form.nodeId || sourcePath !== form.sourcePath) return
      if (!response.preview?.id) throw new Error('创建扫描预览 API 协议错误：响应缺少 preview.id。')
      await pollRealScan(response.preview.id, serial, nodeId, sourcePath)
    } catch (error) {
      if (serial === scanRequestSerial && nodeId === form.nodeId && sourcePath === form.sourcePath) {
        scanError.value = error instanceof Error ? error.message : '创建扫描预览失败'
        scanning.value = false
      }
    }
    return
  }
  demoScanTimer = window.setTimeout(() => {
    demoScanTimer = undefined
    if (!visible.value || serial !== scanRequestSerial || nodeId !== form.nodeId || sourcePath !== form.sourcePath) return
    scanning.value = false
    scanned.value = true
    form.scanSample = 'DEMO 扫描预览：6 个样本对象，预计 18.4 GiB；结果已截断，不代表真实节点扫描。'
  }, 450)
}
onBeforeUnmount(() => {
  scanRequestSerial += 1
  demoSequence += 1
  stopScanPolling()
  stopDemoScanTimer()
  stopDemoCreateTimer()
})
function isCompleteBackupTask(value: unknown): value is BackupTask {
  if (!value || typeof value !== 'object') return false
  const task = value as Record<string, unknown>
  const stringFields = ['id', 'name', 'nodeId', 'nodeName', 'source', 'targetAccountId', 'target', 'schedule', 'nextRun', 'plannedNextRun', 'lastResult', 'lastSuccess', 'verification', 'retention', 'package', 'timezone']
  return stringFields.every(field => typeof task[field] === 'string' && (field === 'lastSuccess' || field === 'plannedNextRun' || Boolean(task[field])))
    && Array.isArray(task.sourcePaths) && task.sourcePaths.every(path => typeof path === 'string' && Boolean(path))
    && ['已应用', '待应用'].includes(String(task.configStatus))
    && ['success', 'warning', 'danger', 'info', 'neutral', 'primary'].includes(String(task.lastTone))
    && typeof task.enabled === 'boolean'
}
async function createRealTask() {
  if (!selectedNode.value || !selectedAccount.value) { mockInfo('请选择执行节点和已授权存储空间'); return }
  if (isEncryptionFixed.value) form.encrypted = true
  const manualOnly = isCloudManualOnly.value
  const cloudAccount = isCloudAccount.value
  creating.value = true
  let result: { id?: string; task?: BackupTask }
  try {
    const weekday = Math.max(0, ['星期日', '星期一', '星期二', '星期三', '星期四', '星期五', '星期六'].indexOf(form.weekday))
    result = await apiFetch<{ id?: string; task?: BackupTask }>('/api/v1/backup-tasks', {
      method: 'POST',
      headers: { 'Idempotency-Key': createRequestId() },
      body: JSON.stringify({
        name: form.name.trim(),
        taskType: form.type,
        nodeId: form.nodeId,
        sourcePaths: [form.sourcePath],
        filters: { ...buildRealFilters(), watchEnabled: isCloudAccount.value ? false : form.watchEnabled },
        targetAccountId: form.accountId,
        manualOnly,
        subdirectory: form.subdirectory.trim(),
        schedule: {
          frequency: form.frequency === '每天' ? 'daily' : form.frequency === '每周' ? 'weekly' : 'every6h',
          time: form.time,
          ...(form.frequency === '每周' ? { weekday } : {}),
        },
        verification: form.verification,
        encrypted: form.encrypted,
        package: packageSummary.value,
        retention: { keepLast: form.keepLast, minDays: form.minDays, protectLatest: form.protectLatest },
      }),
    })
  } catch (error) {
    creating.value = false
    ElMessage.error(error instanceof Error ? error.message : '创建真实备份任务失败')
    return
  }
  creating.value = false
  visible.value = false
  const taskId = result.task?.id ?? result.id
  const idText = taskId ? `任务 ID：${taskId}` : '创建响应缺少任务 ID'
  try {
    await refreshWorkspace()
  } catch (error) {
    ElMessage.warning(`任务创建请求已受理（${idText}），但快照刷新失败：${error instanceof Error ? error.message : '请稍后刷新'}。未打开可能不完整的任务详情。`)
    return
  }
  const task: unknown = taskId ? workspaceState.tasks.find(item => item.id === taskId) : undefined
  if (!isCompleteBackupTask(task)) {
    ElMessage.warning(`任务创建请求已受理（${idText}），但刷新后的快照中没有可验证的完整任务 DTO。请刷新列表核查，未打开任务详情。`)
    return
  }
  emit('created', task)
  const successText = manualOnly
    ? '手动测试任务已创建；应用配置后可测试执行，不会开启定时调度'
    : cloudAccount
      ? '周期备份任务已创建；应用并启用后按计划执行，结果以 Agent 回执为准'
      : '真实备份任务已创建；配置待应用且保持暂停'
  ElMessage.success(successText)
}

function nextDemoTaskId() {
  demoTaskCounter += 1
  const unique = typeof globalThis.crypto?.randomUUID === 'function' ? createRequestId() : `${Date.now().toString(36)}-${demoTaskCounter}`
  return `demo-task-local-${demoTaskCounter}-${unique}`
}
async function createTask() {
  if (isRealMode) { await createRealTask(); return }
  if (!selectedNode.value || !selectedAccount.value) { mockInfo('请选择执行节点和已授权存储空间'); return }
  creating.value = true
  const sequence = demoSequence
  const nodeId = form.nodeId
  const accountId = form.accountId
  const sourcePath = form.sourcePath
  stopDemoCreateTimer()
  demoCreateTimer = window.setTimeout(() => {
    demoCreateTimer = undefined
    if (!visible.value || sequence !== demoSequence || nodeId !== form.nodeId || accountId !== form.accountId || sourcePath !== form.sourcePath) return
    const node = selectedNode.value
    const account = selectedAccount.value
    if (!node || !account || node.id !== nodeId || account.id !== accountId) {
      creating.value = false
      return
    }
    const task: BackupTask = {
      id: nextDemoTaskId(),
      name: form.name.trim(), nodeId: node.id, nodeName: node.name,
      source: form.type, sourcePaths: [sourcePath], targetAccountId: account.id,
      target: targetPath.value, schedule: scheduleText.value, configStatus: '待应用',
      nextRun: '配置应用后计算', plannedNextRun: computeDemoNextRun(),
      lastResult: '配置待应用', lastTone: 'warning', lastSuccess: '尚无', enabled: false,
      verification: form.verification, retention: `最近 ${form.keepLast} 份，至少 ${form.minDays} 天`,
      package: packageSummary.value, encrypted: form.encrypted,
      timezone: 'Asia/Shanghai', taskType: form.type, subdirectory: form.subdirectory,
    }
    workspaceState.tasks.push(task)
    workspaceState.retention.push({ taskId: task.id, taskName: task.name, keepLast: form.keepLast, minDays: form.minDays, protectLatest: form.protectLatest, lockedCount: 0, candidateCount: 0, updatedAt: '2026-11-17 09:30（DEMO）' })
    creating.value = false
    visible.value = false
    emit('created', task)
    mockSuccess('DEMO 任务已保存为待应用且暂停；尚未向真实节点下发配置')
  }, 450)
}
</script>

<template>
  <ElDialog v-model="visible" :title="isCloudManualOnly ? '新建手动测试备份' : isCloudAccount ? '新建周期备份' : '新建自动备份'" width="780px" :close-on-click-modal="false" :close-on-press-escape="!creating" :show-close="!creating" class="task-wizard">
    <div class="mobile-step-label">第 {{ step + 1 }} / 6 步 · {{ steps[step] }}</div>
    <ElSteps :active="step" align-center class="wizard-steps task-steps"><ElStep v-for="label in steps" :key="label" :title="label" /></ElSteps>

    <div class="task-wizard__body">
      <section v-if="step === 0" class="wizard-section">
        <h3>任务与执行节点</h3><p>只能使用在线、配置已应用且已有本机授权根的节点。</p>
        <ElForm label-position="top">
          <ElFormItem label="任务名称" required><ElInput v-model="form.name" maxlength="60" show-word-limit /></ElFormItem>
          <ElFormItem label="任务类型"><ElRadioGroup v-model="form.type" :disabled="isRealMode" :title="isRealMode ? '首版任务类型固定为普通目录完整快照' : undefined"><ElRadioButton label="普通目录完整快照" value="普通目录完整快照" /><ElRadioButton label="已有备份产物发现" value="已有备份产物发现" /></ElRadioGroup></ElFormItem>
          <ElFormItem label="执行节点" required><ElSelect v-model="form.nodeId" class="full-control"><ElOption v-for="node in availableNodes" :key="node.id" :label="node.name" :value="node.id"><span>{{ node.name }}</span><span class="option-note">{{ node.version }}</span></ElOption></ElSelect><div class="form-note">状态未知、配置待应用或没有本机授权的节点不会出现在可选范围。</div></ElFormItem>
        </ElForm>
      </section>

      <section v-else-if="step === 1" class="wizard-section">
        <h3>选择本机授权来源</h3><p>{{ selectedNode?.name }} 只提供以下来源根；中心不能浏览或扩大本机白名单。</p>
        <ElForm label-position="top">
          <ElFormItem v-if="isRealMode" label="来源目录树" required>
            <DirectoryPicker v-model="form.sourcePath" mode="source" :node-id="form.nodeId" :roots="selectedNode?.roots ?? []" />
            <div class="form-note">已选来源：{{ form.sourcePath || '尚未选择最终目录' }}</div>
          </ElFormItem>
          <ElFormItem v-else label="来源根目录" required><ElSelect v-model="form.sourcePath" class="full-control"><ElOption v-for="root in selectedNode?.roots ?? []" :key="root" :label="root" :value="root" /></ElSelect></ElFormItem>
          <ElFormItem v-if="isRealMode" label="包含规则（每行一个 glob）"><ElInput v-model="form.inclusions" type="textarea" :rows="3" placeholder="**/*" data-testid="task-filter-include" /><div class="form-note">规则匹配来源根目录下的相对路径，默认包含全部文件。</div></ElFormItem>
          <ElFormItem :label="isRealMode ? '排除规则（每行一个 glob）' : '排除规则（每行一条）'"><ElInput v-model="form.exclusions" type="textarea" :rows="3" :placeholder="isRealMode ? '例如：*.tmp' : undefined" data-testid="task-filter-exclude" /><div class="form-note">{{ isRealMode ? '排除规则不会删除或修改源文件。' : '排除只作用于扫描输入，不会删除或修改源文件。' }}</div></ElFormItem>
          <template v-if="isRealMode">
            <div class="form-grid-2 filter-fields">
              <ElFormItem label="单文件大小上限（MiB）" required><ElInputNumber v-model="form.maxFileSizeMiB" :min="1 / 1048576" :max="1048576" :step="1" class="full-control" data-testid="task-filter-max-size" /></ElFormItem>
              <ElFormItem label="文件稳定窗口（秒）" required><ElInputNumber v-model="form.stableWindowSeconds" :min="0" :max="86400" :step="1" class="full-control" data-testid="task-filter-stable-window" /></ElFormItem>
            </div>
            <ElCheckbox v-model="form.watchEnabled" :disabled="!supportsWatch" data-testid="task-filter-watch-enabled">启用文件变更监听</ElCheckbox>
            <ElFormItem v-if="form.watchEnabled" label="监听防抖（毫秒）" class="watch-debounce-field"><ElInputNumber v-model="form.watchDebounceMs" :min="1000" :max="3600000" :step="1000" class="full-control" data-testid="task-filter-watch-debounce" /></ElFormItem>
            <div class="form-note filter-watch-note">{{ !supportsWatch ? '当前存储类型不支持文件变更监听；普通周期和手动执行不受影响。' : '过滤、稳定窗口和监听设置随任务配置保存；节点实际应用与执行结果分别以 Agent 回执为准。' }}</div>
          </template>
          <ElButton :icon="Search" :loading="scanning" :disabled="scanning" :title="isRealMode ? '由当前 Agent 执行真实只读扫描' : undefined" @click="scanPreview">{{ isRealMode ? '扫描预览' : '生成 DEMO 扫描预览' }}</ElButton>
          <ElAlert v-if="scanResult" title="真实扫描已完成" type="success" :closable="false" show-icon class="scan-result">
            <p>{{ scanResult.fileCount }} 个文件 · {{ scanResult.directoryCount }} 个目录 · {{ formatBytes(scanResult.totalBytes) }}；截断：{{ scanResult.truncated ? '是' : '否' }}</p>
            <p>预算：{{ scanResult.limits.maxFiles }} 文件 / {{ formatBytes(scanResult.limits.maxBytes) }}；扫描时间：{{ scanResult.scannedAt }}<template v-if="scanResult.finishedAt"> · 完成：{{ scanResult.finishedAt }}</template></p>
          </ElAlert>
          <ElTable v-if="scanResult" :data="scanResult.entries.slice(0, 10)" size="small" max-height="260" class="scan-result">
            <ElTableColumn prop="path" label="相对路径" min-width="300" /><ElTableColumn label="大小" width="110"><template #default="{ row }">{{ row.sizeBytes === undefined ? '目录' : formatBytes(row.sizeBytes) }}</template></ElTableColumn>
          </ElTable>
          <ElAlert v-if="scanError" :title="scanError" type="error" :closable="false" show-icon class="scan-result" />
          <ElAlert v-if="scanned && !isRealMode" :title="form.scanSample" type="info" :closable="false" show-icon class="scan-result" />
        </ElForm>
      </section>

      <section v-else-if="step === 2" class="wizard-section">
        <h3>{{ isCloudAccount ? '执行方式与周期' : '计划与补跑' }}</h3>
        <p>{{ isCloudAccount ? '该存储类型支持周期备份和显式手动测试；普通与计划执行不需要逐次人工验证。文件监听与离线自动写入仍保持关闭。' : '时区固定为 Asia/Shanghai；同任务默认禁止重叠执行。' }}</p>
        <ElRadioGroup v-if="isCloudAccount && supportsManualTest" v-model="form.executionMode" class="execution-mode">
          <ElRadioButton label="scheduled" value="scheduled">周期备份（按计划执行）</ElRadioButton>
          <ElRadioButton label="manual" value="manual">手动测试任务（不启用计划）</ElRadioButton>
        </ElRadioGroup>
        <ElAlert v-if="isCloudManualOnly" title="创建后先由 Agent 应用配置，再点击“立即执行”。此显式手动任务不会开启定时调度，执行结果以节点回执为准。" type="warning" :closable="false" show-icon />
        <ElAlert v-else-if="isCloudAccount" title="应用并启用后，到点直接创建真实运行，无需逐次人工确认；接口已接入，实际可用性以授权与执行回执为准。监听与离线写入保持关闭。" type="info" :closable="false" show-icon />
        <ElForm label-position="top">
          <div class="form-grid-2"><ElFormItem label="执行频率"><ElSelect v-model="form.frequency" class="full-control"><ElOption label="每天" value="每天" /><ElOption label="每周" value="每周" /><ElOption label="每 6 小时" value="每 6 小时" /></ElSelect></ElFormItem><ElFormItem label="开始时间"><ElTimePicker v-model="form.time" format="HH:mm" value-format="HH:mm" class="full-control" /></ElFormItem></div>
          <ElFormItem v-if="form.frequency === '每周'" label="星期"><ElSelect v-model="form.weekday" class="full-control"><ElOption v-for="day in ['星期日','星期一','星期二','星期三','星期四','星期五','星期六']" :key="day" :label="day" :value="day" /></ElSelect></ElFormItem>
          <ElCheckbox v-model="form.mergeMissed" :disabled="isRealMode" :title="isRealMode ? '后续计划：错过执行补跑策略尚未纳入 MVP 创建契约' : undefined">错过执行后合并补跑一次</ElCheckbox>
          <ElAlert title="补跑只能处理当前仍存在的文件，不能重建过去时点的数据。" type="info" :closable="false" show-icon class="scan-result" />
          <div class="schedule-preview"><span>{{ isRealMode ? '计划由控制面保存，配置应用并启用后计算下次执行' : '下一次 DEMO 计划（配置应用并启用后生效）' }}</span><strong>{{ scheduleText }}</strong><code>{{ isRealMode ? '配置应用后计算' : computeDemoNextRun() }}</code></div>
        </ElForm>
      </section>

      <section v-else-if="step === 3" class="wizard-section">
        <h3>存储目标与最低核验</h3><p>{{ isRealMode && isCloudAccount ? '云盘路径由服务端按当前任务坐标自动生成，不可在向导中修改。' : '存储空间与执行节点独立选择；最终目录位于账号固定备份根内，后端仍会重复校验。' }}</p>
        <ElForm label-position="top">
          <ElFormItem label="存储账号" required><ElSelect v-model="form.accountId" class="full-control"><ElOption v-for="account in availableAccounts" :key="account.id" :label="`${account.name} · ${account.fixedBackupDirectory || account.root || '未配置目录'} · ${statusLabel(account.status)}`" :value="account.id" /></ElSelect></ElFormItem>
          <ElFormItem v-if="isRealMode && isCloudAccount" label="自动 ZIP 路径（只读）">
            <div class="immutable-target" data-testid="cloud-immutable-target">
              <span>自动目录</span><code data-testid="cloud-target-base">{{ cloudTargetBase }}</code>
              <span>最终 ZIP 路径</span><code data-testid="cloud-target-path">{{ targetPath }}</code>
            </div>
          </ElFormItem>
          <ElFormItem v-else-if="isRealMode" label="本地目标目录树">
            <DirectoryPicker v-model="form.subdirectory" mode="storage" :account-id="form.accountId" :fixed-root="selectedAccount?.fixedBackupDirectory || '/'" :selection-enabled="true" />
            <div class="form-note">目标账号：{{ selectedAccount?.name }}<br>固定根目录：{{ selectedAccount?.fixedBackupDirectory || '/' }}<br>已选相对子目录：{{ form.subdirectory || '（空）' }}<br>最终备份位置：{{ targetPath }}</div>
          </ElFormItem>
          <ElFormItem v-else label="目标子目录" required><ElInput v-model="form.subdirectory" placeholder="例如：订单库/每日" /><div class="form-note">完整目标：{{ targetPath }}</div></ElFormItem>
          <ElFormItem label="最低核验要求"><ElSelect v-model="form.verification" class="full-control" :disabled="isRealMode" :title="isRealMode ? 'Real MVP 仅接受 Agent 提交的强核验版本' : undefined"><ElOption label="完整密文回读（强核验）" value="完整密文回读" /><ElOption label="远端摘要 + 抽样回读" value="远端摘要 + 抽样回读" /></ElSelect></ElFormItem>
          <ElAlert v-if="!isRealMode || !isCloudAccount" :title="isRealMode ? '目标保存为账号根下的任务子目录，节点与存储账号在执行时才建立关联。' : '真实 Provider 的摘要、续传和完整回读能力必须先通过 P0 验证；当前只展示配置语义。'" type="warning" :closable="false" show-icon />
        </ElForm>
      </section>

      <section v-else-if="step === 4" class="wizard-section">
        <h3>打包、加密与保留</h3><p>已有压缩产物默认复用字节，避免无意义地重复压缩。</p>
        <ElForm label-position="top">
          <ElFormItem label="打包方式"><ElRadioGroup v-model="form.packageMode" :disabled="isRealMode" :title="isRealMode ? 'Real local-fs 固定使用目录流式打包' : undefined"><ElRadioButton label="复用已有压缩包" value="复用已有压缩包" /><ElRadioButton label="目录重新打包" value="目录重新打包" /></ElRadioGroup></ElFormItem>
          <ElFormItem v-if="form.packageMode === '目录重新打包'" label="压缩等级"><ElSelect v-model="form.compression" class="full-control" :disabled="isRealMode" :title="isRealMode ? 'Real local-fs 固定使用 gzip' : undefined"><ElOption v-if="isRealMode" label="gzip（local-fs）" value="gzip" /><ElOption label="zstd 1（更快）" value="zstd 1" /><ElOption label="zstd 3（均衡）" value="zstd 3" /><ElOption label="zstd 6（更高压缩）" value="zstd 6" /></ElSelect></ElFormItem>
          <ElCheckbox v-model="form.encrypted" :disabled="isEncryptionFixed" :title="isEncryptionFixed ? fixedEncryptionDescription : undefined" data-testid="task-encrypted">{{ isEncryptionFixed ? '使用 AES-256-GCM 加密（当前 Provider 固定）' : '启用 AES-256-GCM 加密（可选，默认关闭）' }}</ElCheckbox>
          <ElAlert v-if="isEncryptionFixed" title="当前 Provider 固定加密" :description="fixedEncryptionDescription" type="info" :closable="false" show-icon class="encryption-explainer" data-testid="encryption-fixed-provider-note" />
          <ElAlert v-else-if="form.encrypted" title="已启用 AES-256-GCM 加密" description="只有获得授权且持有主密钥（master key）的平台或 Agent 才能还原原始数据；仅有 ZIP 文件无法读取明文。" type="info" :closable="false" show-icon class="encryption-explainer" data-testid="encryption-enabled-note" />
          <ElAlert v-else title="未加密：使用标准 ZIP" description="下载后可直接解压 ZIP，取得原始文件；此选择不会在备份包上增加 AES 加密。" type="info" :closable="false" show-icon class="encryption-explainer" data-testid="encryption-disabled-note" />
          <div class="form-grid-2 retention-fields"><ElFormItem label="至少保留份数"><ElInputNumber v-model="form.keepLast" :min="1" :max="365" class="full-control" /></ElFormItem><ElFormItem label="至少保留天数"><ElInputNumber v-model="form.minDays" :min="1" :max="3650" class="full-control" /></ElFormItem></div>
          <ElCheckbox v-model="form.protectLatest">始终保护最近一个合格版本</ElCheckbox><br /><ElCheckbox v-model="form.notifyFailure" :disabled="isRealMode" :title="isRealMode ? '后续计划：通知偏好尚未纳入 MVP 创建契约' : undefined">失败或结果未知时通知我</ElCheckbox>
        </ElForm>
      </section>

      <section v-else class="wizard-section">
        <h3>{{ isRealMode ? '确认真实任务配置' : '确认 DEMO 任务配置' }}</h3><p>{{ isRealMode ? '创建会提交至真实控制面，但不代表节点已接收或应用配置。' : '创建只保存前端演示状态，不代表节点已接收或应用配置。' }}</p>
        <dl class="description-grid review-grid">
          <div class="description-item"><dt>任务</dt><dd>{{ form.name }}</dd></div><div class="description-item"><dt>节点</dt><dd>{{ selectedNode?.name }}</dd></div>
          <div class="description-item"><dt>来源</dt><dd><code>{{ form.sourcePath }}</code></dd></div><div class="description-item"><dt>{{ isCloudAccount ? '执行方式' : '计划' }}</dt><dd>{{ isCloudManualOnly ? '仅手动测试 · 不启用定时调度' : isCloudAccount ? `${scheduleText} · Asia/Shanghai` : `${scheduleText} · Asia/Shanghai` }}</dd></div>
          <div v-if="isRealMode" class="description-item"><dt>包含 / 排除</dt><dd><code>{{ globLines(form.inclusions).join('、') || '无包含规则' }}</code><br /><code>{{ globLines(form.exclusions).join('、') || '无排除规则' }}</code></dd></div><div v-if="isRealMode" class="description-item"><dt>过滤与监听</dt><dd>上限 {{ form.maxFileSizeMiB }} MiB · 稳定 {{ form.stableWindowSeconds }} 秒<br />{{ form.watchEnabled ? `监听已启用 · 防抖 ${form.watchDebounceMs} ms` : '监听未启用' }}</dd></div>
          <div class="description-item"><dt>目标</dt><dd>{{ selectedAccount?.name }}<br><code>{{ targetPath }}</code></dd></div><div class="description-item"><dt>最低核验</dt><dd>{{ form.verification }}</dd></div>
          <div class="description-item"><dt>打包与加密</dt><dd data-testid="task-package-review">{{ packageSummary }}</dd></div><div class="description-item"><dt>保留</dt><dd>最近 {{ form.keepLast }} 份，至少 {{ form.minDays }} 天</dd></div>
        </dl>
        <ElAlert :title="isRealMode ? '创建后仍需区分：中心配置已保存、节点配置已应用、运行实际使用；不会自动把这三个状态合并为成功。' : '创建后仍需区分：中心配置已保存、节点配置已应用、运行实际使用。原型不会自动把这三个状态合并为成功。'" type="info" :closable="false" show-icon />
      </section>
    </div>

    <template #footer>
      <ElButton :disabled="creating" @click="visible = false">取消</ElButton>
      <ElButton v-if="step > 0" @click="step--">上一步</ElButton>
      <ElButton v-if="step < 5" type="primary" @click="next">下一步</ElButton>
      <ElButton v-else type="primary" :icon="CircleCheck" :loading="creating" @click="createTask">{{ isRealMode ? '创建真实任务' : '创建 DEMO 任务' }}</ElButton>
    </template>
  </ElDialog>
</template>

<style scoped>
.mobile-step-label { display: none; }
.task-wizard__body { min-height: 390px; }
.wizard-section { max-width: 650px; margin: 0 auto; }
.wizard-section h3 { font-size: 17px; }
.wizard-section > p { display: none; }
.full-control { width: 100%; }
.option-note { float: right; color: var(--muted); font-size: 12px; }
.scan-result { margin-top: 16px; }
.form-grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
.schedule-preview { display: flex; flex-direction: column; gap: 6px; margin-top: 18px; padding: 14px; background: var(--surface-subtle); border-radius: 8px; }
.execution-mode { margin-bottom: 16px; }
.schedule-preview span { color: var(--muted); font-size: 12px; }
.schedule-preview code { color: var(--muted); font-family: var(--font-mono); font-size: 12px; }
.retention-fields { margin-top: 20px; }
.encryption-explainer { margin-top: 12px; }
.filter-fields { margin-top: 4px; }
.watch-debounce-field { margin-top: 16px; }
.filter-watch-note { margin: 8px 0 16px; }
.immutable-target { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 8px 12px; width: 100%; padding: 12px; background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 6px; box-sizing: border-box; }
.immutable-target span { color: var(--muted); font-size: 12px; }
.immutable-target code { min-width: 0; color: var(--ink); font: 12px/1.6 var(--font-mono); overflow-wrap: anywhere; }
.review-grid { margin-bottom: 20px; }
@media (max-width: 767px) {
  .task-steps { display: none; }
  .mobile-step-label { display: block; margin-bottom: 20px; color: var(--muted); font-size: 13px; }
  .task-wizard__body { min-height: 0; }
  .form-grid-2 { grid-template-columns: 1fr; gap: 0; }
  .immutable-target { grid-template-columns: 1fr; }
}
</style>
