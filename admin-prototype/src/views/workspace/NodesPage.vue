<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
import { CircleCheck, Connection, CopyDocument, Delete, Monitor, Plus, SetUp, Warning } from '@element-plus/icons-vue'
import PageHeader from '../../components/PageHeader.vue'
import PanelCard from '../../components/PanelCard.vue'
import StatusTag from '../../components/StatusTag.vue'
import TableToolbar from '../../components/TableToolbar.vue'
import BaseDrawer from '../../components/BaseDrawer.vue'
import { workspaceState, type WorkspaceNode } from '../../stores/workspace'
import { useMediaQuery } from '../../composables/useMediaQuery'
import { copyText, mockInfo, mockSuccess } from '../../utils/prototype'
import { ElMessage } from 'element-plus'
import { isRealMode } from '../../config/runtime'
import { liveState, refreshWorkspace } from '../../stores/live'
import { ApiError, apiFetch } from '../../services/api'
import { deleteNode as deleteNodeApi, getResourceDeletion, cancelResourceDeletion as cancelResourceDeletionApi, storageOperationError } from '../../services/storage'
import {
  buildNodeInstallCommand,
  parseInstallationLogs,
  validateNodeInstallPaths,
  type InstallationLogItem,
} from '../../utils/node-installer'
import { statusLabel } from '../../utils/status-label'
import { formatBytes, formatDateTime } from '../../utils/format'
import { appRootUrl } from '../../utils/app-path.ts'

type CreateNodeResponse = { node: { id: string }; enrollmentToken: string }
type ResourceDeletion = {
  deletionId: string
  status: string
  statusCode?: string
  error?: string | { code?: string; message?: string } | null
}
type ResourceDeletionResult = ResourceDeletion | { deletion: ResourceDeletion }

const route = useRoute()
const isMobile = useMediaQuery('(max-width: 767px)')
const search = ref('')
const status = ref('全部状态')
const refreshing = ref(false)
const detailVisible = ref(false)
const selectedNode = ref<WorkspaceNode | null>(null)
const addVisible = ref(false)
const addStep = ref(0)
const adding = ref(false)
const newNode = reactive({
  name: 'DEMO-新备份节点',
  host: '',
  allowRoot: '/www/backup',
  installDir: '/opt/l2-cloud-backup-agent',
  dataDir: '/var/lib/l2-cloud-backup-agent',
})
const realCreatedNodeId = ref('')
const realEnrollmentToken = ref('')
const installationLogs = ref<InstallationLogItem[]>([])
const installationRegistered = ref(false)
const installationLogError = ref('')
const installationLogLoading = ref(false)
const installationLogElement = ref<HTMLElement | null>(null)
const installCommandElement = ref<HTMLTextAreaElement | null>(null)
const manualInstallCopy = ref(false)
const deleteVisible = ref(false)
const deleteNode = ref<WorkspaceNode | null>(null)
const deleteCloudFiles = ref(false)
const uninstallAgent = ref(true)
const deletion = ref<ResourceDeletion | null>(null)
const deleteError = ref('')
const deleting = ref(false)
const editVisible = ref(false)
const editSaving = ref(false)
const editError = ref('')
const editForm = reactive({ name: '', host: '' })
let enrollmentRequest = 0
let installationLogTimer: number | undefined
let registrationCompletionTimer: number | undefined
let installationLogSequence = 0
let deletionTimer: number | undefined
let deletionAttempts = 0
let deletionSequence = 0
const demoToken = 'DEMO-ENROLL-7f2a91c4-ONLY-ONCE'

const installCommand = computed(() => {
  if (!isRealMode) return 'curl -fsSL https://backup.example.cn/agent-install.sh | sudo bash'
  return buildNodeInstallCommand(appRootUrl(window.location.origin), {
    nodeId: realCreatedNodeId.value,
    name: newNode.name.trim(),
    allowRoot: newNode.allowRoot.trim(),
    installDir: newNode.installDir.trim(),
    dataDir: newNode.dataDir.trim(),
    token: realEnrollmentToken.value,
  })
})
function selectInstallCommand() {
  const element = installCommandElement.value
  if (!element) return
  element.focus()
  element.select()
  element.setSelectionRange(0, installCommand.value.length)
}
async function copyInstallCommand() {
  const copied = await copyText(installCommand.value, '完整安装命令')
  manualInstallCopy.value = !copied
  if (!copied) void nextTick(selectInstallCommand)
}
const nodePathErrors = computed(() => validateNodeInstallPaths(newNode))
const installationStatus = computed<{ status: string; type: 'success' | 'warning' | 'info' | 'neutral' }>(() => {
  if (installationRegistered.value) return { status: '注册已完成', type: 'success' }
  if (installationLogError.value) return { status: '日志重试中', type: 'warning' }
  if (installationLogLoading.value && !installationLogs.value.length) return { status: '正在读取日志', type: 'info' }
  if (installationLogs.value.length) return { status: '安装进行中', type: 'info' }
  return { status: '等待安装器运行', type: 'neutral' }
})
const filteredNodes = computed(() => workspaceState.nodes.filter(node => {
  const matchesSearch = `${node.name} ${node.host}`.toLowerCase().includes(search.value.trim().toLowerCase())
  const matchesStatus = status.value === '全部状态' || (status.value === '需处理' ? node.status !== '在线' : node.status === status.value)
  return matchesSearch && matchesStatus
}))
const linkedTasks = computed(() => deleteNode.value
  ? workspaceState.tasks.filter(task => task.nodeId === deleteNode.value?.id)
  : [])
const deletionPending = computed(() => ['PENDING', 'RUNNING'].includes(deletion.value?.statusCode || '') || ['等待节点上线卸载', '删除中', '正在联动删除', '等待联动删除'].includes(deletion.value?.status || ''))
const deletionBusy = computed(() => deleting.value || (deletionPending.value && !deleteError.value))
const deletionStatusText = computed(() => {
  if (deleting.value && !deletion.value) return '正在创建删除请求'
  const current = deletion.value?.status
  if (!current) return '等待确认'
  if (deletion.value?.statusCode && statusLabel(deletion.value.statusCode) !== '状态未知') return deletion.value.status
  return current
})

function nodeResourceSummary(node: WorkspaceNode) {
  const metrics = node.metrics
  if (!metrics || !metrics.cpu) return node.cpu === '未知' ? '未上报' : `CPU ${node.cpu} · 内存 ${node.memory}`
  const cpuText = typeof metrics.cpu.usagePercent === 'number' ? `CPU ${Math.round(metrics.cpu.usagePercent)}%` : 'CPU 未上报'
  const memText = metrics.memory && typeof metrics.memory.usedBytes === 'number' && typeof metrics.memory.totalBytes === 'number'
    ? `内存 ${formatBytes(metrics.memory.usedBytes)} / ${formatBytes(metrics.memory.totalBytes)}` : `内存 ${node.memory}`
  return `${cpuText} · ${memText}`
}
function nodeRootsSummary(node: WorkspaceNode) {
  return node.roots.length ? node.roots.join('、') : '尚未在本机授权'
}
function errorMessage(error: unknown, fallback: string) {
  return error instanceof Error ? error.message : fallback
}
function resourceDeletionOf(result: ResourceDeletionResult): ResourceDeletion {
  return 'deletion' in result ? result.deletion : result
}
function nodeDeletionRequestError(error: unknown) {
  const message = errorMessage(error, '创建节点删除请求失败')
  if (error instanceof ApiError && ['NODE_OPERATION_ACTIVE', 'RESOURCE_OPERATION_ACTIVE'].includes(error.code || '')) {
    return `${message} 请等待活动运行或命令结束后再重试。`
  }
  return message
}
function openNode(node: WorkspaceNode) {
  selectedNode.value = node
  detailVisible.value = true
}
function openEdit(node: WorkspaceNode) {
  selectedNode.value = node
  editForm.name = node.name
  editForm.host = node.hostNote ?? node.host ?? ''
  editError.value = ''
  editVisible.value = true
}
async function saveEdit() {
  const node = selectedNode.value
  if (!node || editSaving.value) return
  const name = editForm.name.trim()
  if (!name) { editError.value = '请填写节点名称'; return }
  if (/[\u0000-\u001f\u007f]/.test(name)) { editError.value = '节点名称不能包含控制字符'; return }
  if (!isRealMode) {
    node.name = name
    node.hostNote = editForm.host.trim()
    mockSuccess('DEMO 节点信息已更新')
    editVisible.value = false
    return
  }
  editSaving.value = true
  editError.value = ''
  try {
    await apiFetch(`/api/v1/nodes/${encodeURIComponent(node.id)}`, {
      method: 'PATCH',
      json: { name, host: editForm.host.trim() },
    })
    await refreshWorkspace()
    editVisible.value = false
    ElMessage.success('节点信息已保存；资源 ID 与历史批次定位保持不变')
  } catch (error) {
    editError.value = errorMessage(error, '保存节点信息失败')
  } finally {
    editSaving.value = false
  }
}
async function refresh() {
  if (!isRealMode) {
    refreshing.value = true
    window.setTimeout(() => { refreshing.value = false; mockSuccess('已刷新节点 DEMO 快照') }, 450)
    return
  }
  refreshing.value = true
  try {
    await refreshWorkspace()
    if (selectedNode.value) selectedNode.value = workspaceState.nodes.find(node => node.id === selectedNode.value?.id) ?? null
    ElMessage.success('已刷新真实节点快照')
  } catch (error) {
    ElMessage.error(errorMessage(error, '刷新真实节点快照失败'))
  } finally {
    refreshing.value = false
  }
}
function clearInstallationLogTimer() {
  if (installationLogTimer !== undefined) window.clearTimeout(installationLogTimer)
  installationLogTimer = undefined
}
function clearRegistrationCompletionTimer() {
  if (registrationCompletionTimer !== undefined) window.clearTimeout(registrationCompletionTimer)
  registrationCompletionTimer = undefined
}
function stopInstallationLogPolling() {
  clearRegistrationCompletionTimer()
  installationLogSequence += 1
  clearInstallationLogTimer()
  installationLogLoading.value = false
}
function scheduleInstallationLogPoll(nodeId: string, sequence: number) {
  clearInstallationLogTimer()
  installationLogTimer = window.setTimeout(() => {
    installationLogTimer = undefined
    void pollInstallationLogs(nodeId, sequence)
  }, 1000)
}
function scrollInstallationLogs() {
  void nextTick(() => {
    const element = installationLogElement.value
    if (element) element.scrollTop = element.scrollHeight
  })
}
function formatInstallationLogTime(time: string) {
  const date = new Date(time)
  return Number.isNaN(date.getTime()) ? time : date.toLocaleTimeString('zh-CN', { hour12: false })
}
async function pollInstallationLogs(nodeId: string, sequence: number) {
  if (!addVisible.value || addStep.value !== 1 || sequence !== installationLogSequence) return
  installationLogLoading.value = true
  try {
    const result = parseInstallationLogs(await apiFetch<unknown>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/installation-logs`))
    if (!addVisible.value || addStep.value !== 1 || sequence !== installationLogSequence) return
    installationLogs.value = result.items
    installationLogError.value = ''
    scrollInstallationLogs()
    if (result.registered) {
      installationRegistered.value = true
      clearInstallationLogTimer()
      realEnrollmentToken.value = ''
      addStep.value = 2
      ElMessage.success('安装服务已确认真实节点注册')
      void refreshWorkspace().catch(error => {
        if (sequence === installationLogSequence) {
          ElMessage.warning(`注册已确认，但节点列表刷新失败：${errorMessage(error, '请稍后手动刷新')}`)
        }
      })
      clearRegistrationCompletionTimer()
      registrationCompletionTimer = window.setTimeout(() => {
        if (sequence === installationLogSequence && installationRegistered.value) {
          addVisible.value = false
          ElMessage.success(`${newNode.name} 注册成功，安装向导已自动关闭`)
        }
      }, 1800)
      return
    }
  } catch (error) {
    if (sequence === installationLogSequence) {
      installationLogError.value = `${errorMessage(error, '读取安装日志失败')}；每秒自动重试。`
    }
  } finally {
    if (sequence === installationLogSequence) {
      installationLogLoading.value = false
      if (addVisible.value && addStep.value === 1 && !installationRegistered.value) {
        scheduleInstallationLogPoll(nodeId, sequence)
      }
    }
  }
}
function startInstallationLogPolling() {
  const nodeId = realCreatedNodeId.value
  if (!nodeId || !realEnrollmentToken.value) return
  stopInstallationLogPolling()
  installationLogError.value = ''
  installationRegistered.value = false
  void pollInstallationLogs(nodeId, installationLogSequence)
}
function backAddStep() {
  if (addStep.value !== 1 || adding.value) return
  if (isRealMode) stopInstallationLogPolling()
  addStep.value = 0
}

function openAdd() {
  enrollmentRequest += 1
  stopInstallationLogPolling()
  addStep.value = 0
  installationLogs.value = []
  manualInstallCopy.value = false
  installationLogError.value = ''
  installationRegistered.value = false
  if (isRealMode) {
    Object.assign(newNode, {
      name: '',
      host: '',
      allowRoot: '/www/backup',
      installDir: '/opt/l2-cloud-backup-agent',
      dataDir: '/var/lib/l2-cloud-backup-agent',
    })
    realCreatedNodeId.value = ''
    realEnrollmentToken.value = ''
  }
  addVisible.value = true
}
async function precreate() {
  if (adding.value) return
  if (!newNode.name.trim()) {
    if (isRealMode) ElMessage.warning('请先填写预期节点名称')
    else mockInfo('请先填写预期节点名称')
    return
  }
  if (!isRealMode) {
    adding.value = true
    window.setTimeout(() => { adding.value = false; addStep.value = 1 }, 400)
    return
  }
  if (realCreatedNodeId.value && realEnrollmentToken.value) {
    addStep.value = 1
    startInstallationLogPolling()
    return
  }
  const firstPathError = Object.values(nodePathErrors.value)[0]
  if (firstPathError) {
    ElMessage.warning(firstPathError)
    return
  }
  if (/[\u0000-\u001f\u007f]/.test(newNode.name)) {
    ElMessage.warning('节点名称不能包含控制字符')
    return
  }
  const request = ++enrollmentRequest
  adding.value = true
  realEnrollmentToken.value = ''
  try {
    const result = await apiFetch<CreateNodeResponse>('/api/v1/nodes', {
      method: 'POST',
      json: {
        name: newNode.name.trim(),
        host: newNode.host.trim(),
        sourceRoots: [newNode.allowRoot.trim()],
        approval: 'pre',
      },
    })
    if (request !== enrollmentRequest) return
    if (!result.node?.id || !result.enrollmentToken) throw new Error('创建接口未返回节点或一次性注册令牌')
    realCreatedNodeId.value = result.node.id
    realEnrollmentToken.value = result.enrollmentToken
    installationLogs.value = []
    installationLogError.value = ''
    installationRegistered.value = false
    addStep.value = 1
    startInstallationLogPolling()
    ElMessage.success('真实节点已创建，请复制完整安装命令')
    void refreshWorkspace().catch(error => {
      if (request === enrollmentRequest) {
        ElMessage.warning(`节点已创建，但快照刷新失败：${errorMessage(error, '请稍后手动刷新')}`)
      }
    })
  } catch (error) {
    if (request !== enrollmentRequest) return
    ElMessage.error(errorMessage(error, '创建真实节点失败'))
  } finally {
    if (request === enrollmentRequest) adding.value = false
  }
}
function simulateEnrollment() {
  if (isRealMode) return
  const node: WorkspaceNode = {
    id: `demo-node-local-${workspaceState.nodes.length + 1}`,
    name: newNode.name.trim(), host: newNode.host.trim() || '等待节点上报主机摘要', status: '待本机授权', tone: 'warning', version: 'Agent 1.5.0', protocol: '1.0', configVersion: 'v1', appliedVersion: 'v0', roots: [], cpu: '12%', memory: '28%', spool: 0, lastHeartbeat: '2026-11-17 09:30:00', lastSuccess: '尚无备份', diagnosis: 'DEMO 注册已完成；源服务器管理员仍需在本机设置源目录白名单。',
  }
  workspaceState.nodes.push(node)
  workspaceState.alerts.unshift({ id: `DEMO-ALERT-NODE-${workspaceState.nodes.length}`, title: '新节点等待本机目录授权', source: node.name, level: '中', tone: 'warning', time: '2026-11-17 09:30', status: '未处理', route: '/app/nodes', description: 'DEMO 注册已完成，需要源服务器管理员在本机设置源目录白名单。', silencedUntil: '', silenceReason: '', statusBeforeSilence: '', channel: '邮件（DEMO）' })
  selectedNode.value = node
  addStep.value = 2
  adding.value = false
}
function finishAdd() {
  stopInstallationLogPolling()
  addVisible.value = false
  if (isRealMode) ElMessage.info('节点向导已关闭；接入状态以真实快照为准')
  else mockSuccess('DEMO 节点已加入我的节点列表')
}
function handleAddClosed() {
  enrollmentRequest += 1
  stopInstallationLogPolling()
  addStep.value = 0
  adding.value = false
  realEnrollmentToken.value = ''
  realCreatedNodeId.value = ''
  installationLogs.value = []
  installationLogError.value = ''
  installationRegistered.value = false
}

function clearDeletionTimer() {
  if (deletionTimer !== undefined) window.clearTimeout(deletionTimer)
  deletionTimer = undefined
}
function startDelete(node: WorkspaceNode) {
  if (deletionBusy.value) return
  deletionSequence += 1
  clearDeletionTimer()
  deletionAttempts = 0
  deleteNode.value = node
  deletion.value = null
  deleteError.value = ''
  deleting.value = false
  deleteCloudFiles.value = false
  uninstallAgent.value = true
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
async function finishDeletion(nodeId: string, sequence: number) {
  try {
    await refreshWorkspace()
    if (sequence !== deletionSequence) return
    if (selectedNode.value?.id === nodeId) {
      selectedNode.value = null
      detailVisible.value = false
    }
    ElMessage.success('节点删除已完成；关联任务已停止调度，卸载与云端清理以服务端回执为准')
  } catch (error) {
    ElMessage.warning(`删除已确认，但快照刷新失败：${errorMessage(error, '请稍后手动刷新')}`)
  } finally {
    if (sequence === deletionSequence) deleteVisible.value = false
  }
}
async function handleDeletion(current: ResourceDeletion, nodeId: string, sequence: number) {
  if (sequence !== deletionSequence) return
  deletion.value = current
  deleteError.value = ''
  if (['PENDING', 'RUNNING'].includes(current.statusCode || '') || ['等待节点上线卸载', '删除中', '等待联动删除', '正在联动删除'].includes(current.status)) {
    deletionAttempts += 1
    scheduleDeletionPoll(current.deletionId, sequence)
    return
  }
  if (current.statusCode === 'SUCCEEDED' || current.status === '删除已完成') {
    await finishDeletion(nodeId, sequence)
    return
  }
  deleteError.value = storageOperationError(current.error) || (current.statusCode === 'UNKNOWN' || current.status === '删除结果未知'
    ? '删除结果未知，节点与关联资源会继续保留；请使用同一删除记录核查。'
    : current.statusCode === 'EXPIRED' ? '删除记录已过期，请核查服务端状态。' : '节点删除失败，资源仍保留。')
}
async function pollDeletion(deletionId: string, sequence: number) {
  const nodeId = deleteNode.value?.id
  if (!nodeId || sequence !== deletionSequence || deleting.value) return
  deleting.value = true
  try {
    const current = resourceDeletionOf(await getResourceDeletion(deletionId))
    if (sequence !== deletionSequence) return
    await handleDeletion(current, nodeId, sequence)
  } catch (error) {
    if (sequence === deletionSequence) deleteError.value = errorMessage(error, '读取删除进度失败')
  } finally {
    if (sequence === deletionSequence) deleting.value = false
  }
}
async function confirmDelete() {
  const node = deleteNode.value
  if (!node || deletionBusy.value) return
  const sequence = deletionSequence
  deleting.value = true
  deleteError.value = ''
  try {
    const current = resourceDeletionOf(await deleteNodeApi(node.id, { deleteCloudFiles: deleteCloudFiles.value, uninstall: uninstallAgent.value }))
    if (sequence !== deletionSequence) return
    await handleDeletion(current, node.id, sequence)
  } catch (error) {
    if (sequence === deletionSequence) deleteError.value = nodeDeletionRequestError(error)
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
async function cancelPendingDeletion() {
  const current = deletion.value
  if (!current || deleting.value) return
  deleting.value = true
  deleteError.value = ''
  try {
    await cancelResourceDeletionApi(current.deletionId)
    clearDeletionTimer()
    deletion.value = null
    deleteVisible.value = false
    await refreshWorkspace()
    ElMessage.success('旧删除请求已取消，可重新选择删除方式')
  } catch (error) {
    deleteError.value = errorMessage(error, '取消删除请求失败')
  } finally {
    deleting.value = false
  }
}

onMounted(() => {
  if (route.query.add === '1') openAdd()
  const node = workspaceState.nodes.find(item => item.id === route.query.node)
  if (node) openNode(node)
})
onBeforeUnmount(() => {
  enrollmentRequest += 1
  stopInstallationLogPolling()
  deletionSequence += 1
  clearDeletionTimer()
})
</script>

<template>
  <div>
    <PageHeader title="我的节点">
      <template #actions><ElButton type="primary" :icon="Plus" @click="openAdd">添加节点</ElButton></template>
    </PageHeader>

    <PanelCard flush>
      <TableToolbar v-model:search="search" placeholder="搜索节点名称或主机" :refreshing="refreshing" @refresh="refresh">
        <template #filters><ElSelect v-model="status" aria-label="节点状态"><ElOption label="全部状态" value="全部状态" /><ElOption label="在线" value="在线" /><ElOption label="离线" value="离线" /><ElOption label="连接失败" value="连接失败" /><ElOption label="需处理" value="需处理" /></ElSelect></template>
      </TableToolbar>
      <ElTable :data="filteredNodes">
        <ElTableColumn label="节点名称" min-width="200" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ row.name }}</span></template></ElTableColumn>
        <ElTableColumn label="主机名称" min-width="180" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ row.hostNote || row.host || '未上报' }}</span></template></ElTableColumn>
        <ElTableColumn label="连接状态" width="120"><template #default="{ row }"><StatusTag :status="row.status" :type="row.tone" /></template></ElTableColumn>
        <ElTableColumn label="本机授权根目录" min-width="240" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ nodeRootsSummary(row) }}</span></template></ElTableColumn>
        <ElTableColumn label="资源 / 内存" min-width="180"><template #default="{ row }"><span class="cell-main">{{ nodeResourceSummary(row) }}</span></template></ElTableColumn>
        <ElTableColumn label="最近中心收报" width="180" prop="lastHeartbeat" />
        <ElTableColumn label="操作" :width="230" :fixed="isMobile ? false : 'right'">
          <template #default="{ row }"><div class="table-actions">
            <ElButton text type="primary" @click="openNode(row)">详情</ElButton>
            <ElButton text type="primary" @click="openEdit(row)">编辑</ElButton>
            <ElButton text type="danger" :disabled="deletionBusy" :loading="deleting && deleteNode?.id === row.id" @click="startDelete(row)">删除</ElButton>
          </div></template>
        </ElTableColumn>
        <template #empty><ElEmpty description="没有匹配的授权节点" :image-size="72" /></template>
      </ElTable>
      <div class="pagination-bar"><span>共 {{ filteredNodes.length }} 台授权节点</span></div>
    </PanelCard>

    <BaseDrawer v-model="detailVisible" :title="selectedNode?.name ?? '节点详情'">
      <template v-if="selectedNode">
        <div class="node-detail-status"><StatusTag :status="selectedNode.status" :type="selectedNode.tone" /><span>{{ selectedNode.version }} · 协议 {{ selectedNode.protocol }}</span></div>
        <ElAlert v-if="selectedNode.status !== '在线'" :title="selectedNode.diagnosis" :type="selectedNode.tone === 'danger' ? 'error' : 'warning'" :closable="false" show-icon />
        <dl class="description-grid node-detail-grid">
          <div class="description-item"><dt>主机名称</dt><dd>{{ selectedNode.hostNote || selectedNode.host || '未上报' }}</dd></div>
          <div class="description-item"><dt>最近中心收报</dt><dd>{{ selectedNode.lastHeartbeat }}</dd></div>
          <div class="description-item"><dt>期望 / 已应用配置</dt><dd>{{ selectedNode.configVersion }} / {{ selectedNode.appliedVersion }}</dd></div>
          <div class="description-item"><dt>最近合格备份</dt><dd>{{ selectedNode.lastSuccess }}</dd></div>
          <div class="description-item"><dt>节点采样时间</dt><dd>{{ selectedNode.metrics?.sampledAt ? formatDateTime(selectedNode.metrics.sampledAt) : '未上报' }}</dd></div>
          <div class="description-item"><dt>备份下载目录</dt><dd>{{ selectedNode.downloadRoot || '未配置' }}</dd></div>
        </dl>
        <section class="detail-section">
          <h3>资源明细</h3>
          <template v-if="selectedNode.metrics">
            <dl class="description-grid">
              <div class="description-item"><dt>CPU 型号 / 核心数</dt><dd>{{ selectedNode.metrics.cpu?.model || '未上报' }} / {{ selectedNode.metrics.cpu?.cores ?? '未上报' }}</dd></div>
              <div class="description-item"><dt>系统和架构</dt><dd>{{ selectedNode.metrics.system?.platform || '未上报' }} · {{ selectedNode.metrics.system?.arch || '未上报' }}</dd></div>
              <div class="description-item"><dt>运行时长</dt><dd>{{ selectedNode.metrics.system?.uptimeSeconds != null ? `${Math.floor(selectedNode.metrics.system.uptimeSeconds / 3600)} 小时` : '未上报' }}</dd></div>
              <div class="description-item"><dt>内存</dt><dd>{{ selectedNode.metrics.memory?.usedBytes != null && selectedNode.metrics.memory?.totalBytes != null ? `${formatBytes(selectedNode.metrics.memory.usedBytes)} / ${formatBytes(selectedNode.metrics.memory.totalBytes)}` : '未上报' }}</dd></div>
            </dl>
            <table v-if="selectedNode.metrics.disks?.length" class="disk-table">
              <thead><tr><th>挂载点</th><th>已用</th><th>总量</th></tr></thead>
              <tbody>
                <tr v-for="(disk, index) in selectedNode.metrics.disks" :key="index">
                  <td>{{ disk?.mount || '未知' }}</td>
                  <td>{{ disk?.usedBytes != null ? formatBytes(disk.usedBytes) : '未上报' }}</td>
                  <td>{{ disk?.totalBytes != null ? formatBytes(disk.totalBytes) : '未上报' }}</td>
                </tr>
              </tbody>
            </table>
            <p v-else class="form-note">磁盘各挂载点用量暂未上报。</p>
          </template>
          <p v-else class="form-note">Agent 尚未上报资源采样；连接与备份不受影响。</p>
        </section>
        <section class="detail-section">
          <h3>本机授权根目录</h3>
          <ul v-if="selectedNode.roots.length" class="root-list"><li v-for="root in selectedNode.roots" :key="root"><code>{{ root }}</code></li></ul>
          <ElEmpty v-else description="尚未在本机授权目录" :image-size="64" />
        </section>
      </template>
      <template #footer>
        <ElButton @click="detailVisible = false">关闭</ElButton>
        <ElButton v-if="selectedNode" type="primary" @click="openEdit(selectedNode)">编辑</ElButton>
        <ElButton v-if="selectedNode" type="danger" :disabled="deletionBusy" @click="startDelete(selectedNode)">删除节点</ElButton>
      </template>
    </BaseDrawer>

    <ElDialog v-model="editVisible" title="编辑节点" :width="isMobile ? '94%' : '520px'" :close-on-click-modal="false" class="node-edit-dialog">
      <template v-if="selectedNode">
        <ElAlert title="可以修改节点名称与主机备注；实际主机标识和本机授权目录由 Agent 上报。改名沿用资源 ID，历史批次继续使用生成时的路径快照。" type="info" :closable="false" show-icon class="node-edit-alert" />
        <ElForm label-position="top" @submit.prevent="saveEdit">
          <ElFormItem label="节点名称" required for="node-edit-name"><ElInput id="node-edit-name" v-model="editForm.name" maxlength="80" :disabled="editSaving" /></ElFormItem>
          <ElFormItem label="主机备注" for="node-edit-host"><ElInput id="node-edit-host" v-model="editForm.host" maxlength="200" :disabled="editSaving" placeholder="例如：杭州机房 · 生产服务器" /></ElFormItem>
        </ElForm>
        <ElAlert v-if="editError" :title="editError" type="error" :closable="false" show-icon class="node-edit-alert" />
      </template>
      <template #footer>
        <ElButton :disabled="editSaving" @click="editVisible = false">取消</ElButton>
        <ElButton type="primary" :loading="editSaving" @click="saveEdit">保存</ElButton>
      </template>
    </ElDialog>

    <ElDialog v-model="addVisible" title="添加我的节点" :width="isMobile ? '94%' : '680px'" :close-on-click-modal="false" class="node-add-dialog" @closed="handleAddClosed">
      <ElSteps :active="addStep" align-center class="wizard-steps"><ElStep title="预期节点" /><ElStep title="安装与注册" /><ElStep title="完成" /></ElSteps>
      <div v-if="addStep === 0" class="wizard-panel">
        <ElAlert :title="isRealMode ? '创建动作即预审批；下一步会生成一条完整的本机安装命令' : '创建动作即预审批；真实安装仍需在源服务器本机完成'" type="info" :closable="false" show-icon />
        <ElForm label-position="top" class="node-add-form" @submit.prevent="precreate">
          <ElFormItem label="预期节点名称" for="node-name" required><ElInput id="node-name" v-model="newNode.name" :disabled="isRealMode && Boolean(realCreatedNodeId)" :placeholder="isRealMode ? '例如：杭州生产节点-08' : '例如：DEMO-杭州生产节点-08'" maxlength="80" /></ElFormItem>
          <ElFormItem v-if="!isRealMode" label="主机备注（可选）" for="node-host"><ElInput id="node-host" v-model="newNode.host" placeholder="不在此处填写密码、密钥或注册令牌" /></ElFormItem>
          <template v-if="isRealMode">
            <ElFormItem label="允许备份的源目录" for="node-allow-root" required :error="nodePathErrors.allowRoot"><ElInput id="node-allow-root" v-model="newNode.allowRoot" :disabled="Boolean(realCreatedNodeId)" placeholder="/www/backup" /></ElFormItem>
            <ElFormItem label="Agent 安装目录" for="node-install-dir" required :error="nodePathErrors.installDir"><ElInput id="node-install-dir" v-model="newNode.installDir" :disabled="Boolean(realCreatedNodeId)" placeholder="/opt/l2-cloud-backup-agent" /></ElFormItem>
            <ElFormItem label="Agent 数据目录" for="node-data-dir" required :error="nodePathErrors.dataDir"><ElInput id="node-data-dir" v-model="newNode.dataDir" :disabled="Boolean(realCreatedNodeId)" placeholder="/var/lib/l2-cloud-backup-agent" /></ElFormItem>
          </template>
        </ElForm>
        <p class="form-note">{{ isRealMode ? '三个目录均须为不含 .、..、控制字符或反斜杠的 POSIX 绝对路径；节点创建后配置锁定，返回本步不会重复创建。' : '源目录白名单由源服务器管理员在本机设置，不能通过此向导远程扩大授权。' }}</p>
      </div>
      <div v-else-if="addStep === 1" class="wizard-panel">
        <template v-if="isRealMode">
          <ElAlert title="在源服务器执行下面这一条完整命令。命令包含一次性注册令牌，请勿分享或粘贴到公共日志。" type="warning" :closable="false" show-icon />
          <h3 class="install-heading">安装命令</h3>
          <div class="command-box" data-testid="node-install-command"><code>{{ installCommand }}</code></div>
          <div class="install-copy-actions"><ElButton class="copy-install-command" type="primary" :icon="CopyDocument" @click="copyInstallCommand">一键复制完整命令</ElButton><ElButton text @click="manualInstallCopy = true; void nextTick(selectInstallCommand)">手动选择命令</ElButton></div>
          <div v-if="manualInstallCopy" class="manual-install-copy"><textarea ref="installCommandElement" :value="installCommand" readonly aria-label="手动复制完整安装命令" @focus="selectInstallCommand" @click="selectInstallCommand" /><p>命令已全选，请按 Ctrl+C（macOS 使用 Command+C）复制。</p></div>
          <section class="installation-log" aria-labelledby="installation-log-title">
            <div class="installation-log__header">
              <div><h3 id="installation-log-title">实时安装日志</h3><p>每秒自动刷新 · 节点 {{ realCreatedNodeId }}</p></div>
              <StatusTag :status="installationStatus.status" :type="installationStatus.type" data-testid="installation-status" />
            </div>
            <ElAlert v-if="installationLogError" :title="installationLogError" type="warning" :closable="false" show-icon class="installation-log__error" />
            <div ref="installationLogElement" class="installation-log__body" role="log" aria-live="polite" aria-label="实时安装日志" data-testid="installation-logs">
              <p v-if="!installationLogs.length" class="installation-log__empty">{{ installationLogLoading ? '正在读取安装日志…' : '等待安装器输出日志…' }}</p>
              <div v-for="(entry, index) in installationLogs" :key="`${entry.time}-${index}`" class="installation-log__entry">
                <time :datetime="entry.time">{{ formatInstallationLogTime(entry.time) }}</time>
                <span>{{ entry.message }}</span>
              </div>
            </div>
          </section>
        </template>
        <template v-else>
          <ElAlert title="一次性令牌仅在此步骤展示，10 分钟内有效（DEMO）" type="warning" :closable="false" show-icon />
          <div class="token-box"><code>{{ demoToken }}</code><ElButton :icon="CopyDocument" @click="copyText(demoToken, '一次性 DEMO 令牌')">复制令牌</ElButton></div>
          <h3 class="install-heading">1. 在源服务器执行安装命令</h3>
          <div class="command-box"><code>{{ installCommand }}</code><ElButton text :icon="CopyDocument" aria-label="复制不含令牌的安装命令" @click="copyText(installCommand, '安装命令')" /></div>
          <h3 class="install-heading">2. 按安装器隐藏提示输入令牌</h3>
          <p class="install-copy">安装命令不包含令牌，避免进入 Shell 历史和进程参数。真实安装器会完成文件、系统用户、目录、服务和本机白名单配置。</p>
          <ElButton :loading="adding" @click="simulateEnrollment">我已阅读，模拟收到注册</ElButton>
        </template>
      </div>
      <div v-else-if="!isRealMode" class="wizard-result">
        <div class="wizard-result__icon"><ElIcon :size="28"><CircleCheck /></ElIcon></div>
        <h3>DEMO 注册已完成</h3>
        <p>节点已加入列表，但源目录尚未授权。下一步需要源服务器管理员在本机设置白名单。</p>
        <StatusTag status="待本机授权" type="warning" />
      </div>
      <div v-else class="wizard-result">
        <div class="wizard-result__icon"><ElIcon :size="28"><CircleCheck /></ElIcon></div>
        <h3>真实节点注册已完成</h3>
        <p>安装服务已确认节点 {{ newNode.name }} 完成注册。节点列表已请求刷新，后续连接与配置状态以真实快照为准。</p>
        <StatusTag status="注册成功" type="success" />
      </div>
      <template #footer>
        <ElButton v-if="addStep < 2" @click="addVisible = false">取消</ElButton>
        <ElButton v-if="addStep === 1" :disabled="adding" @click="backAddStep">上一步</ElButton>
        <ElButton v-if="addStep === 0" type="primary" :loading="adding" @click="precreate">{{ isRealMode && realCreatedNodeId ? '继续安装' : '预创建并生成一次性令牌' }}</ElButton>
        <ElButton v-if="addStep === 2" type="primary" @click="finishAdd">完成</ElButton>
      </template>
    </ElDialog>

    <ElDialog v-model="deleteVisible" title="删除节点" :width="isMobile ? '94%' : '600px'" :close-on-click-modal="false" :close-on-press-escape="!deletionBusy" :show-close="!deletionBusy" append-to-body class="node-delete-dialog" @close="closeDelete">
      <template v-if="deleteNode">
        <ElAlert title="删除会停止该节点的调度并联动删除其自动备份任务。远端 Agent 将按下列选择处理；历史审计记录保留。" type="warning" :closable="false" show-icon />
        <dl class="description-grid delete-node-summary">
          <div class="description-item"><dt>节点</dt><dd>{{ deleteNode.name }}</dd></div>
          <div class="description-item"><dt>主机</dt><dd>{{ deleteNode.hostNote || deleteNode.host || '未上报' }}</dd></div>
        </dl>
        <section class="delete-linked">
          <h3>联动删除的任务（{{ linkedTasks.length }}）</h3>
          <ul v-if="linkedTasks.length" class="linked-task-list">
            <li v-for="task in linkedTasks" :key="task.id"><div><strong>{{ task.name }}</strong><code>{{ task.id }}</code></div><StatusTag :status="task.enabled ? '启用中' : '已暂停'" :type="task.enabled ? 'warning' : 'neutral'" /></li>
          </ul>
          <p v-else class="form-note">当前工作区快照中没有引用此节点的任务。</p>
        </section>
        <ElForm label-position="top" class="delete-options">
          <ElFormItem>
            <ElCheckbox v-model="uninstallAgent" :disabled="deletionBusy">卸载该节点的备份 Agent（停止服务并清理安装，保留用户数据目录）</ElCheckbox>
          </ElFormItem>
          <ElFormItem>
            <ElCheckbox v-model="deleteCloudFiles" :disabled="deletionBusy">同时删除该节点的云端备份文件</ElCheckbox>
          </ElFormItem>
        </ElForm>
        <ElAlert v-if="deleteCloudFiles" title="勾选后关联任务的云端备份文件将在收到清理回执后永久删除；未勾选时云端备份文件保留。" type="error" :closable="false" show-icon class="delete-progress-alert" />
        <div v-if="deletion || deleting" class="deletion-progress">
          <div><span>删除进度</span><code v-if="deletion">{{ deletion.deletionId }}</code></div>
          <StatusTag :status="deletionStatusText" :type="deletion?.statusCode === 'SUCCEEDED' ? 'success' : deleteError ? 'danger' : 'info'" />
        </div>
        <ElAlert v-if="deletionPending && !deleteError" :type="deleteNode.status === '在线' ? 'info' : 'warning'" :closable="false" show-icon :title="deleteNode.status === '在线' ? '删除请求已受理，正在轮询进度；确认成功前不会乐观移除节点。' : '节点当前离线：中心已停止其调度，等待节点上线后执行卸载；可稍后重试检查。'" class="delete-progress-alert" />
        <ElAlert v-if="deleteError" type="error" :closable="false" show-icon :title="deleteError" class="delete-progress-alert" />
      </template>
      <template #footer>
        <ElButton :disabled="deletionBusy" @click="closeDelete">{{ deletion ? '关闭' : '取消' }}</ElButton>
        <ElButton v-if="deletion && deletionPending" type="warning" :loading="deleting" @click="cancelPendingDeletion">取消删除请求</ElButton>
        <ElButton v-if="deletion && !deletionBusy" :loading="deleting" @click="recheckDeletion">重新检查删除</ElButton>
        <ElButton v-if="!deletion" type="danger" :icon="Delete" :loading="deleting" @click="confirmDelete">{{ deleteCloudFiles ? '删除节点及云端备份' : '删除节点并保留云端备份' }}</ElButton>
      </template>
    </ElDialog>
  </div>
</template>

<style scoped>
.node-detail-status { display: flex; align-items: center; gap: 12px; margin-bottom: 16px; color: var(--muted); font-size: 13px; }
.node-detail-grid { margin-top: 20px; }
.disk-table { width: 100%; margin-top: 12px; border-collapse: collapse; }
.disk-table th, .disk-table td { padding: 8px 10px; border-bottom: 1px solid var(--line); font-size: 13px; text-align: left; }
.disk-table th { color: var(--muted); font-weight: 500; }
.root-list { display: flex; flex-direction: column; gap: 8px; margin: 0; padding: 0; list-style: none; }
.root-list li { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 12px; background: var(--surface-subtle); border-radius: 6px; }
.root-list code { font-family: var(--font-mono); font-size: 12px; overflow-wrap: anywhere; }
.node-add-form { margin-top: 20px; }
.node-edit-alert { margin-bottom: 16px; }
.install-heading { margin: 22px 0 10px; font-size: 14px; }
.install-copy-actions { display: flex; align-items: center; gap: 12px; margin-top: 12px; }
.copy-install-command { flex: 1; min-height: 40px; margin: 0; font-weight: 600; }
.manual-install-copy { margin-top: 12px; }
.manual-install-copy textarea { width: 100%; min-height: 120px; padding: 12px; color: var(--ink); background: var(--surface-subtle); border: 1px solid var(--line-strong); border-radius: 6px; font: 12px/1.6 var(--font-mono); resize: vertical; }
.manual-install-copy textarea:focus { outline: 2px solid var(--accent); outline-offset: 2px; }
.manual-install-copy p { margin: 8px 0 0; color: var(--ink-secondary); font-size: 13px; }
.install-copy { margin: 0 0 16px; color: var(--muted); line-height: 1.7; }
.installation-log { margin-top: 24px; }
.installation-log__header { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; }
.installation-log__header h3 { margin: 0; font-size: 14px; }
.installation-log__header p { margin: 4px 0 0; color: var(--muted); font-size: 12px; overflow-wrap: anywhere; }
.installation-log__error { margin-top: 12px; }
.installation-log__body { max-height: 224px; min-height: 112px; margin-top: 12px; padding: 12px 16px; overflow-y: auto; color: #e5edf5; background: #17202b; border-radius: 8px; font: 12px/1.65 var(--font-mono); }
.installation-log__empty { margin: 0; color: #c3ccd6; }
.installation-log__entry { display: grid; grid-template-columns: 88px minmax(0, 1fr); gap: 12px; }
.installation-log__entry + .installation-log__entry { margin-top: 4px; }
.installation-log__entry time { color: #aeb9c5; white-space: nowrap; }
.installation-log__entry span { white-space: pre-wrap; overflow-wrap: anywhere; }
.delete-options { margin: 0 0 8px; }
.delete-options :deep(.el-form-item) { margin-bottom: 8px; }
.delete-node-summary { margin: 18px 0; }
.delete-linked { margin-bottom: 16px; }
.delete-linked h3 { margin: 0 0 12px; font-size: 14px; }
.linked-task-list { display: flex; flex-direction: column; gap: 8px; margin: 0; padding: 0; list-style: none; }
.linked-task-list li { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; padding: 12px; background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 6px; }
.linked-task-list strong, .linked-task-list code { display: block; overflow-wrap: anywhere; }
.linked-task-list code { margin-top: 4px; color: var(--muted); font: 12px/1.5 var(--font-mono); }
.deletion-progress { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; padding: 12px; background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 7px; }
.deletion-progress span, .deletion-progress code { display: block; }
.deletion-progress code { margin-top: 5px; color: var(--muted); font: 12px/1.5 var(--font-mono); overflow-wrap: anywhere; }
.delete-progress-alert { margin-top: 14px; }
@media (max-width: 767px) {
  .node-detail-status { align-items: flex-start; flex-direction: column; }
  .root-list li, .linked-task-list li, .deletion-progress { align-items: flex-start; flex-direction: column; }
  .installation-log__entry { grid-template-columns: 1fr; gap: 0; }
  :deep(.node-add-dialog .el-dialog__footer), :deep(.node-delete-dialog .el-dialog__footer) { display: flex; flex-wrap: wrap; gap: 8px; }
  :deep(.node-add-dialog .el-dialog__footer .el-button), :deep(.node-delete-dialog .el-dialog__footer .el-button) { min-height: 44px; margin-left: 0; }
}
</style>
