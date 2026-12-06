<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { useMediaQuery } from '../composables/useMediaQuery'
import {
  CircleCheck,
  Collection,
  Connection,
  CopyDocument,
  Download,
  InfoFilled,
  Lock,
  Monitor,
  Refresh,
  Upload,
} from '@element-plus/icons-vue'
import PageHeader from '../components/PageHeader.vue'
import PanelCard from '../components/PanelCard.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusTag from '../components/StatusTag.vue'
import TableToolbar from '../components/TableToolbar.vue'
import BaseDrawer from '../components/BaseDrawer.vue'
import { copyText, downloadCsv, mockSuccess } from '../utils/prototype'
import { isRealMode } from '../config/runtime'
import { ApiError, apiFetch } from '../services/api'
import { applyUpdate, checkUpdates, getHealthStatus, getUpdateStatus } from '../services/updates'
import { getPlugins, installPlugin } from '../services/plugins'
import {
  formatVersion,
  healthyTargetVersion,
  updateIsActive,
  type HealthStatus,
  type UpdateSnapshot,
  type UpdateStatus,
} from '../types/updates'
import { fileToBase64, formatBytes, type PluginItem } from '../types/plugins'
import { formatDateTime } from '../utils/format'
import { statusLabel } from '../utils/status-label'

type BatchStatus = '待发布' | '灰度中' | '已暂停'

interface VersionItem {
  id: string
  component: string
  kind: string
  current: string
  candidate: string
  compatibility: string
  signature: string
  status: string
  releasedAt: string
  notes: string
  details: string[]
}

interface ReleaseBatch {
  id: string
  name: string
  component: string
  version: string
  targetGroup: string
  total: number
  online: number
  offline: number
  succeeded: number
  failed: number
  status: BatchStatus
  window: string
  owner: string
  signature: string
}

interface CompatibilityRow {
  center: string
  agent13: string
  agent14: string
  agent15: string
  provider10: string
  provider11: string
}

type UpgradeActionType = 'create' | 'publish' | 'rollback'

interface UpgradeActionCapability {
  enabled: boolean
  reason: string
}

type UpgradeActions = Record<UpgradeActionType, UpgradeActionCapability>

interface UpgradesResponse {
  releases: VersionItem[]
  compatibilities: CompatibilityRow[]
  rollouts: ReleaseBatch[]
  actions: UpgradeActions
}

const versions = ref<VersionItem[]>(isRealMode ? [] : [
  { id: 'center', component: '控制中心', kind: '中心', current: 'v1.4.0', candidate: 'v1.5.0', compatibility: '支持协议 1.0 / 1.1', signature: 'DEMO 签名通过', status: '可灰度', releasedAt: '2026-11-14', notes: '先部署兼容新旧协议的中心，再进入 Agent 灰度。', details: ['PostgreSQL Schema v18 → v19 仅 expand', '保留协议 1.0 编码路径', '回滚镜像与中心备份已登记（DEMO）'] },
  { id: 'agent', component: '备份 Agent', kind: 'Agent', current: 'v1.4.2', candidate: 'v1.5.0', compatibility: '中心 ≥ v1.4.0', signature: 'DEMO 签名通过', status: '本机安装器升级', releasedAt: '2026-11-15', notes: '首版由本机操作员运行受信安装器，中心不远程执行升级。', details: ['systemd 一体化安装器', '升级前停止接新任务并有界等待', 'SQLite v3 可由本版本读取'] },
  { id: 'provider', component: '外部存储插件', kind: 'Provider', current: 'v1.0.0', candidate: 'v1.1.0-rc.2', compatibility: '备份格式 v1 / 协议 1.0+', signature: 'DEMO 签名通过', status: '能力待验证', releasedAt: '2026-11-13', notes: '上传、续传、远端摘要和删除能力必须以真实证据为准。', details: ['删除能力：未接入', '续传能力：未知', 'remoteDigest：未知'] },
  { id: 'protocol', component: 'Agent 通信协议', kind: '协议', current: '1.0', candidate: '1.1', compatibility: '当前 + 上一兼容小版本', signature: 'Schema 摘要已登记', status: '兼容窗口内', releasedAt: '2026-11-12', notes: '注册时持久化 selectedProtocolVersion，中心按节点版本编码。', details: ['新增字段可忽略需契约明确', '未知枚举不得静默降级', '破坏性变更需协议大版本'] },
  { id: 'config-schema', component: '配置 Schema', kind: 'Schema', current: 'v3', candidate: 'v4', compatibility: 'v3 读取保留', signature: 'Schema 摘要已登记', status: 'expand 阶段', releasedAt: '2026-11-10', notes: '新增执行租约字段，旧字段尚未删除。', details: ['仅新增可选字段', '旧 Agent 拒绝未知必需能力', 'contract 未排期'] },
  { id: 'db-schema', component: 'PostgreSQL Schema', kind: 'Schema', current: 'v18', candidate: 'v19', compatibility: 'v18 应用可回滚', signature: '迁移摘要已登记', status: 'expand 阶段', releasedAt: '2026-11-14', notes: '只新增索引和可空字段；contract 后不能直接回滚旧中心。', details: ['当前支持应用回滚', '禁止上线时自动删列/删表', 'contract 后 roll-forward 或 PITR + 新恢复纪元'] },
  { id: 'backup-format', component: '备份与清单格式', kind: '格式', current: 'v1', candidate: '暂无', compatibility: '读取能力长期保留', signature: '测试向量已登记', status: '稳定', releasedAt: '2026-10-20', notes: '备份格式读能力必须长于写入版本生命周期。', details: ['secretstream 分卷', '清单与提交描述符版本化', '离线恢复工具读取 v1'] },
  { id: 'agent-sqlite', component: 'Agent SQLite / 检查点', kind: 'Schema', current: 'v3', candidate: 'v4-exp.1', compatibility: '旧 Agent 不可读取 v4', signature: '本地迁移向量已登记', status: '回滚受限', releasedAt: '2026-11-15', notes: '新版写入 v4 后不能直接回滚旧 Agent，更不能先删除 local.db。', details: ['升级前快照', '未知上传先核查', '仅 expand 阶段验证旧版读取'] },
])

const batches = ref<ReleaseBatch[]>(isRealMode ? [] : [
  { id: 'DEMO-REL-024', name: '中心 1.5 小规模验证', component: '控制中心', version: 'v1.5.0', targetGroup: 'DEMO-中心测试池', total: 2, online: 2, offline: 0, succeeded: 1, failed: 0, status: '灰度中', window: '2026-11-16 22:00–23:00', owner: '演示发布员', signature: 'DEMO-SIG-8851' },
  { id: 'DEMO-REL-023', name: 'Agent 1.5 华东灰度', component: '备份 Agent', version: 'v1.5.0', targetGroup: 'DEMO-华东试点组', total: 20, online: 17, offline: 3, succeeded: 12, failed: 1, status: '已暂停', window: '2026-11-17 02:00–04:00', owner: '演示发布员', signature: 'DEMO-SIG-8848' },
  { id: 'DEMO-REL-022', name: 'Provider 1.1 能力复核', component: '外部存储插件', version: 'v1.1.0-rc.2', targetGroup: 'DEMO-Fake 与测试账号', total: 5, online: 5, offline: 0, succeeded: 0, failed: 0, status: '待发布', window: '2026-11-18 10:00–12:00', owner: '演示发布员', signature: 'DEMO-SIG-8842' },
])
const signatures = ref(isRealMode ? [] : [
  { id: 'DEMO-SIG-8851', artifact: 'center-image', version: 'v1.5.0', digest: 'sha256:81b2…4af0', signer: 'DEMO-Release-Bot', keyId: 'release-2026-04', sbom: '已登记', checkedAt: '2026-11-16 15:50', status: '签名通过' },
  { id: 'DEMO-SIG-8848', artifact: 'agent-linux-x86_64', version: 'v1.5.0', digest: 'sha256:19c7…02ad', signer: 'DEMO-Release-Bot', keyId: 'agent-release-03', sbom: '已登记', checkedAt: '2026-11-16 15:48', status: '签名通过' },
  { id: 'DEMO-SIG-8842', artifact: 'provider-demo-plugin', version: 'v1.1.0-rc.2', digest: 'sha256:4d81…cc10', signer: 'DEMO-Provider-Signer', keyId: 'provider-release-02', sbom: '已登记', checkedAt: '2026-11-16 15:41', status: '签名通过' },
  { id: 'DEMO-SIG-8830', artifact: 'offline-restore-tool', version: 'v1.0.3', digest: 'sha256:6aa0…9e31', signer: 'DEMO-Release-Bot', keyId: 'release-2026-04', sbom: '已登记', checkedAt: '2026-11-16 15:20', status: '签名通过' },
])
const compatibilityRows = ref<CompatibilityRow[]>(isRealMode ? [] : [
  { center: 'v1.4.0', agent13: '兼容', agent14: '兼容', agent15: '不支持', provider10: '兼容', provider11: '未验证' },
  { center: 'v1.5.0', agent13: '仅协议 1.0', agent14: '兼容', agent15: '兼容 / 灰度', provider10: '兼容', provider11: '能力待验证' },
])
const rollbackRows = [
  { area: '中心应用 + DB expand', boundary: '允许应用回滚', evidence: '旧字段与代码仍保留，数据库回滚备份已验证（DEMO）', action: '回滚镜像后执行兼容性和真实备份检查' },
  { area: '中心应用 + DB contract', boundary: '禁止直接回滚', evidence: '旧字段已删除或旧代码已移除', action: '只能 roll-forward，或 PITR 恢复 + 新恢复纪元对账' },
  { area: 'Agent SQLite / 检查点', boundary: '取决于本地格式兼容', evidence: '旧 Agent 无法读取新版 v4 状态', action: '升级前快照；未知上传先核查，不得删除 local.db 解决' },
  { area: '备份格式 / 离线恢复', boundary: '读能力必须保留', evidence: '格式 v1 测试向量与离线读取工具已登记', action: '新格式写入前验证旧备份持续可读' },
]

const isMobile = useMediaQuery('(max-width: 767px)')
const activeTab = ref('versions')
const search = ref('')
const kindFilter = ref('全部组件')
const statusFilter = ref('全部状态')
const refreshing = ref(false)
const selectedVersion = ref<VersionItem | null>(null)
const versionDrawer = ref(false)
const selectedBatch = ref<ReleaseBatch | null>(null)
const batchDrawer = ref(false)
const createVisible = ref(false)
const actionVisible = ref(false)
const actionType = ref<'publish' | 'pause' | 'rollback'>('publish')
const actionAcknowledged = ref(false)
const actionLoading = ref(false)
const creating = ref(false)
const verifyingSignature = ref('')
const createForm = ref(isRealMode
  ? { name: '', component: '备份 Agent', version: '', targetGroup: '', window: '', total: 1 }
  : { name: '', component: '备份 Agent', version: 'v1.5.0', targetGroup: 'DEMO-华东试点组', window: '2026-11-20 02:00–04:00', total: 5 })
const upgradeActions = ref<UpgradeActions>(isRealMode
  ? {
      create: { enabled: false, reason: '正在读取真实升级操作能力。' },
      publish: { enabled: false, reason: '正在读取真实升级操作能力。' },
      rollback: { enabled: false, reason: '正在读取真实升级操作能力。' },
    }
  : {
      create: { enabled: true, reason: '' },
      publish: { enabled: true, reason: '' },
      rollback: { enabled: true, reason: '' },
    })
const errorMessage = ref('')
let requestSequence = 0

const filteredVersions = computed(() => {
  const keyword = search.value.trim().toLowerCase()
  return versions.value.filter(item => {
    const matchesKeyword = !keyword || `${item.component} ${item.current} ${item.candidate}`.toLowerCase().includes(keyword)
    const matchesKind = kindFilter.value === '全部组件' || item.kind === kindFilter.value
    const matchesStatus = statusFilter.value === '全部状态' || item.status === statusFilter.value
    return matchesKeyword && matchesKind && matchesStatus
  })
})
const canCreate = computed(() => Boolean(createForm.value.name.trim() && createForm.value.version.trim() && createForm.value.targetGroup.trim() && createForm.value.window.trim()))
const centerRelease = computed(() => versions.value.find(item => item.id === 'center'))
const providerRelease = computed(() => versions.value.find(item => item.id === 'provider'))
const agentObservation = computed(() => batches.value.filter(item => item.component.includes('Agent')).reduce((result, item) => ({
  total: result.total + item.total,
  online: result.online + item.online,
  offline: result.offline + item.offline,
}), { total: 0, online: 0, offline: 0 }))
const agentObservationText = computed(() => agentObservation.value.total ? `${agentObservation.value.online} / ${agentObservation.value.total}` : '—')
const unavailableActions = computed(() => {
  if (!isRealMode) return []
  const labels: Record<UpgradeActionType, string> = { create: '创建发布计划', publish: '发布 / 继续灰度', rollback: '回滚' }
  return (Object.keys(labels) as UpgradeActionType[])
    .filter(type => !upgradeActions.value[type].enabled)
    .map(type => ({ label: labels[type], reason: upgradeActions.value[type].reason || '后端未提供该操作。' }))
})
const actionDialogTitle = computed(() => actionType.value === 'rollback' ? '回滚灰度计划' : actionType.value === 'pause' ? '暂停灰度计划' : '发布 / 继续灰度计划')
const actionConfirmText = computed(() => actionType.value === 'rollback' ? '确认回滚' : actionType.value === 'pause' ? '确认暂停计划' : '确认发布计划')
const actionDialogAlert = computed(() => {
  if (actionType.value === 'rollback') return '回滚不会撤销外部副作用；Schema、本地状态与真实备份兼容性必须分别核查。'
  if (actionType.value === 'pause') return '暂停只停止后续灰度推进，不撤销已开始的本机安装，也不自动回滚'
  return isRealMode ? '发布请求以真实服务端响应为准，实际 Agent 安装仍由本机操作员执行' : '发布只改变 DEMO 计划状态，实际 Agent 安装仍由本机操作员执行'
})
const canSubmitAction = computed(() => {
  if (!actionAcknowledged.value || actionLoading.value) return false
  if (!isRealMode) return true
  if (actionType.value === 'pause') return false
  return upgradeActions.value[actionType.value].enabled
})
const visibleRollbackRows = computed(() => rollbackRows.map(row => ({
  ...row,
  evidence: isRealMode && row.area === '中心应用 + DB expand'
    ? '是否可回滚须核查当前旧字段、代码与真实备份证据'
    : row.evidence,
})))

onMounted(() => {
  if (!isRealMode) return
  void initializeRealUpgrades()
})

function signatureTone(signature: string): 'success' | 'warning' | 'info' {
  return /未提供|未返回|未知/.test(signature) ? 'warning' : 'info'
}

function versionType(status: string) {
  if (/稳定|兼容窗口/.test(status)) return 'success' as const
  if (/待验证|受限/.test(status)) return 'warning' as const
  if (/灰度|安装器/.test(status)) return 'primary' as const
  return 'info' as const
}
function batchType(status: BatchStatus) {
  if (status === '灰度中') return 'primary' as const
  if (status === '已暂停') return 'warning' as const
  return 'neutral' as const
}
function compatibilityType(value: string) {
  if (/不支持|未验证|待验证/.test(value)) return 'warning' as const
  return 'success' as const
}
function openVersion(item: VersionItem) {
  selectedVersion.value = item
  versionDrawer.value = true
}
function openBatch(batch: ReleaseBatch) {
  selectedBatch.value = batch
  batchDrawer.value = true
}
function capabilityReason(type: UpgradeActionType) {
  if (!isRealMode || upgradeActions.value[type].enabled) return ''
  return upgradeActions.value[type].reason || '后端未提供该操作。'
}
async function loadUpgrades(notify = false) {
  if (!isRealMode) {
    refreshing.value = true
    window.setTimeout(() => {
      refreshing.value = false
      mockSuccess('版本与灰度状态已刷新')
    }, 500)
    return
  }
  const request = ++requestSequence
  refreshing.value = true
  errorMessage.value = ''
  try {
    const response = await apiFetch<UpgradesResponse>('/api/admin/v1/upgrades')
    if (request !== requestSequence) return
    versions.value = response.releases
    compatibilityRows.value = response.compatibilities
    batches.value = response.rollouts
    signatures.value = []
    upgradeActions.value = response.actions ?? {
      create: { enabled: false, reason: '后端未返回创建能力。' },
      publish: { enabled: false, reason: '后端未返回发布能力。' },
      rollback: { enabled: false, reason: '后端未返回回滚能力。' },
    }
    if (notify) ElMessage.success('已刷新真实版本与灰度快照')
  } catch (error) {
    if (request === requestSequence) {
      errorMessage.value = error instanceof Error ? error.message : '真实升级快照加载失败。'
      const unavailable = { enabled: false, reason: `升级操作能力读取失败：${errorMessage.value}` }
      upgradeActions.value = { create: { ...unavailable }, publish: { ...unavailable }, rollback: { ...unavailable } }
      if (notify) ElMessage.error(errorMessage.value)
    }
  } finally {
    if (request === requestSequence) refreshing.value = false
  }
}
function refreshList() {
  void loadUpgrades(true)
}
function openAction(batch: ReleaseBatch, type: 'publish' | 'pause' | 'rollback') {
  if (isRealMode && type === 'pause') {
    ElMessage.info('真实升级 API 未提供暂停操作。')
    return
  }
  if (isRealMode && type !== 'pause' && !upgradeActions.value[type].enabled) {
    ElMessage.warning(capabilityReason(type))
    return
  }
  selectedBatch.value = batch
  actionType.value = type
  actionAcknowledged.value = false
  actionVisible.value = true
}
function recordActionError(type: UpgradeActionType, error: unknown) {
  const message = error instanceof Error ? error.message : '升级操作未完成。'
  if (error instanceof ApiError && (error.status === 501 || error.code === 'CAPABILITY_UNAVAILABLE')) {
    upgradeActions.value[type] = { enabled: false, reason: message }
  }
  errorMessage.value = message
  ElMessage.error(message)
}
async function applyBatchAction() {
  const batch = selectedBatch.value
  if (!batch) return
  if (isRealMode) {
    if (actionType.value === 'pause') {
      ElMessage.info('真实升级 API 未提供暂停操作。')
      return
    }
    const type = actionType.value
    if (!upgradeActions.value[type].enabled) {
      ElMessage.warning(capabilityReason(type))
      return
    }
    actionLoading.value = true
    errorMessage.value = ''
    try {
      await apiFetch(`/api/admin/v1/upgrades/${encodeURIComponent(batch.id)}/${type}`, { method: 'POST' })
      actionVisible.value = false
      batchDrawer.value = false
      await loadUpgrades()
      ElMessage.success(type === 'rollback' ? '回滚请求已获服务端接受，状态以真实快照为准' : '发布请求已获服务端接受，状态以真实快照为准')
    } catch (error) {
      recordActionError(type, error)
      if (error instanceof ApiError && error.status === 501) actionVisible.value = false
    } finally {
      actionLoading.value = false
    }
    return
  }
  actionLoading.value = true
  window.setTimeout(() => {
    batch.status = actionType.value === 'publish' ? '灰度中' : '已暂停'
    actionLoading.value = false
    actionVisible.value = false
    mockSuccess(`${batch.id} 已${actionType.value === 'publish' ? '发布灰度计划' : '暂停'}，未触发远程升级`)
  }, 550)
}
async function createBatch() {
  if (!canCreate.value || creating.value) return
  if (isRealMode) {
    if (!upgradeActions.value.create.enabled) {
      ElMessage.warning(capabilityReason('create'))
      return
    }
    creating.value = true
    errorMessage.value = ''
    try {
      await apiFetch('/api/admin/v1/upgrades', {
        method: 'POST',
        json: {
          name: createForm.value.name.trim(),
          component: createForm.value.component,
          version: createForm.value.version.trim(),
          targetGroup: createForm.value.targetGroup.trim(),
          window: createForm.value.window.trim(),
          total: createForm.value.total,
        },
      })
      createVisible.value = false
      activeTab.value = 'batches'
      createForm.value.name = ''
      await loadUpgrades()
      ElMessage.success('发布计划创建请求已获服务端接受')
    } catch (error) {
      recordActionError('create', error)
      if (error instanceof ApiError && error.status === 501) createVisible.value = false
    } finally {
      creating.value = false
    }
    return
  }
  const id = `DEMO-REL-${String(25 + batches.value.length - 3).padStart(3, '0')}`
  const batch: ReleaseBatch = {
    id, name: createForm.value.name.trim(), component: createForm.value.component,
    version: createForm.value.version, targetGroup: createForm.value.targetGroup,
    total: createForm.value.total, online: createForm.value.total, offline: 0,
    succeeded: 0, failed: 0, status: '待发布', window: createForm.value.window,
    owner: '演示发布员', signature: 'DEMO-SIG-8848',
  }
  batches.value.unshift(batch)
  createVisible.value = false
  activeTab.value = 'batches'
  mockSuccess(`${id} 发布计划已创建`)
  createForm.value.name = ''
}
function verifySignature(id: string) {
  if (isRealMode) {
    ElMessage.info('真实升级 API 未提供重新验签接口。')
    return
  }
  verifyingSignature.value = id
  window.setTimeout(() => {
    const evidence = signatures.value.find(item => item.id === id)
    if (evidence) evidence.checkedAt = '2026-11-16 17:05'
    verifyingSignature.value = ''
    mockSuccess(`${id} 签名与摘要复核通过`)
  }, 600)
}
function exportCompatibility() {
  const headers = ['中心版本', 'Agent 1.3', 'Agent 1.4', 'Agent 1.5', 'Provider 1.0', 'Provider 1.1']
  const rows = compatibilityRows.value.map(row => [row.center, row.agent13, row.agent14, row.agent15, row.provider10, row.provider11])
  if (!isRealMode) {
    downloadCsv('DEMO-版本兼容矩阵.csv', headers, rows)
    return
  }
  const escape = (value: string | number) => `"${String(value).replaceAll('"', '""')}"`
  const content = [headers, ...rows].map(row => row.map(escape).join(',')).join('\n')
  const blob = new Blob([`\uFEFF${content}`], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = '版本兼容矩阵.csv'
  link.click()
  URL.revokeObjectURL(url)
  ElMessage.success('已从真实兼容快照导出 CSV')
}
function copyInstaller() {
  if (isRealMode) {
    ElMessage.info('真实升级 API 未提供本机安装命令，未复制演示命令。')
    return
  }
  copyText('sudo ./backup-agent-setup --version 1.5.0 --verify-signature', 'DEMO 本机升级命令')
}

// Real mode uses the signed core updater and signed package manager. The DEMO implementation above is untouched.
const realSnapshot = ref<UpdateSnapshot | null>(null)
const realStatus = ref<UpdateStatus | null>(null)
const realHealth = ref<HealthStatus | null>(null)
const realChecking = ref(false)
const realApplying = ref(false)
const realReloading = ref(false)
const realUpdateError = ref('')
const realPollWarning = ref('')
const realPlugins = ref<PluginItem[]>([])
const realPluginsLoading = ref(false)
const realPluginsError = ref('')
const realPluginFile = ref<File | null>(null)
const realPluginInstalling = ref(false)
const realPluginError = ref('')
const realPluginInput = ref<HTMLInputElement | null>(null)
const realPluginResult = ref<{ plugin: PluginItem; operation: 'installed' | 'updated'; previousVersion?: string } | null>(null)
const realUpdateBusy = computed(() => realApplying.value || updateIsActive(realStatus.value))
const realTargetVersion = computed(() => realStatus.value?.targetVersion ?? realSnapshot.value?.latest?.version ?? null)
const realUpdateReason = computed(() => {
  if (realApplying.value || updateIsActive(realStatus.value)) return '已有核心更新正在执行。'
  if (realPluginInstalling.value) return '请等待插件安装完成。'
  if (!realSnapshot.value) return '正在读取真实更新状态。'
  if (!realSnapshot.value.updateAvailable) return updateReasonLabel(realSnapshot.value.reason)
  if (!realSnapshot.value.canApply) return `服务端尚未授权应用：${updateReasonLabel(realSnapshot.value.reason)}。仅签名更新可安装。`
  return ''
})
const realCanApply = computed(() => Boolean(realSnapshot.value?.canApply && !realUpdateBusy.value && !realPluginInstalling.value && !realReloading.value))
const realStateLabel = computed(() => realStatus.value ? updateStateLabel(realStatus.value.state) : '尚未开始')
const realPluginSummary = computed(() => `${realPlugins.value.length} 个插件包`)

const updateReasons: Record<string, string> = {
  NOT_CONFIGURED: '尚未配置更新源', NOT_CHECKED: '尚未检查更新', UPDATE_AVAILABLE: '发现可用更新',
  PACKAGE_SIGNATURE_REQUIRED: '更新包签名验证未通过', CURRENT_VERSION: '当前已是最新版本',
  NO_NEWER_VERSION: '没有更高版本', NO_COMPATIBLE_RELEASE: '没有兼容此应用与架构的版本',
  CHECK_FAILED: '检查更新失败', STATE_INVALID: '更新状态无效',
}
const updateStates: Record<string, string> = {
  IDLE: '等待操作', CHECKING: '检查更新', DOWNLOADING: '下载签名包', VERIFYING: '验证签名与摘要',
  STAGED: '更新已暂存', APPLYING: '应用核心文件', RESTARTING: '等待服务重启', SUCCEEDED: '更新已完成',
  FAILED: '更新失败', ROLLED_BACK: '已回滚到原版本',
}
function updateReasonLabel(reason: string) { return updateReasons[reason] ?? statusLabel(reason) }
function updateStateLabel(state: string) { return updateStates[state] ?? statusLabel(state) }
function errorText(error: unknown, fallback: string) { return error instanceof Error ? error.message : fallback }
/* 展示时间统一复用公共 Asia/Shanghai `YYYY-MM-DD HH:mm:ss` 格式化器 formatDateTime。 */

async function initializeRealUpgrades() {
  await Promise.all([loadRealUpdates(), loadRealPlugins(), loadRealUpdateStatus()])
}
async function loadRealUpdates(notify = false) {
  if (realChecking.value) return
  realChecking.value = true
  realUpdateError.value = ''
  try {
    realSnapshot.value = await checkUpdates()
    if (notify) ElMessage.success(realSnapshot.value.updateAvailable ? `发现签名更新候选 ${formatVersion(realSnapshot.value.latestVersion)}` : '已完成真实更新检查')
  } catch (error) {
    realUpdateError.value = errorText(error, '检查更新失败。')
    if (notify) ElMessage.error(realUpdateError.value)
  } finally {
    realChecking.value = false
  }
}
async function loadRealUpdateStatus() {
  try {
    realStatus.value = await getUpdateStatus()
    if (updateIsActive(realStatus.value)) startRealPolling()
  } catch (error) {
    realPollWarning.value = errorText(error, '暂时无法读取更新状态。')
  }
}

let realPollTimer: number | undefined
let realPolling = false
let realPollInFlight = false
let realPollStartedAt = 0
function stopRealPolling() {
  realPolling = false
  if (realPollTimer !== undefined) window.clearTimeout(realPollTimer)
  realPollTimer = undefined
}
function startRealPolling() {
  if (realPolling || realReloading.value) return
  realApplying.value = true
  realPolling = true
  realPollStartedAt = Date.now()
  realPollWarning.value = ''
  void pollRealUpdate()
}
async function pollRealUpdate() {
  if (!realPolling || realPollInFlight) return
  realPollInFlight = true
  try {
    const [statusResult, healthResult] = await Promise.allSettled([getUpdateStatus(), getHealthStatus()])
    if (!realPolling) return
    if (statusResult.status === 'fulfilled') realStatus.value = statusResult.value
    realHealth.value = healthResult.status === 'fulfilled' ? healthResult.value : null
    realPollWarning.value = statusResult.status === 'rejected' || healthResult.status === 'rejected'
      ? '服务可能正在重启；连接恢复后将继续核对目标版本与健康状态。'
      : ''

    if (realStatus.value?.state === 'FAILED' || realStatus.value?.state === 'ROLLED_BACK') {
      const failed = realStatus.value.state === 'FAILED'
      realUpdateError.value = failed
        ? realStatus.value.error?.message ?? '更新失败，请查看服务端状态。'
        : '更新未通过健康验证，服务端已明确回滚到原版本。'
      realApplying.value = false
      stopRealPolling()
      return
    }
    if (realApplying.value && healthyTargetVersion(realHealth.value, realTargetVersion.value)) {
      realReloading.value = true
      realPolling = false
      realPollWarning.value = ''
      realPollTimer = window.setTimeout(() => window.location.reload(), 700)
      return
    }
    if (Date.now() - realPollStartedAt > 10 * 60 * 1000) {
      realApplying.value = false
      realUpdateError.value = '等待更新与健康检查超过 10 分钟。请核查服务状态后可重新检查，不会重复安装。'
      stopRealPolling()
      return
    }
  } finally {
    realPollInFlight = false
  }
  if (realPolling) realPollTimer = window.setTimeout(() => { void pollRealUpdate() }, 1200)
}
onBeforeUnmount(stopRealPolling)

async function confirmRealUpdate() {
  const snapshot = realSnapshot.value
  if (!snapshot?.latest || !realCanApply.value) {
    ElMessage.warning(realUpdateReason.value)
    return
  }
  try {
    await ElMessageBox.confirm(
      `将核心从 ${formatVersion(snapshot.currentVersion)} 更新到 ${formatVersion(snapshot.latestVersion)}。服务端会再次验证包签名、SHA-256、应用、架构和版本；数据与插件目录必须保留。更新后服务会重启，页面仅在目标版本健康后刷新。`,
      '应用签名核心更新',
      { confirmButtonText: '验证并应用更新', cancelButtonText: '取消', type: 'warning' },
    )
  } catch { return }
  realApplying.value = true
  realUpdateError.value = ''
  realPluginResult.value = null
  try {
    realStatus.value = await applyUpdate(snapshot.latest.version)
    ElMessage.success('更新请求已受理；正在验证签名并监测重启')
    startRealPolling()
  } catch (error) {
    realApplying.value = false
    realUpdateError.value = errorText(error, '更新请求未受理。')
    ElMessage.error(realUpdateError.value)
  }
}

async function loadRealPlugins() {
  realPluginsLoading.value = true
  realPluginsError.value = ''
  try {
    realPlugins.value = await getPlugins()
  } catch (error) {
    realPluginsError.value = errorText(error, '插件列表加载失败。')
  } finally {
    realPluginsLoading.value = false
  }
}
function chooseRealPlugin() {
  realPluginInput.value?.click()
}
function clearRealPluginFile() {
  realPluginFile.value = null
  if (realPluginInput.value) realPluginInput.value.value = ''
}
function selectRealPlugin(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0] ?? null
  realPluginError.value = ''
  realPluginResult.value = null
  if (file && (!/\.zip$/i.test(file.name) || file.size === 0)) {
    realPluginError.value = '请选择非空的 .zip 插件包。'
    clearRealPluginFile()
    return
  }
  realPluginFile.value = file
}
async function installRealPlugin() {
  const file = realPluginFile.value
  if (!file || realPluginInstalling.value || realUpdateBusy.value) return
  const previousPlugins = [...realPlugins.value]
  realPluginInstalling.value = true
  realPluginError.value = ''
  realPluginResult.value = null
  try {
    const dataBase64 = await fileToBase64(file)
    /* 管理员手工导入即授权：按本地导入提交，服务端仍执行清单/摘要/路径安全/版本与 API 兼容性校验，签名包照常验签。 */
    const plugin = await installPlugin({ filename: file.name, dataBase64, allowUnsigned: true })
    const previous = previousPlugins.find(item => item.id === plugin.id)
    realPluginResult.value = { plugin, operation: previous ? 'updated' : 'installed', previousVersion: previous?.currentVersion }
    const localUnsigned = plugin.signatureStatus === 'LOCAL_UNSIGNED'
    clearRealPluginFile()
    await loadRealPlugins()
    ElMessage.success(previous
      ? `${localUnsigned ? '本地未签名' : '签名'}插件更新已安装，旧版本已保留`
      : `${localUnsigned ? '本地未签名' : '签名'}插件已安装`)
  } catch (error) {
    realPluginError.value = errorText(error, '插件安装失败。')
  } finally {
    realPluginInstalling.value = false
  }
}
</script>

<template>
  <div v-if="isRealMode" class="real-upgrades">
    <PageHeader title="系统更新" description="检查并应用签名核心更新；安装包、重启和健康状态均以服务端证据为准。">
      <template #badge><StatusTag status="REAL · 签名更新" type="info" /></template>
      <template #actions>
        <ElButton :icon="Refresh" :loading="realChecking" :disabled="realUpdateBusy" @click="loadRealUpdates(true)">检查更新</ElButton>
        <ElButton type="primary" :icon="Download" :disabled="!realCanApply" :loading="realApplying && !updateIsActive(realStatus)" :title="realUpdateReason" @click="confirmRealUpdate">一键应用更新</ElButton>
      </template>
    </PageHeader>

    <ElAlert v-if="realUpdateError" type="error" show-icon :closable="false" class="page-alert" :title="realUpdateError" />
    <div class="metric-grid">
      <MetricCard label="当前核心版本" :value="formatVersion(realSnapshot?.currentVersion)" note="来自真实更新服务" :icon="Monitor" />
      <MetricCard label="最新兼容版本" :value="formatVersion(realSnapshot?.latestVersion)" :note="realSnapshot?.updateAvailable ? '发现可用候选版本' : updateReasonLabel(realSnapshot?.reason || 'NOT_CHECKED')" :icon="Refresh" tone="info" />
      <MetricCard label="签名安装策略" :value="realSnapshot?.canApply ? '允许验证后安装' : '等待可用签名包'" note="安装前强制验证包签名与 SHA-256" :icon="Lock" :tone="realSnapshot?.canApply ? 'success' : 'warning'" />
      <MetricCard label="已安装插件" :value="realPluginSummary" note="核心更新保留数据与插件目录" :icon="Collection" />
    </div>

    <div class="stack">
      <PanelCard title="核心版本与更新状态">
        <div v-loading="realChecking && !realSnapshot" class="real-update-body">
          <template v-if="realSnapshot">
            <div class="real-version-flow">
              <div><span>当前版本</span><strong>{{ formatVersion(realSnapshot.currentVersion) }}</strong></div>
              <span class="real-version-arrow" aria-hidden="true">→</span>
              <div><span>目标版本</span><strong>{{ realSnapshot.updateAvailable ? formatVersion(realSnapshot.latestVersion) : '无需更新' }}</strong></div>
              <StatusTag :status="realSnapshot.updateAvailable ? '可检查签名后应用' : updateReasonLabel(realSnapshot.reason)" :type="realSnapshot.updateAvailable ? 'primary' : 'success'" />
            </div>

            <ElAlert v-if="realSnapshot.latest && !realSnapshot.latest.signatureVerified" type="warning" show-icon :closable="false" class="real-inline-alert">
              <template #title>更新源未直接提供已验证签名</template>
              <template #default>这不构成安装授权。服务端仍会下载候选包，并且只有包内签名、SHA-256、应用、架构和版本全部匹配才会暂存更新。</template>
            </ElAlert>
            <ElAlert v-else-if="realSnapshot.latest" type="success" show-icon :closable="false" class="real-inline-alert" title="更新源签名验证通过；暂存前仍会复核下载包签名与摘要" />

            <dl class="description-grid real-update-details">
              <div class="description-item"><dt>应用 / 架构</dt><dd>{{ realSnapshot.latest ? `${realSnapshot.latest.app} · ${realSnapshot.latest.arch}` : 'l2-backup' }}</dd></div>
              <div class="description-item"><dt>最近检查</dt><dd>{{ formatDateTime(realSnapshot.checkedAt) }}</dd></div>
              <div class="description-item"><dt>签名来源</dt><dd>{{ realSnapshot.latest ? ({ feed: '更新源元数据', package: '包内签名', none: '未提供' } as Record<string, string>)[realSnapshot.latest.signatureSource] || '未提供' : '未提供' }}</dd></div>
              <div class="description-item"><dt>候选包 SHA-256</dt><dd class="code-text">{{ realSnapshot.latest?.sha256 || '—' }}</dd></div>
            </dl>

            <div class="real-run-state" :class="{ 'is-active': realUpdateBusy || realReloading }">
              <div class="real-run-state__head"><strong>{{ realReloading ? '目标版本已健康，正在刷新页面' : realStateLabel }}</strong><StatusTag :status="updateStateLabel(realStatus?.state || 'IDLE')" :type="realStatus?.state === 'FAILED' ? 'danger' : realStatus?.state === 'ROLLED_BACK' ? 'warning' : realUpdateBusy ? 'primary' : 'neutral'" /></div>
              <p v-if="realStatus?.targetVersion">目标 {{ formatVersion(realStatus.targetVersion) }} · 状态更新于 {{ formatDateTime(realStatus.updatedAt) }}</p>
              <p v-if="realPollWarning" class="text-warning">{{ realPollWarning }}</p>
              <p v-else-if="realUpdateBusy">正在同时轮询更新状态与就绪健康检查；不会把旧进程的健康响应当作升级成功。</p>
              <p v-else-if="realHealth">健康状态 {{ statusLabel(realHealth.status) }} · 服务版本 {{ formatVersion(realHealth.version) }}</p>
              <div v-if="realStatus?.preserved.plugins" class="real-preserved"><ElIcon :size="16"><CircleCheck /></ElIcon>服务端更新计划明确保留数据与插件目录。</div>
            </div>

            <div class="real-update-action">
              <div><strong>只应用服务端授权的签名更新</strong><p>{{ realUpdateReason || '无需手动下载或执行 shell；确认后自动验签、暂存、重启并核对目标版本。' }}</p></div>
              <ElButton type="primary" :icon="Download" :disabled="!realCanApply" :title="realUpdateReason" @click="confirmRealUpdate">{{ realUpdateBusy ? '更新进行中' : '应用签名更新' }}</ElButton>
            </div>
          </template>
          <ElSkeleton v-else-if="realChecking" :rows="4" animated />
          <ElEmpty v-else description="尚未取得真实更新快照">
            <ElButton type="primary" :loading="realChecking" @click="loadRealUpdates()">重新检查</ElButton>
          </ElEmpty>
        </div>
      </PanelCard>

      <PanelCard title="插件包">
        <template #actions>
          <div class="inline-actions"><ElButton :icon="Refresh" :loading="realPluginsLoading" @click="loadRealPlugins">刷新</ElButton><ElButton type="primary" :icon="Upload" :disabled="realUpdateBusy || realPluginInstalling" @click="chooseRealPlugin">选择 ZIP 安装 / 更新</ElButton></div>
        </template>
        <input ref="realPluginInput" class="real-file-input" type="file" accept=".zip,application/zip" aria-label="选择插件 ZIP" @change="selectRealPlugin">
        <ElAlert type="info" show-icon :closable="false" class="real-plugin-note" title="插件仅由管理员在此手工导入 ZIP，导入即授权，不要求签名或密钥配置；服务端仍强制管理员认证、CSRF、清单、文件摘要、路径安全、版本与 API 兼容性校验。安装结果不代表运行时或 Provider 已启用；核心更新仍只允许受信签名包。" />
        <ElAlert v-if="realPluginsError" type="error" show-icon :closable="false" class="real-inline-alert" :title="realPluginsError" />
        <ElAlert v-if="realPluginError" type="error" show-icon :closable="false" class="real-inline-alert" :title="realPluginError" />
        <ElAlert v-if="realPluginResult" type="success" show-icon :closable="false" class="real-inline-alert">
          <template #title>{{ realPluginResult.operation === 'updated' ? '插件更新完成' : '插件安装完成' }} · {{ realPluginResult.plugin.name }}</template>
          <template #default>
            当前 {{ formatVersion(realPluginResult.plugin.currentVersion) }}<span v-if="realPluginResult.previousVersion">（原 {{ formatVersion(realPluginResult.previousVersion) }}）</span>；
            保留版本：{{ realPluginResult.plugin.versions.join('、') }}。
          </template>
        </ElAlert>

        <div v-if="realPluginFile" class="real-file-selection">
          <div><strong>{{ realPluginFile.name }}</strong><span>{{ formatBytes(realPluginFile.size) }} · 将以 JSON filename + dataBase64 提交</span></div>
          <div class="inline-actions"><ElButton :disabled="realPluginInstalling" @click="clearRealPluginFile">清除</ElButton><ElButton type="primary" :loading="realPluginInstalling" :disabled="realUpdateBusy" @click="installRealPlugin">验证并安装 / 更新</ElButton></div>
        </div>
        <div v-else class="real-file-empty">选择非空 .zip 文件；同名插件按服务端版本规则安装或更新，保留历史版本。</div>

        <ElTable v-loading="realPluginsLoading" :data="realPlugins" row-key="id" class="real-plugin-table">
          <ElTableColumn label="插件" min-width="210"><template #default="{ row }"><span class="cell-title">{{ row.name }}</span><span class="cell-sub code-text">{{ row.id }} · {{ row.kind }}</span></template></ElTableColumn>
          <ElTableColumn label="当前 / 保留版本" min-width="190"><template #default="{ row }"><span class="cell-main code-text">{{ formatVersion(row.currentVersion) }}</span><span class="cell-sub">{{ row.versions.join('、') }}</span></template></ElTableColumn>
          <ElTableColumn label="签名证据" min-width="210"><template #default="{ row }"><template v-if="row.signatureStatus === 'LOCAL_UNSIGNED'"><StatusTag status="本地未签名 · 管理员导入" type="warning" /><span class="cell-sub code-text">本地未签名 · 无受信密钥</span></template><template v-else><StatusTag status="签名包已验证" type="success" /><span class="cell-sub code-text">{{ row.signature?.algorithm }} · {{ row.signature?.keyId }}</span></template></template></ElTableColumn>
          <ElTableColumn label="包状态" width="115"><template #default="{ row }"><StatusTag :status="row.enabled ? '包可用' : '包已停用'" :type="row.enabled ? 'success' : 'neutral'" /></template></ElTableColumn>
          <ElTableColumn label="更新时间" min-width="170"><template #default="{ row }">{{ formatDateTime(row.updatedAt) }}</template></ElTableColumn>
          <template #empty><ElEmpty description="尚未安装插件包；可选择 ZIP 安装" :image-size="72" /></template>
        </ElTable>
      </PanelCard>
    </div>
  </div>

  <div v-else>
    <PageHeader title="升级发布" description="管理版本证据、兼容窗口与灰度计划；首版 Agent 仅通过本机受信安装器升级。">
      <template #badge><StatusTag :status="isRealMode ? 'REAL · 发布控制面' : 'DEMO · 发布控制面'" type="info" /></template>
      <template #actions>
        <ElButton :icon="Download" @click="exportCompatibility">导出兼容矩阵</ElButton>
        <ElButton type="primary" :icon="Upload" :disabled="isRealMode && !upgradeActions.create.enabled" :title="capabilityReason('create')" @click="createVisible = true">新建发布计划</ElButton>
      </template>
    </PageHeader>

    <ElAlert v-if="isRealMode && errorMessage" type="error" show-icon :closable="false" class="page-alert" :title="errorMessage" />
    <ElAlert v-if="isRealMode && unavailableActions.length" type="warning" show-icon :closable="false" class="page-alert">
      <template #title>升级写操作能力（由真实 API 返回）</template>
      <template #default><div v-for="item in unavailableActions" :key="item.label">{{ item.label }}：{{ item.reason }}</div></template>
    </ElAlert>

    <ElAlert type="info" :closable="false" show-icon class="page-alert">
      <template #title>没有“一键远程升级 Agent”</template>
      <template #default>{{ isRealMode ? '灰度数据来自真实 API；任何写操作仅在 actions 声明 enabled 时开放。' : '发布和暂停只改变 DEMO 灰度计划，不在节点执行安装。' }} Agent 由本机操作员校验签名后运行安装器；离线节点状态未知，不计入成功。</template>
    </ElAlert>

    <div class="metric-grid">
      <MetricCard label="中心当前版本" :value="isRealMode ? centerRelease?.current || '—' : 'v1.4.0'" :note="isRealMode ? `候选 ${centerRelease?.candidate || '—'} · ${centerRelease?.compatibility || '未返回兼容范围'}` : '候选 v1.5.0 · 支持双协议'" :icon="Monitor" />
      <MetricCard label="Agent 可观察节点" :value="isRealMode ? agentObservationText : '42 / 45'" :note="isRealMode ? (agentObservation.total ? `${agentObservation.offline} 个离线节点状态未知` : '真实 API 未返回 Agent 灰度观察数据') : '3 个离线节点状态未知'" :icon="Connection" tone="warning" />
      <MetricCard label="生产 Provider" :value="isRealMode ? providerRelease?.current || '—' : 'v1.0.0'" :note="isRealMode ? `候选 ${providerRelease?.candidate || '—'} · ${providerRelease?.status ? statusLabel(providerRelease.status) : '未返回状态'}` : '1.1 候选能力尚未完成验证'" :icon="InfoFilled" tone="info" />
      <MetricCard label="发行签名证据" :value="isRealMode ? '未返回' : '4 / 4'" :note="isRealMode ? '当前升级 API 未提供签名证据集合' : 'DEMO 签名、摘要和 SBOM 已登记'" :icon="Lock" :tone="isRealMode ? 'warning' : 'success'" />
    </div>

    <PanelCard flush>
      <ElTabs v-model="activeTab" class="page-tabs">
        <ElTabPane label="版本与兼容" name="versions" />
        <ElTabPane label="灰度批次" name="batches" />
        <ElTabPane label="签名证据" name="signatures" />
        <ElTabPane label="回滚边界" name="rollback" />
      </ElTabs>

      <template v-if="activeTab === 'versions'">
        <TableToolbar v-model:search="search" placeholder="搜索组件或版本" :refreshing="refreshing" @refresh="refreshList">
          <template #filters>
            <ElSelect v-model="kindFilter" aria-label="按组件类型筛选"><ElOption v-for="kind in ['全部组件', '中心', 'Agent', 'Provider', '协议', 'Schema', '格式']" :key="kind" :label="kind" :value="kind" /></ElSelect>
            <ElSelect v-model="statusFilter" aria-label="按发布状态筛选"><ElOption v-for="status in ['全部状态', ...new Set(versions.map(item => item.status))]" :key="status" :label="status" :value="status" /></ElSelect>
          </template>
        </TableToolbar>
        <ElTable v-loading="isRealMode && refreshing" :data="filteredVersions" row-key="id">
          <ElTableColumn label="组件" min-width="200"><template #default="{ row }"><button class="text-link cell-title" @click="openVersion(row)">{{ row.component }}</button><span class="cell-sub">{{ row.kind }}</span></template></ElTableColumn>
          <ElTableColumn label="当前 / 候选" min-width="160"><template #default="{ row }"><span class="cell-main code-text">{{ row.current }}</span><span class="cell-sub code-text">候选 {{ row.candidate }}</span></template></ElTableColumn>
          <ElTableColumn prop="compatibility" label="兼容范围" min-width="195" />
          <ElTableColumn label="证据" min-width="155"><template #default="{ row }"><StatusTag :status="row.signature" :type="signatureTone(row.signature)" /></template></ElTableColumn>
          <ElTableColumn label="状态" min-width="145"><template #default="{ row }"><StatusTag :status="row.status" :type="versionType(row.status)" /></template></ElTableColumn>
          <ElTableColumn label="操作" width="90" :fixed="isMobile ? false : 'right'"><template #default="{ row }"><ElButton text type="primary" @click="openVersion(row)">详情</ElButton></template></ElTableColumn>
          <template #empty><ElEmpty description="当前筛选下没有版本记录" /></template>
        </ElTable>

        <section class="matrix-section">
          <div class="subsection-header"><div><h2>核心兼容矩阵</h2><p>矩阵只表达已登记兼容关系，Provider 能力仍需独立证据。</p></div><StatusTag :status="isRealMode ? '真实兼容快照' : 'DEMO 矩阵'" type="info" /></div>
          <div class="matrix-wrap"><table class="matrix-table"><thead><tr><th>中心</th><th>Agent 1.3</th><th>Agent 1.4</th><th>Agent 1.5</th><th>Provider 1.0</th><th>Provider 1.1</th></tr></thead><tbody><tr v-for="row in compatibilityRows" :key="row.center"><th>{{ row.center }}</th><td v-for="value in [row.agent13, row.agent14, row.agent15, row.provider10, row.provider11]" :key="value"><StatusTag :status="value" :type="compatibilityType(value)" /></td></tr></tbody></table></div>
        </section>
      </template>

      <template v-else-if="activeTab === 'batches'">
        <div class="batch-heading"><div><h2>灰度计划与观察状态</h2><p>完成度只统计有回执的在线节点；离线状态单独列为未知。</p></div><ElButton type="primary" :icon="Upload" :disabled="isRealMode && !upgradeActions.create.enabled" :title="capabilityReason('create')" @click="createVisible = true">新建计划</ElButton></div>
        <ElTable v-loading="isRealMode && refreshing" :data="batches" row-key="id">
          <ElTableColumn label="批次 / 组件" min-width="235"><template #default="{ row }"><button class="text-link cell-title" @click="openBatch(row)">{{ row.name }}</button><span class="cell-sub">{{ row.id }} · {{ row.component }} {{ row.version }}</span></template></ElTableColumn>
          <ElTableColumn prop="targetGroup" label="灰度范围" min-width="175" />
          <ElTableColumn label="状态" width="105"><template #default="{ row }"><StatusTag :status="row.status" :type="batchType(row.status)" /></template></ElTableColumn>
          <ElTableColumn label="观察进度" min-width="230">
            <template #default="{ row }">
              <ElProgress :percentage="Math.round(((row.succeeded + row.failed) / Math.max(row.online, 1)) * 100)" :status="row.failed ? 'exception' : undefined" />
              <span class="cell-sub">在线 {{ row.online }}：成功 {{ row.succeeded }} / 失败 {{ row.failed }}；离线 {{ row.offline }}：状态未知</span>
            </template>
          </ElTableColumn>
          <ElTableColumn prop="window" label="维护窗口" min-width="190" />
          <ElTableColumn label="操作" :width="isRealMode ? 285 : 205" :fixed="isMobile ? false : 'right'">
            <template #default="{ row }">
              <ElButton text type="primary" @click="openBatch(row)">详情</ElButton>
              <ElButton v-if="row.status !== '灰度中'" text type="primary" :disabled="isRealMode && !upgradeActions.publish.enabled" :title="capabilityReason('publish')" @click="openAction(row, 'publish')">{{ row.status === '已暂停' ? '继续' : '发布' }}</ElButton>
              <ElButton v-if="row.status === '灰度中'" text type="warning" :disabled="isRealMode" :title="isRealMode ? '真实升级 API 未提供暂停操作' : ''" @click="openAction(row, 'pause')">暂停</ElButton>
              <ElButton v-if="isRealMode" text type="warning" :disabled="!upgradeActions.rollback.enabled" :title="capabilityReason('rollback')" @click="openAction(row, 'rollback')">回滚</ElButton>
            </template>
          </ElTableColumn>
        </ElTable>
      </template>

      <template v-else-if="activeTab === 'signatures'">
        <div v-if="!isRealMode" class="installer-callout">
          <div><h2>首版 Agent 本机受信安装器</h2><p>中心仅展示版本和证据。操作员在源服务器核对发行包后执行，不通过灰度按钮远程运行。</p><code>sudo ./backup-agent-setup --version 1.5.0 --verify-signature</code></div>
          <ElButton :icon="CopyDocument" @click="copyInstaller">复制 DEMO 命令</ElButton>
        </div>
        <ElAlert v-else type="info" :closable="false" show-icon class="rollback-alert" title="当前升级 API 未返回签名证据或本机安装命令；不会展示 DEMO 命令或伪造验签结果。" />
        <ElTable :data="signatures" row-key="id">
          <ElTableColumn label="发行物 / 版本" min-width="205"><template #default="{ row }"><span class="cell-title">{{ row.artifact }}</span><span class="cell-sub">{{ row.id }} · {{ row.version }}</span></template></ElTableColumn>
          <ElTableColumn label="摘要" min-width="170"><template #default="{ row }"><button class="text-link code-text" :title="isRealMode ? '点击复制发行物摘要' : '点击复制完整 DEMO 摘要标识'" @click="copyText(row.digest, '发行物摘要')">{{ row.digest }}</button></template></ElTableColumn>
          <ElTableColumn label="签名者 / Key ID" min-width="200"><template #default="{ row }"><span class="cell-main">{{ row.signer }}</span><span class="cell-sub code-text">{{ row.keyId }}</span></template></ElTableColumn>
          <ElTableColumn prop="sbom" label="SBOM" width="95" />
          <ElTableColumn label="状态 / 核验时间" min-width="175"><template #default="{ row }"><StatusTag :status="row.status" type="success" /><span class="cell-sub">{{ row.checkedAt }}{{ isRealMode ? '' : ' · DEMO' }}</span></template></ElTableColumn>
          <ElTableColumn label="操作" width="120" :fixed="isMobile ? false : 'right'"><template #default="{ row }"><ElButton text type="primary" :loading="verifyingSignature === row.id" :disabled="isRealMode" :title="isRealMode ? '真实升级 API 未提供重新验签接口' : ''" @click="verifySignature(row.id)">重新验签</ElButton></template></ElTableColumn>
          <template #empty><ElEmpty :description="isRealMode ? '当前升级 API 未返回签名证据' : '没有签名证据'" /></template>
        </ElTable>
      </template>

      <template v-else>
        <ElAlert type="warning" :closable="false" show-icon class="rollback-alert">
          <template #title>回滚应用不等于回滚破坏性 Schema</template>
          <template #default>只有 expand 阶段支持直接应用回滚；contract 后只能 roll-forward，或 PITR 恢复并建立新恢复纪元。Agent 本地状态同样需要兼容证据。</template>
        </ElAlert>
        <div class="rollback-heading"><h2>分组件回滚边界</h2><p>{{ isRealMode ? '以下为通用处理边界，不代替当前真实兼容证据；回滚按钮能力由 actions.rollback 决定。' : '任何回滚前先核查未知上传与外部副作用，不通过删除 local.db 或恢复旧库掩盖问题。' }}</p></div>
        <ElTable :data="visibleRollbackRows">
          <ElTableColumn prop="area" label="组件 / 阶段" min-width="190" />
          <ElTableColumn label="回滚边界" min-width="175"><template #default="{ row }"><StatusTag :status="row.boundary" :type="row.boundary.includes('禁止') ? 'danger' : row.boundary.includes('取决于') ? 'warning' : 'info'" /></template></ElTableColumn>
          <ElTableColumn prop="evidence" label="判定证据" min-width="260" />
          <ElTableColumn prop="action" label="允许的处理路径" min-width="300" />
        </ElTable>
        <div class="rollback-foot"><CircleCheck :size="18" /><div><strong>回滚后必须重新验证</strong><p>中心与节点对账、未知上传核查、真实备份、强核验和暂存恢复；不能只验证进程或页面重新启动。</p></div></div>
      </template>
    </PanelCard>

    <BaseDrawer v-model="versionDrawer" :title="selectedVersion?.component || '版本详情'" :subtitle="selectedVersion ? `${selectedVersion.current} → ${selectedVersion.candidate}` : ''" width="600px">
      <template v-if="selectedVersion">
        <StatusTag :status="selectedVersion.status" :type="versionType(selectedVersion.status)" />
        <p class="drawer-description">{{ selectedVersion.notes }}</p>
        <dl class="description-grid detail-section"><div class="description-item"><dt>兼容范围</dt><dd>{{ selectedVersion.compatibility }}</dd></div><div class="description-item"><dt>发行日期</dt><dd>{{ selectedVersion.releasedAt }}{{ isRealMode ? '' : ' · DEMO' }}</dd></div><div class="description-item"><dt>签名 / 证据</dt><dd>{{ selectedVersion.signature }}</dd></div><div class="description-item"><dt>组件类型</dt><dd>{{ selectedVersion.kind }}</dd></div></dl>
        <section class="detail-section"><h3>发布与兼容检查</h3><ul class="info-list"><li v-for="detail in selectedVersion.details" :key="detail" class="info-list__row"><span>{{ detail }}</span><CircleCheck :size="16" class="text-success" /></li></ul></section>
        <ElAlert v-if="selectedVersion.kind === 'Agent'" type="info" :closable="false" class="detail-section" title="首版本机安装器升级；中心只展示计划与回执，离线节点状态未知" />
        <ElAlert v-if="selectedVersion.kind === 'Provider'" type="warning" :closable="false" class="detail-section" title="签名通过不代表外部存储插件能力已验证；删除、续传和远端摘要仍以真实证据为准" />
      </template>
      <template #footer><ElButton @click="versionDrawer = false">关闭</ElButton><ElButton v-if="!isRealMode && selectedVersion?.kind === 'Agent'" :icon="CopyDocument" @click="copyInstaller">复制本机命令</ElButton></template>
    </BaseDrawer>

    <BaseDrawer v-model="batchDrawer" :title="selectedBatch?.name || '批次详情'" :subtitle="selectedBatch?.id" width="600px">
      <template v-if="selectedBatch">
        <StatusTag :status="selectedBatch.status" :type="batchType(selectedBatch.status)" />
        <dl class="description-grid detail-section">
          <div class="description-item"><dt>组件 / 版本</dt><dd>{{ selectedBatch.component }} {{ selectedBatch.version }}</dd></div>
          <div class="description-item"><dt>灰度范围</dt><dd>{{ selectedBatch.targetGroup }}</dd></div>
          <div class="description-item"><dt>维护窗口</dt><dd>{{ selectedBatch.window }}</dd></div>
          <div class="description-item"><dt>签名证据</dt><dd>{{ selectedBatch.signature }}</dd></div>
          <div class="description-item"><dt>在线观察</dt><dd>成功 {{ selectedBatch.succeeded }} / 失败 {{ selectedBatch.failed }} / 共 {{ selectedBatch.online }}</dd></div>
          <div class="description-item"><dt>离线节点</dt><dd><StatusTag :status="`${selectedBatch.offline} 个状态未知`" type="warning" /></dd></div>
        </dl>
        <ElAlert type="info" :closable="false" class="detail-section" :title="isRealMode ? '批次与节点回执来自真实快照；任何写操作仅在服务端声明 enabled 时开放，不执行远程安装' : '批次操作只改变 DEMO 发布状态，不执行远程安装；Agent 回执需等待节点主动补报'" />
      </template>
      <template #footer><ElButton @click="batchDrawer = false">关闭</ElButton><template v-if="selectedBatch"><ElButton v-if="selectedBatch.status !== '灰度中'" type="primary" :disabled="isRealMode && !upgradeActions.publish.enabled" :title="capabilityReason('publish')" @click="openAction(selectedBatch, 'publish')">{{ selectedBatch.status === '已暂停' ? '继续灰度计划' : '发布灰度计划' }}</ElButton><ElButton v-else type="warning" :disabled="isRealMode" :title="isRealMode ? '真实升级 API 未提供暂停操作' : ''" @click="openAction(selectedBatch, 'pause')">暂停灰度计划</ElButton><ElButton v-if="isRealMode" type="warning" :disabled="!upgradeActions.rollback.enabled" :title="capabilityReason('rollback')" @click="openAction(selectedBatch, 'rollback')">回滚灰度计划</ElButton></template></template>
    </BaseDrawer>

    <ElDialog v-model="createVisible" :title="isRealMode ? '新建真实发布计划' : '新建 DEMO 发布计划'" width="580px">
      <ElAlert :type="isRealMode && !upgradeActions.create.enabled ? 'warning' : 'info'" :closable="false" :title="isRealMode && !upgradeActions.create.enabled ? capabilityReason('create') : '只创建控制面计划，不触发节点远程升级'" class="dialog-alert" />
      <ElForm label-position="top">
        <ElFormItem label="计划名称" required><ElInput v-model="createForm.name" placeholder="例如：Agent 1.5 华南小批量验证" /></ElFormItem>
        <div class="form-grid"><ElFormItem label="组件"><ElSelect v-model="createForm.component"><ElOption label="备份 Agent" value="备份 Agent" /><ElOption label="控制中心" value="控制中心" /><ElOption label="外部存储插件" value="外部存储插件" /></ElSelect></ElFormItem><ElFormItem label="目标版本" required><ElInput v-model="createForm.version" /></ElFormItem></div>
        <ElFormItem label="灰度范围" required><ElInput v-model="createForm.targetGroup" /></ElFormItem>
        <div class="form-grid"><ElFormItem label="计划节点数"><ElInputNumber v-model="createForm.total" :min="1" :max="100" /></ElFormItem><ElFormItem label="维护窗口" required><ElInput v-model="createForm.window" /></ElFormItem></div>
      </ElForm>
      <template #footer><ElButton @click="createVisible = false">取消</ElButton><ElButton type="primary" :disabled="!canCreate || creating || (isRealMode && !upgradeActions.create.enabled)" :loading="creating" :title="isRealMode && !upgradeActions.create.enabled ? capabilityReason('create') : '填写完整计划信息后可创建'" @click="createBatch">创建待发布计划</ElButton></template>
    </ElDialog>

    <ElDialog v-model="actionVisible" :title="actionDialogTitle" width="520px">
      <template v-if="selectedBatch">
        <p class="confirm-copy">{{ selectedBatch.name }} · {{ selectedBatch.version }}</p>
        <dl class="description-grid confirm-details"><div class="description-item"><dt>灰度范围</dt><dd>{{ selectedBatch.targetGroup }}</dd></div><div class="description-item"><dt>在线 / 离线</dt><dd>{{ selectedBatch.online }} 在线 / {{ selectedBatch.offline }} 状态未知</dd></div></dl>
        <ElAlert :type="actionType === 'publish' ? 'info' : 'warning'" :closable="false" :title="actionDialogAlert" />
        <ElCheckbox v-model="actionAcknowledged" class="action-check">我已确认影响范围，并理解离线节点状态不能计为成功</ElCheckbox>
      </template>
      <template #footer><ElButton @click="actionVisible = false">取消</ElButton><ElButton :type="actionType === 'publish' ? 'primary' : 'warning'" :disabled="!canSubmitAction" :loading="actionLoading" :title="isRealMode && actionType === 'pause' ? '真实升级 API 未提供暂停操作' : isRealMode && actionType !== 'pause' ? capabilityReason(actionType) : '确认影响范围后可操作'" @click="applyBatchAction">{{ actionConfirmText }}</ElButton></template>
    </ElDialog>
  </div>
</template>

<style scoped>
.real-update-body { min-height: 180px; }
.real-version-flow { display: flex; align-items: center; gap: 20px; padding: 16px; background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 8px; }
.real-version-flow > div { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.real-version-flow > div > span { color: var(--muted); font-size: 12px; }
.real-version-flow strong { font-family: var(--font-mono); font-size: 18px; overflow-wrap: anywhere; }
.real-version-flow .status-tag { margin-left: auto; }
.real-version-arrow { color: var(--muted); font-size: 20px; }
.real-inline-alert { margin-top: 16px; }
.real-update-details { margin-top: 20px; }
.real-run-state { margin-top: 20px; padding: 16px; background: var(--surface-subtle); border-left: 3px solid var(--line-strong); border-radius: 6px; }
.real-run-state.is-active { border-left-color: var(--accent); }
.real-run-state__head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.real-run-state p { margin-top: 6px; color: var(--muted); font-size: 13px; text-wrap: pretty; }
.real-preserved { display: flex; align-items: center; gap: 6px; margin-top: 10px; color: var(--success); font-size: 13px; }
.real-update-action { display: flex; align-items: center; justify-content: space-between; gap: 20px; margin-top: 20px; padding-top: 20px; border-top: 1px solid var(--line); }
.real-update-action p { margin-top: 4px; color: var(--muted); font-size: 13px; text-wrap: pretty; }
.real-file-input { display: none; }
.real-plugin-note { margin-bottom: 16px; }
.real-file-selection { display: flex; align-items: center; justify-content: space-between; gap: 16px; margin-top: 16px; padding: 14px 16px; background: var(--accent-soft); border: 1px solid var(--line); border-radius: 8px; }
.real-file-selection > div:first-child { min-width: 0; }
.real-file-selection strong, .real-file-selection span { display: block; overflow-wrap: anywhere; }
.real-file-selection span { margin-top: 3px; color: var(--muted); font-size: 12px; }
.real-file-empty { padding: 16px; color: var(--muted); background: var(--surface-subtle); border: 1px dashed var(--line-strong); border-radius: 8px; font-size: 13px; }
.real-plugin-table { margin-top: 20px; }
@media (max-width: 767px) {
  .real-version-flow, .real-update-action, .real-file-selection { align-items: flex-start; flex-direction: column; }
  .real-version-flow .status-tag { margin-left: 0; }
  .real-version-arrow { display: none; }
  .real-update-action .el-button, .real-file-selection .el-button { min-height: 44px; }
}
.page-alert { margin-bottom: 20px; }
.page-tabs { padding: 0 20px; }
.page-tabs :deep(.el-tabs__header) { margin-bottom: 0; }
.page-tabs :deep(.el-tabs__nav-wrap::after) { display: none; }
.page-tabs :deep(.el-tabs__content) { display: none; }
.matrix-section { border-top: 1px solid var(--line); }
.subsection-header, .batch-heading, .rollback-heading { padding: 20px; }
.subsection-header { display: flex; align-items: center; justify-content: space-between; gap: 16px; }
.subsection-header h2, .batch-heading h2, .rollback-heading h2, .installer-callout h2 { margin: 0; font-size: 15px; }
.subsection-header p, .batch-heading p, .rollback-heading p, .installer-callout p { margin-top: 4px; color: var(--muted); font-size: 13px; }
.batch-heading { display: flex; align-items: center; justify-content: space-between; gap: 16px; }
.matrix-wrap { padding: 0 20px 20px; overflow-x: auto; }
.matrix-table { width: 100%; min-width: 780px; border-collapse: collapse; }
.matrix-table th, .matrix-table td { padding: 12px; text-align: left; border: 1px solid var(--line); }
.matrix-table thead th { background: var(--surface-subtle); color: var(--ink-secondary); font-size: 13px; }
.matrix-table tbody th { font-family: var(--font-mono); font-size: 13px; }
.installer-callout { display: flex; align-items: center; justify-content: space-between; gap: 20px; margin: 20px; padding: 20px; background: var(--accent-soft); border: 1px solid #c9cffb; border-radius: 8px; }
.installer-callout code { display: block; margin-top: 12px; color: var(--accent-hover); font-family: var(--font-mono); font-size: 13px; word-break: break-all; }
.rollback-alert { margin: 20px; }
.rollback-heading { padding-top: 0; }
.rollback-foot { display: flex; gap: 12px; margin: 20px; padding: 16px; color: var(--success); background: var(--success-soft); border-radius: 8px; }
.rollback-foot p { margin-top: 4px; color: var(--ink-secondary); }
.drawer-description { margin-top: 16px; color: var(--ink-secondary); line-height: 1.65; }
.dialog-alert { margin-bottom: 20px; }
.form-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
.form-grid :deep(.el-select), .form-grid :deep(.el-input-number) { width: 100%; }
.confirm-copy { margin-bottom: 16px; font-weight: 600; }
.confirm-details { margin-bottom: 20px; }
.action-check { margin-top: 20px; white-space: normal; }
.action-check :deep(.el-checkbox__label) { line-height: 1.6; }
@media (max-width: 767px) {
  .page-tabs { padding: 0 16px; overflow-x: auto; }
  .batch-heading, .installer-callout { align-items: flex-start; flex-direction: column; }
  .installer-callout, .rollback-alert { margin: 16px; }
  .form-grid { grid-template-columns: 1fr; }
}
</style>
