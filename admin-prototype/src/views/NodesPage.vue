<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useMediaQuery } from '../composables/useMediaQuery'
import { useRoute } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  CircleCheck,
  Connection,
  CopyDocument,
  Monitor,
  Plus,
  Refresh,
  Tools,
  Warning,
} from '@element-plus/icons-vue'
import PageHeader from '../components/PageHeader.vue'
import MetricCard from '../components/MetricCard.vue'
import PanelCard from '../components/PanelCard.vue'
import StatusTag from '../components/StatusTag.vue'
import TableToolbar from '../components/TableToolbar.vue'
import BaseDrawer from '../components/BaseDrawer.vue'
import { copyText, mockInfo, mockSuccess } from '../utils/prototype'
import { isRealMode } from '../config/runtime'
import { apiFetch } from '../services/api'
import { createRequestId } from '../utils/id'
import { appRootUrl } from '../utils/app-path.ts'
import {
  buildNodeInstallCommand,
  parseInstallationLogs,
  validateNodeInstallPaths,
  type InstallationLogItem,
} from '../utils/node-installer'

type Tone = 'success' | 'warning' | 'danger' | 'info' | 'neutral' | 'primary'
type NodeStatus = '在线' | '离线' | '配置滞后' | '降级' | '待审批' | '待接入' | '禁用待接收' | '已禁用' | '状态未知'
type DemoNode = {
  id: string
  name: string
  org: string
  host: string
  enabled: boolean
  status: NodeStatus
  agent: string
  protocol: string
  expected: string
  applied: string
  running: string
  lease: string
  spool: number | null
  storage: string
  lastSeen: string
  install: string
  approval?: 'pre' | 'manual'
  whitelist: string[]
  lastDiagnostic: string
  ownerUser?: string
}
type NodeApiItem = Omit<Partial<DemoNode>, 'status' | 'enabled'> & {
  id: string
  name: string
  enabled: boolean
  status: string
  sourceRoots?: string[]
  configVersion?: string
  appliedVersion?: string
  lastHeartbeat?: string
  ownerUser?: string
  ownerUserId?: string
}
type DiagnosticCheck = { check: string; status: string; evidence: string }
type DiagnosticResponse = { ranAt: string; checks: DiagnosticCheck[] }
type CreateNodeResponse = { node: NodeApiItem; enrollmentToken: string; expiresInSeconds: number }
type EnrollmentTokenResponse = { nodeId: string; enrollmentToken: string; expiresInSeconds: number }

const route = useRoute()
const search = ref('')
const orgFilter = ref('全部组织')
const statusFilter = ref('全部状态')
const refreshing = ref(false)
const initialLoading = ref(isRealMode)
const loadError = ref('')
const page = ref(1)
const pageSize = 5
const drawer = ref(false)
const selectedNode = ref<DemoNode | null>(null)
const isMobile = useMediaQuery('(max-width: 767px)')
const activeTab = ref('overview')
const diagnosticLoading = ref(false)
const diagnosticRanAt = ref('')
const diagnosticChecks = ref<DiagnosticCheck[]>([])
const diagnosticError = ref('')
const approvingNodeIds = ref<string[]>([])
const disablingNodeIds = ref<string[]>([])
const enrollmentLoading = ref(false)
const tokenLoading = ref(false)
const registrationChecking = ref(false)
const wizardError = ref('')
const editDialogOpen = ref(false)
const editSavingNode = ref(false)
const editNodeError = ref('')
const editNodeForm = reactive({ name: '', host: '' })
const deleteDialogOpen = ref(false)
const deleteTarget = ref<DemoNode | null>(null)
const deleteContents = ref(false)
const deleteUninstall = ref(true)
const deletingNode = ref(false)
const deleteError = ref('')
let nodesRequest = 0
let diagnosticRequest = 0

const demoNodes: DemoNode[] = [
  { id: 'demo-node-bj-01', name: 'DEMO-北京数据库节点-01', org: '演示-共享服务中心', host: '10.20.0.11（模拟）', enabled: true, status: '在线', agent: '1.4.2', protocol: '1.0', expected: 'v31', applied: 'v31', running: 'v30', lease: '61 小时', spool: 42, storage: '授权 5 小时后到期', lastSeen: '16:20:18', install: 'systemd', whitelist: ['/www/backup/database', '/data/finance-export'], lastDiagnostic: '16:02:11' },
  { id: 'demo-node-hz-02', name: 'DEMO-华东生产节点-02', org: '演示-华东事业部', host: '10.30.0.22（模拟）', enabled: true, status: '离线', agent: '1.4.1', protocol: '1.0', expected: 'v18', applied: 'v18', running: 'v17', lease: '19 小时', spool: 64, storage: '离线期间真实状态未知', lastSeen: '47 分钟前', install: 'systemd', whitelist: ['/www/backup'], lastDiagnostic: '15:28:44' },
  { id: 'demo-node-gz-01', name: 'DEMO-华南网站节点-01', org: '演示-华南事业部', host: '10.40.0.13（模拟）', enabled: true, status: '配置滞后', agent: '1.4.2', protocol: '1.0', expected: 'v23', applied: 'v21', running: 'v21', lease: '68 小时', spool: 71, storage: '授权状态未知 · 待 P0 验证', lastSeen: '16:19:52', install: 'Docker', whitelist: ['/srv/site-archives'], lastDiagnostic: '16:05:31' },
  { id: 'demo-node-wh-03', name: 'DEMO-华中归档节点-03', org: '演示-共享服务中心', host: '10.50.0.33（模拟）', enabled: true, status: '降级', agent: '1.3.9', protocol: '1.0', expected: 'v12', applied: 'v12', running: 'v11', lease: '42 小时', spool: 86, storage: '授权有效（DEMO）', lastSeen: '16:18:09', install: 'systemd', whitelist: ['/www/backup', '/data/archive'], lastDiagnostic: '15:40:18' },
  { id: 'demo-node-sh-04', name: 'DEMO-上海测试节点-04', org: '演示-华东事业部', host: '待注册上报', enabled: true, status: '待审批', agent: '1.4.2', protocol: '1.0', expected: '—', applied: '—', running: '—', lease: '未签发', spool: 0, storage: '未授权', lastSeen: '15:12:02', install: 'systemd', whitelist: ['/www/backup'], lastDiagnostic: '未运行' },
  { id: 'demo-node-cd-05', name: 'DEMO-成都待接入节点-05', org: '演示-华南事业部', host: '等待安装器注册', enabled: true, status: '待接入', agent: '—', protocol: '—', expected: '—', applied: '—', running: '—', lease: '未签发', spool: 0, storage: '未授权', lastSeen: '尚未注册', install: '未选择', whitelist: ['/www/backup'], lastDiagnostic: '未运行' },
  { id: 'demo-node-nj-06', name: 'DEMO-南京退役节点-06', org: '演示-华东事业部', host: '10.30.0.60（模拟）', enabled: false, status: '已禁用', agent: '1.3.8', protocol: '1.0', expected: 'v9', applied: 'v9', running: 'v9', lease: '已失效', spool: 18, storage: '软件授权已撤销', lastSeen: '昨天 22:10', install: 'systemd', whitelist: ['/www/backup'], lastDiagnostic: '昨天 21:58' },
  { id: 'demo-node-qh-07', name: 'DEMO-青岛文件节点-07', org: '演示-共享服务中心', host: '10.50.0.47（模拟）', enabled: true, status: '在线', agent: '1.4.2', protocol: '1.0', expected: 'v16', applied: 'v16', running: 'v16', lease: '70 小时', spool: 37, storage: '授权状态未知 · 待 P0 验证', lastSeen: '16:20:02', install: 'Docker', whitelist: ['/data/project-export'], lastDiagnostic: '16:11:40' },
]
const nodes = ref<DemoNode[]>(isRealMode ? [] : demoNodes)

const wizard = reactive({
  visible: false,
  step: 0,
  name: '',
  org: '演示-共享服务中心',
  host: '',
  approval: 'pre',
  allowRoot: '/www/backup',
  installDir: '/opt/l2-cloud-backup-agent',
  dataDir: '/var/lib/l2-cloud-backup-agent',
  token: '',
  createdNodeId: '',
  registered: false,
})

const orgOptions = computed(() => ['全部组织', ...Array.from(new Set(nodes.value.map((node) => node.org)))])
const wizardOrgOptions = computed(() => {
  const options = orgOptions.value.slice(1)
  return options.length ? options : isRealMode && wizard.org ? [wizard.org] : []
})
const demoStatusOptions: Array<'全部状态' | NodeStatus> = ['全部状态', '在线', '离线', '配置滞后', '降级', '待审批', '待接入', '禁用待接收', '已禁用']
const statusOptions = computed<Array<'全部状态' | NodeStatus>>(() => isRealMode ? [...demoStatusOptions, '状态未知'] : demoStatusOptions)
const filteredNodes = computed(() => nodes.value.filter((node) => {
  const keyword = search.value.trim().toLowerCase()
  const matchesSearch = !keyword || `${node.name} ${node.id} ${node.host}`.toLowerCase().includes(keyword)
  return matchesSearch && (orgFilter.value === '全部组织' || node.org === orgFilter.value) && (statusFilter.value === '全部状态' || node.status === statusFilter.value)
}))
const pagedNodes = computed(() => filteredNodes.value.slice((page.value - 1) * pageSize, page.value * pageSize))
const onlineCount = computed(() => nodes.value.filter((node) => node.status === '在线' || node.status === '配置滞后' || node.status === '降级').length)
const configLagCount = computed(() => nodes.value.filter((node) => node.expected !== node.applied).length)
const spoolRiskCount = computed(() => nodes.value.filter((node) => node.spool !== null && node.spool >= 85).length)
function shellQuote(value: string) {
  return `'${value.replaceAll("'", "'\\''")}'`
}
// 全局规则：添加节点只给一条完整命令，服务器地址、节点 ID、一次性令牌全部内嵌，
// 不得拆成令牌+命令两步，也不提供 Docker 形态。
const installCommand = computed(() => {
  if (!isRealMode) {
    return `curl -fsSL https://backup-center.demo.local/api/agent-installer/install.sh | sudo bash -s -- --server https://backup-center.demo.local --node-id demo-node --name ${shellQuote(wizard.name || 'DEMO-未命名节点')} --token DEMO-ENROLL`
  }
  return buildNodeInstallCommand(appRootUrl(window.location.origin), {
    nodeId: wizard.createdNodeId,
    name: wizard.name.trim(),
    allowRoot: wizard.allowRoot.trim(),
    installDir: wizard.installDir.trim(),
    dataDir: wizard.dataDir.trim(),
    token: wizard.token,
  })
})
const wizardPathErrors = computed(() => validateNodeInstallPaths({
  allowRoot: wizard.allowRoot,
  installDir: wizard.installDir,
  dataDir: wizard.dataDir,
}))
const installCommandElement = ref<HTMLTextAreaElement | null>(null)
const manualInstallCopy = ref(false)
const installationLogs = ref<InstallationLogItem[]>([])
const installationLogError = ref('')
const installationLogLoading = ref(false)
const installationLogElement = ref<HTMLElement | null>(null)
const installationRegistered = ref(false)
let installationLogTimer: number | undefined
let registrationCompletionTimer: number | undefined
let installationLogSequence = 0

const installationStatus = computed<{ status: string; type: 'success' | 'warning' | 'info' | 'neutral' }>(() => {
  if (installationRegistered.value) return { status: '注册已完成', type: 'success' }
  if (installationLogError.value) return { status: '日志重试中', type: 'warning' }
  if (installationLogLoading.value && !installationLogs.value.length) return { status: '正在读取日志', type: 'info' }
  if (installationLogs.value.length) return { status: '安装进行中', type: 'info' }
  return { status: '等待安装器运行', type: 'neutral' }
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
  if (!wizard.visible || wizard.step !== 1 || sequence !== installationLogSequence) return
  installationLogLoading.value = true
  try {
    const result = parseInstallationLogs(await apiFetch<unknown>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/installation-logs`))
    if (!wizard.visible || wizard.step !== 1 || sequence !== installationLogSequence) return
    installationLogs.value = result.items
    installationLogError.value = ''
    scrollInstallationLogs()
    if (result.registered) {
      installationRegistered.value = true
      wizard.registered = true
      clearInstallationLogTimer()
      wizard.token = ''
      wizard.step = 2
      ElMessage.success('安装服务已确认真实节点注册')
      void loadNodes()
      clearRegistrationCompletionTimer()
      registrationCompletionTimer = window.setTimeout(() => {
        if (sequence === installationLogSequence && installationRegistered.value) {
          wizard.visible = false
          ElMessage.success(`${wizard.name} 注册成功，安装向导已自动关闭`)
        }
      }, 1800)
      return
    }
  } catch (error) {
    if (sequence === installationLogSequence) {
      installationLogError.value = `${error instanceof Error ? error.message : '读取安装日志失败'}；每秒自动重试。`
    }
  } finally {
    if (sequence === installationLogSequence) {
      installationLogLoading.value = false
      if (wizard.visible && wizard.step === 1 && !installationRegistered.value) {
        scheduleInstallationLogPoll(nodeId, sequence)
      }
    }
  }
}
function startInstallationLogPolling() {
  if (!wizard.createdNodeId || !wizard.token) return
  stopInstallationLogPolling()
  installationLogError.value = ''
  installationRegistered.value = false
  void pollInstallationLogs(wizard.createdNodeId, installationLogSequence)
}
const wizardCreatedNode = computed(() => nodes.value.find((node) => node.id === wizard.createdNodeId))
const diagnosticItems = computed<DiagnosticCheck[]>(() => {
  const node = selectedNode.value
  if (!node) return []
  if (isRealMode) {
    return diagnosticChecks.value.filter((item) => !item.check.includes('外部存储插件能力'))
  }
  const unavailable = diagnosticUnavailable(node) || diagnosticRanAt.value === '未运行'
  return [
    { check: '中心 HTTPS / TLS', status: unavailable ? '未执行' : '通过', evidence: unavailable ? '节点当前不可诊断' : 'TLS 握手与证书主机名校验通过（DEMO）' },
    { check: '时钟偏差', status: unavailable ? '未执行' : '通过', evidence: unavailable ? '无新采样' : '+18 ms，阈值 120 秒（DEMO）' },
    { check: 'SQLite 可写', status: unavailable ? '未执行' : '通过', evidence: unavailable ? '无新采样' : 'WAL 与关键事务可写（DEMO）' },
    { check: 'spool 水位', status: node.spool === null ? '未知' : node.spool >= 85 ? '阻断' : unavailable ? '未执行' : '通过', evidence: node.spool === null ? '节点未上报 spool 水位' : `${node.spool}%${node.spool >= 85 ? '，已停止新任务' : '，停止阈值 85%'}` },
    { check: '源目录 ACL', status: unavailable ? '未执行' : node.status === '配置滞后' ? '拒绝' : '通过', evidence: node.status === '配置滞后' ? '新目录不在本机白名单' : unavailable ? '无新采样' : `${node.whitelist.length} 个本机授权根目录` },
    { check: '外部存储插件能力', status: '待验证', evidence: '授权刷新、上传、查询、回读和续传均未做真实接口验证' },
  ]
})

watch([search, orgFilter, statusFilter], () => { page.value = 1 })
watch(() => filteredNodes.value.length, (total) => {
  const lastPage = Math.max(1, Math.ceil(total / pageSize))
  if (page.value > lastPage) page.value = lastPage
})
watch(() => route.query.node, (id) => {
  if (!id) return
  const node = nodes.value.find((item) => item.id === id)
  if (node) openNode(node)
}, { immediate: true })
watch(() => wizard.visible, (visible) => {
  if (!visible) {
    wizard.token = ''
    wizardError.value = ''
  }
})

function diagnosticUnavailable(node: DemoNode) {
  return !node.enabled || ['离线', '待审批', '待接入', '已禁用', '禁用待接收', '状态未知'].includes(node.status)
}

function canDisableNode(node: DemoNode) {
  return node.enabled && !['待审批', '待接入', '已禁用', '禁用待接收'].includes(node.status)
}

function normalizeStatus(status: string, enabled: boolean): NodeStatus {
  if (status === '禁用待接收') return status
  if (!enabled) return '已禁用'
  if (status === '待注册') return '待接入'
  const known: NodeStatus[] = ['在线', '离线', '配置滞后', '降级', '待审批', '待接入', '已禁用', '状态未知']
  return known.includes(status as NodeStatus) ? status as NodeStatus : '状态未知'
}

function normalizeNode(item: NodeApiItem): DemoNode {
  return {
    id: item.id,
    name: item.name,
    org: item.org || '当前组织',
    host: item.host || '未上报',
    enabled: item.enabled,
    status: normalizeStatus(item.status, item.enabled),
    agent: item.agent || '—',
    protocol: item.protocol || '—',
    expected: item.expected || item.configVersion || '—',
    applied: item.applied || item.appliedVersion || '—',
    running: item.running || '—',
    lease: item.lease || (item.enabled ? '未上报' : '已失效'),
    spool: typeof item.spool === 'number' ? item.spool : null,
    storage: item.storage || '未上报',
    lastSeen: item.lastSeen || item.lastHeartbeat || '尚未收报',
    install: item.install || '未选择',
    approval: item.approval,
    whitelist: item.whitelist || item.sourceRoots || [],
    lastDiagnostic: item.lastDiagnostic || '未运行',
    ownerUser: item.ownerUser || (item.ownerUserId ? `用户 ${item.ownerUserId.slice(0, 8)}` : ''),
  }
}

function statusTone(status: NodeStatus): Tone {
  if (status === '在线') return 'success'
  if (status === '离线' || status === '已禁用' || status === '状态未知') return 'danger'
  if (status === '待审批' || status === '待接入') return 'info'
  if (status === '禁用待接收') return 'neutral'
  return 'warning'
}

async function loadNodes(showSuccess = false) {
  const request = ++nodesRequest
  refreshing.value = true
  loadError.value = ''
  try {
    const result = await apiFetch<{ items: NodeApiItem[] }>('/api/admin/v1/nodes')
    if (request !== nodesRequest) return
    nodes.value = Array.isArray(result.items) ? result.items.map(normalizeNode) : []
    if (!orgOptions.value.includes(orgFilter.value)) orgFilter.value = '全部组织'
    const selectedId = selectedNode.value?.id
    if (selectedId) {
      selectedNode.value = nodes.value.find((node) => node.id === selectedId) ?? null
      if (!selectedNode.value) drawer.value = false
    } else if (route.query.node) {
      const routeNode = nodes.value.find((node) => node.id === route.query.node)
      if (routeNode) openNode(routeNode)
    }
    if (wizard.createdNodeId) {
      const created = wizardCreatedNode.value
      wizard.registered = Boolean(created && created.lastSeen !== '尚未注册' && !['待接入', '待审批', '已禁用', '禁用待接收'].includes(created.status))
    }
    if (showSuccess) ElMessage.success('已刷新真实节点快照')
  } catch (error) {
    if (request !== nodesRequest) return
    loadError.value = error instanceof Error ? error.message : '真实节点快照加载失败'
    ElMessage.error(loadError.value)
  } finally {
    if (request === nodesRequest) {
      refreshing.value = false
      initialLoading.value = false
    }
  }
}

function refresh() {
  if (isRealMode) { void loadNodes(true); return }
  refreshing.value = true
  window.setTimeout(() => {
    refreshing.value = false
    mockSuccess('已刷新 DEMO 节点快照')
  }, 550)
}

function resetFilters() {
  search.value = ''
  orgFilter.value = '全部组织'
  statusFilter.value = '全部状态'
}

function openNode(node: DemoNode) {
  diagnosticRequest += 1
  diagnosticLoading.value = false
  diagnosticChecks.value = []
  diagnosticError.value = ''
  selectedNode.value = node
  diagnosticRanAt.value = node.lastDiagnostic
  activeTab.value = 'overview'
  drawer.value = true
}

async function approveNode(node: DemoNode) {
  try {
    await ElMessageBox.confirm(
      isRealMode ? `确认审批 ${node.name}？审批将提交至真实控制面，配置与存储授权以服务端处理结果为准。` : `确认审批 ${node.name}？审批后才会下发正式配置与存储授权。此操作只更新原型中的 DEMO 状态。`,
      '节点审批二次确认',
      { confirmButtonText: isRealMode ? '确认真实审批' : '确认审批', cancelButtonText: '取消', type: 'warning' },
    )
  } catch { return }
  if (isRealMode) {
    if (approvingNodeIds.value.includes(node.id)) return
    approvingNodeIds.value.push(node.id)
    try {
      await apiFetch(`/api/admin/v1/nodes/${encodeURIComponent(node.id)}/approve`, { method: 'POST' })
      ElMessage.success('真实节点审批已提交，状态以刷新后的快照为准')
      await loadNodes()
    } catch (error) {
      ElMessage.error(error instanceof Error ? error.message : '提交真实节点审批失败')
    } finally {
      approvingNodeIds.value = approvingNodeIds.value.filter((id) => id !== node.id)
    }
    return
  }
  node.status = '在线'
  node.agent = node.agent === '—' ? '1.4.2' : node.agent
  node.protocol = '1.0'
  node.expected = 'v1'
  node.applied = 'v1'
  node.running = 'v1'
  node.lease = '72 小时'
  node.lastSeen = '刚刚（DEMO）'
  mockSuccess('审批已提交，DEMO 节点状态已更新为已接入')
}

async function disableNode(node: DemoNode) {
  try {
    await ElMessageBox.confirm(
      `确认禁用 ${node.name}？禁用只停止新工作，不删除远端备份。离线节点可能直到租约或凭据失效后才完全收敛；Provider 吊销是独立动作。`,
      '禁用节点二次确认',
      { confirmButtonText: isRealMode ? '提交真实禁用' : '提交禁用指令', cancelButtonText: '取消', type: 'warning', confirmButtonClass: 'el-button--danger' },
    )
  } catch { return }
  if (isRealMode) {
    if (disablingNodeIds.value.includes(node.id)) return
    disablingNodeIds.value.push(node.id)
    try {
      await apiFetch(`/api/admin/v1/nodes/${encodeURIComponent(node.id)}/disable`, { method: 'POST' })
      ElMessage.success('真实禁用请求已提交；执行收敛状态以节点快照为准')
      await loadNodes()
    } catch (error) {
      ElMessage.error(error instanceof Error ? error.message : '提交真实节点禁用失败')
    } finally {
      disablingNodeIds.value = disablingNodeIds.value.filter((id) => id !== node.id)
    }
    return
  }
  node.status = '禁用待接收'
  mockSuccess('禁用指令已提交，等待节点接收；尚不表示已执行')
}

async function enableNode(node: DemoNode) {
  if (!isRealMode) {
    node.status = '待接入'
    node.enabled = true
    mockSuccess('已提交 DEMO 启用请求')
    return
  }
  try {
    await ElMessageBox.confirm(`启用 ${node.name} 只恢复中心接入资格，旧 Agent 凭据不会恢复；需重新轮换注册令牌。`, '启用节点', { confirmButtonText: '确认启用', cancelButtonText: '取消', type: 'warning' })
    await apiFetch(`/api/admin/v1/nodes/${encodeURIComponent(node.id)}/enable`, { method: 'POST' })
    ElMessage.success('真实节点已恢复为待接入，请重新轮换注册令牌')
    await loadNodes()
  } catch (error) {
    if (error === 'cancel' || error === 'close') return
    ElMessage.error(error instanceof Error ? error.message : '启用真实节点失败')
  }
}

function openAdminEdit(node: DemoNode) {
  selectedNode.value = node
  editNodeForm.name = node.name
  editNodeForm.host = node.host || ''
  editNodeError.value = ''
  editDialogOpen.value = true
}
async function saveAdminEdit() {
  const node = selectedNode.value
  if (!node || editSavingNode.value) return
  const name = editNodeForm.name.trim()
  if (!name) { editNodeError.value = '请填写节点名称'; return }
  if (/\u0000-\u001f\u007f/.test(name)) { editNodeError.value = '节点名称不能包含控制字符'; return }
  editSavingNode.value = true
  editNodeError.value = ''
  try {
    if (isRealMode) {
      await apiFetch(`/api/v1/nodes/${encodeURIComponent(node.id)}`, {
        method: 'PATCH',
        json: { name, host: editNodeForm.host.trim() },
      })
      editDialogOpen.value = false
      ElMessage.success('节点信息已保存')
      await loadNodes()
    } else {
      node.name = name
      node.host = editNodeForm.host.trim()
      editDialogOpen.value = false
      mockSuccess('DEMO 节点信息已更新')
    }
  } catch (error) {
    editNodeError.value = error instanceof Error ? error.message : '保存节点信息失败'
  } finally {
    editSavingNode.value = false
  }
}

function openDeleteNode(node: DemoNode) {
  deleteTarget.value = node
  deleteContents.value = false
  deleteUninstall.value = true
  deleteError.value = ''
  deleteDialogOpen.value = true
}

async function confirmDeleteNode() {
  const node = deleteTarget.value
  if (!node || deletingNode.value) return
  const contents = deleteContents.value
  deletingNode.value = true
  deleteError.value = ''
  try {
    if (isRealMode) {
      await apiFetch(`/api/v1/nodes/${encodeURIComponent(node.id)}`, {
        method: 'DELETE',
        headers: { 'Idempotency-Key': createRequestId() },
        json: { deleteContents: contents, uninstall: deleteUninstall.value },
      })
      deleteDialogOpen.value = false
      drawer.value = false
      selectedNode.value = null
      ElMessage.success(contents ? '节点及关联备份内容删除请求已受理' : '节点删除请求已受理，关联备份内容保留')
      await loadNodes()
    } else {
      nodes.value = nodes.value.filter((item) => item.id !== node.id)
      deleteDialogOpen.value = false
      drawer.value = false
      selectedNode.value = null
      mockSuccess('已删除 DEMO 节点')
    }
  } catch (error) {
    deleteError.value = error instanceof Error ? error.message : '删除节点失败'
    ElMessage.error(deleteError.value)
  } finally {
    deletingNode.value = false
  }
}

async function runDiagnostic(node: DemoNode) {
  if (diagnosticUnavailable(node)) {
    mockInfo('当前状态无法取得新诊断；展示的是固定 Schema 的历史或空结果，不会尝试远程 Shell。')
    return
  }
  selectedNode.value = node
  diagnosticRanAt.value = node.lastDiagnostic
  diagnosticError.value = ''
  activeTab.value = 'diagnostics'
  drawer.value = true
  if (isRealMode) {
    const request = ++diagnosticRequest
    diagnosticLoading.value = true
    diagnosticChecks.value = []
    try {
      const result = await apiFetch<DiagnosticResponse>(`/api/admin/v1/nodes/${encodeURIComponent(node.id)}/diagnostics`, { method: 'POST' })
      if (request !== diagnosticRequest || selectedNode.value?.id !== node.id) return
      diagnosticChecks.value = Array.isArray(result.checks) ? result.checks : []
      diagnosticRanAt.value = result.ranAt
      node.lastDiagnostic = result.ranAt
      ElMessage.success('真实诊断结果已返回，请按各项证据判断')
    } catch (error) {
      if (request !== diagnosticRequest) return
      diagnosticError.value = error instanceof Error ? error.message : '真实节点诊断失败'
      ElMessage.error(diagnosticError.value)
    } finally {
      if (request === diagnosticRequest) diagnosticLoading.value = false
    }
    return
  }
  diagnosticLoading.value = true
  window.setTimeout(() => {
    diagnosticLoading.value = false
    diagnosticRanAt.value = '刚刚（DEMO）'
    node.lastDiagnostic = diagnosticRanAt.value
    mockSuccess('固定 Schema 诊断已完成')
  }, 700)
}

function copyDiagnostic() {
  const node = selectedNode.value
  if (!node) return
  const report = {
    schemaVersion: 'node-diagnostics/v1',
    nodeId: node.id,
    collectedAt: diagnosticRanAt.value,
    demo: !isRealMode,
    checks: diagnosticItems.value,
  }
  copyText(JSON.stringify(report, null, 2), '脱敏诊断报告')
}

function openWizard() {
  stopInstallationLogPolling()
  Object.assign(wizard, {
    visible: true,
    step: 0,
    name: '',
    org: isRealMode ? (orgOptions.value[1] || '当前组织') : '演示-共享服务中心',
    host: '',
    approval: 'pre',
    allowRoot: '/www/backup',
    installDir: '/opt/l2-cloud-backup-agent',
    dataDir: '/var/lib/l2-cloud-backup-agent',
    token: '',
    createdNodeId: '',
    registered: false,
  })
  installationLogs.value = []
  installationLogError.value = ''
  installationRegistered.value = false
  manualInstallCopy.value = false
  wizardError.value = ''
}

function resumeWizard(node: DemoNode) {
  stopInstallationLogPolling()
  Object.assign(wizard, {
    visible: true,
    step: 2,
    name: node.name,
    org: node.org,
    host: node.host,
    approval: node.approval || 'pre',
    allowRoot: '/www/backup',
    installDir: '/opt/l2-cloud-backup-agent',
    dataDir: '/var/lib/l2-cloud-backup-agent',
    token: '',
    createdNodeId: node.id,
    registered: false,
  })
  wizardError.value = ''
}

async function createEnrollment() {
  if (!wizard.name.trim()) {
    mockInfo('请先填写节点名称，再生成安装命令。')
    return
  }
  wizard.token = ''
  wizardError.value = ''
  if (isRealMode) {
    if (enrollmentLoading.value) return
    const pathError = wizardPathErrors.value.allowRoot || wizardPathErrors.value.installDir || wizardPathErrors.value.dataDir
    if (pathError) {
      wizardError.value = pathError
      ElMessage.warning(pathError)
      return
    }
    enrollmentLoading.value = true
    try {
      const result = await apiFetch<CreateNodeResponse>('/api/v1/nodes', {
        method: 'POST',
        json: {
          name: wizard.name.trim(),
          host: wizard.host.trim(),
          sourceRoots: [wizard.allowRoot.trim()],
          approval: wizard.approval,
        },
      })
      if (!result.node?.id || !result.enrollmentToken) throw new Error('创建接口未返回节点或一次性注册令牌')
      wizard.createdNodeId = result.node.id
      const created = normalizeNode(result.node)
      nodes.value = [created, ...nodes.value.filter((node) => node.id !== created.id)]
      wizard.token = result.enrollmentToken
      installationLogs.value = []
      installationRegistered.value = false
      wizard.step = 1
      ElMessage.success('真实节点已创建，请复制完整安装命令')
      startInstallationLogPolling()
    } catch (error) {
      wizardError.value = error instanceof Error ? error.message : '创建真实节点失败'
      ElMessage.error(wizardError.value)
    } finally {
      enrollmentLoading.value = false
    }
    return
  }
  const suffix = Math.random().toString(36).slice(2, 8)
  wizard.token = `demo_enroll_${suffix}_${Date.now().toString(36)}`
  wizard.createdNodeId = `demo-node-custom-${suffix}`
  nodes.value.unshift({
    id: wizard.createdNodeId,
    name: wizard.name.trim(),
    org: wizard.org,
    host: wizard.host.trim() || '等待安装器注册',
    enabled: true,
    status: '待接入',
    agent: '—', protocol: '—', expected: '—', applied: '—', running: '—', lease: '未签发', spool: 0,
    storage: '未授权', lastSeen: '尚未注册', install: 'systemd', approval: wizard.approval as 'pre' | 'manual', whitelist: ['/www/backup'], lastDiagnostic: '未运行',
  })
  wizard.step = 1
  mockInfo('已预创建 DEMO 节点。一次性令牌仅在下一步显示，关闭此阶段将撤销本次预创建。')
}

async function reissueToken() {
  if (!wizard.createdNodeId) {
    mockInfo('缺少节点 ID，无法重新生成注册令牌。')
    return
  }
  wizard.token = ''
  wizardError.value = ''
  if (isRealMode) {
    if (tokenLoading.value) return
    tokenLoading.value = true
    try {
      const result = await apiFetch<EnrollmentTokenResponse>(`/api/v1/nodes/${encodeURIComponent(wizard.createdNodeId)}/enrollment-tokens`, { method: 'POST' })
      if (!result.enrollmentToken) throw new Error('轮换接口未返回一次性注册令牌')
      wizard.token = result.enrollmentToken
      wizard.step = 1
      installationRegistered.value = false
      ElMessage.success('注册令牌已轮换，安装命令已自动更新')
      startInstallationLogPolling()
    } catch (error) {
      wizardError.value = error instanceof Error ? error.message : '轮换真实注册令牌失败'
      ElMessage.error(wizardError.value)
    } finally {
      tokenLoading.value = false
    }
    return
  }
  wizard.token = `demo_enroll_${Math.random().toString(36).slice(2, 10)}_${Date.now().toString(36)}`
  mockInfo('旧 DEMO 令牌已撤销，新令牌仍只在当前步骤展示。')
}

async function checkRegistration() {
  if (!isRealMode || registrationChecking.value) return
  registrationChecking.value = true
  await loadNodes()
  wizardError.value = loadError.value
  if (!loadError.value) {
    if (wizard.registered) ElMessage.success('中心已返回真实注册后的节点状态')
    else mockInfo('仍等待真实 Agent 注册；请核对安装命令、令牌文件权限、TLS 与出站网络。')
  }
  registrationChecking.value = false
}

async function beginWaiting() {
  if (isRealMode) return
  wizard.token = ''
  const node = wizardCreatedNode.value
  if (node) node.install = 'systemd'
  wizard.step = 2
  mockInfo('正在模拟等待 Agent 主动注册；中心不会尝试连接节点入站端口。')
}

function simulateRegistered() {
  if (isRealMode) return
  const node = wizardCreatedNode.value
  if (!node) return
  wizard.registered = true
  node.status = wizard.approval === 'pre' ? '在线' : '待审批'
  node.agent = '1.4.2'
  node.protocol = '1.0'
  node.lastSeen = '刚刚（DEMO）'
  if (wizard.approval === 'pre') {
    node.expected = 'v1'; node.applied = 'v1'; node.running = 'v1'; node.lease = '72 小时'
    mockSuccess('注册已完成，DEMO 节点已接入')
  } else {
    mockSuccess('注册信息已提交，等待人工审批')
  }
}

function wizardClosed() {
  stopInstallationLogPolling()
  wizard.token = ''
  if (!isRealMode && wizard.createdNodeId && wizard.step <= 1 && !wizard.registered) {
    nodes.value = nodes.value.filter((node) => node.id !== wizard.createdNodeId)
    mockInfo('已取消预创建并撤销本次 DEMO 令牌。')
  }
}

onBeforeUnmount(stopInstallationLogPolling)

onMounted(() => { if (isRealMode) void loadNodes() })
</script>

<template>
  <div class="nodes-page" v-loading="initialLoading">
    <PageHeader title="节点管理" :description="isRealMode ? '管理真实接入、三版本配置、执行租约和暂存风险；中心不提供远程 Shell。' : '管理接入、三版本配置、执行租约和暂存风险。所有主机、地址与状态均为 DEMO；中心不提供远程 Shell。'">
      <template #badge><StatusTag :status="isRealMode ? 'REAL 真实数据' : 'DEMO 模拟数据'" type="info" /></template>
      <template #actions><ElButton type="primary" :icon="Plus" @click="openWizard">添加节点</ElButton></template>
    </PageHeader>

    <ElAlert v-if="isRealMode && loadError" class="nodes-load-error" :title="`真实节点加载失败：${loadError}`" type="error" :closable="false" show-icon>
      <ElButton size="small" @click="loadNodes()">重试</ElButton>
    </ElAlert>

    <div class="metric-grid">
      <MetricCard label="节点总数" :value="String(nodes.length)" :note="`${onlineCount} 台可通信，其余待接入或异常`" :icon="Monitor" tone="info" />
      <MetricCard label="配置待收敛" :value="String(configLagCount)" note="期望版本不等于节点已应用" :icon="Warning" :tone="configLagCount ? 'warning' : 'success'" />
      <MetricCard label="spool 高风险" :value="String(spoolRiskCount)" note="达到 85% 停止新任务" :icon="Warning" :tone="spoolRiskCount ? 'danger' : 'success'" />
      <MetricCard label="Provider 能力" value="P0" :note="isRealMode ? '真实外部存储诊断已禁用，能力待验证' : '外部存储插件真实能力待验证'" :icon="Connection" tone="warning" />
    </div>

    <PanelCard flush>
      <TableToolbar v-model:search="search" :placeholder="isRealMode ? '搜索真实节点、ID 或主机' : '搜索 DEMO 节点、ID 或主机'" :refreshing="refreshing" @refresh="refresh">
        <template #filters>
          <ElSelect v-model="orgFilter" aria-label="按组织筛选"><ElOption v-for="org in orgOptions" :key="org" :label="org" :value="org" /></ElSelect>
          <ElSelect v-model="statusFilter" aria-label="按节点状态筛选"><ElOption v-for="status in statusOptions" :key="status" :label="status" :value="status" /></ElSelect>
        </template>
        <template #actions><ElButton @click="resetFilters">重置筛选</ElButton></template>
      </TableToolbar>

      <ElTable :data="pagedNodes" class="nodes-table" :empty-text="isRealMode ? '没有匹配的真实节点，请调整筛选或添加节点' : '没有匹配的 DEMO 节点，请调整筛选'" @row-click="openNode">
        <ElTableColumn label="节点名称" min-width="180" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ row.name }}</span></template></ElTableColumn>
        <ElTableColumn label="归属用户" min-width="120" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ row.ownerUser || row.org }}</span></template></ElTableColumn>
        <ElTableColumn label="主机名称" min-width="150" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ row.host || '未上报' }}</span></template></ElTableColumn>
        <ElTableColumn label="连接状态" width="105"><template #default="{ row }"><StatusTag :status="row.status" :type="statusTone(row.status)" /></template></ElTableColumn>
        <ElTableColumn label="本机授权根目录" min-width="200" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ row.whitelist.join('、') || '尚未授权' }}</span></template></ElTableColumn>
        <ElTableColumn label="资源 / 内存" min-width="150"><template #default="{ row }"><span class="cell-main">CPU 未上报 · 内存未上报</span></template></ElTableColumn>
        <ElTableColumn label="最近中心收报" width="160"><template #default="{ row }"><span class="cell-main">{{ row.lastSeen }}</span></template></ElTableColumn>
        <ElTableColumn label="操作" width="290" :fixed="isMobile ? false : 'right'">
          <template #default="{ row }"><div class="table-actions">
            <ElButton text type="primary" @click.stop="openNode(row)">详情</ElButton>
            <ElButton text type="primary" @click.stop="openAdminEdit(row)">编辑</ElButton>
            <ElButton v-if="row.status === '待审批'" text type="primary" :loading="approvingNodeIds.includes(row.id)" @click.stop="approveNode(row)">审批</ElButton>
            <ElButton v-if="row.status === '待接入'" text type="primary" @click.stop="resumeWizard(row)">继续接入</ElButton>
            <ElButton v-else-if="!row.enabled" text type="primary" @click.stop="enableNode(row)">启用</ElButton>
            <ElButton text type="danger" :disabled="deletingNode" @click.stop="openDeleteNode(row)">删除</ElButton>
          </div></template>
        </ElTableColumn>
      </ElTable>
      <div class="pagination-bar">
        <span>共 {{ filteredNodes.length }} 个 {{ isRealMode ? '真实' : 'DEMO' }} 节点 · 点击行查看详情</span>
        <ElPagination v-model:current-page="page" background layout="prev, pager, next" :page-size="pageSize" :total="filteredNodes.length" :pager-count="5" />
      </div>
    </PanelCard>

    <BaseDrawer v-model="drawer" :title="selectedNode?.name || '节点详情'" :subtitle="selectedNode?.id" width="720px">
      <template v-if="selectedNode">
        <div class="node-detail__summary">
          <StatusTag :status="selectedNode.status" :type="statusTone(selectedNode.status)" />
          <span class="muted">{{ selectedNode.org }} · 最后心跳 {{ selectedNode.lastSeen }}</span>
        </div>
        <ElTabs v-model="activeTab">
          <ElTabPane label="概览" name="overview">
            <dl class="description-grid">
              <div class="description-item"><dt>主机摘要</dt><dd>{{ selectedNode.host }}</dd></div>
              <div class="description-item"><dt>安装形态</dt><dd>{{ selectedNode.install }}</dd></div>
              <div class="description-item"><dt>Agent / 协议</dt><dd class="code-text">{{ selectedNode.agent }} / {{ selectedNode.protocol }}</dd></div>
              <div class="description-item"><dt>存储授权</dt><dd>{{ selectedNode.storage }}</dd></div>
            </dl>
            <div class="detail-section">
              <h3>本机源目录白名单</h3>
              <div class="node-roots"><code v-for="root in selectedNode.whitelist" :key="root">{{ root }}</code></div>
              <ElEmpty v-if="!selectedNode.whitelist.length" description="节点尚未上报本机授权根" :image-size="56" />
              <p class="form-note">由源服务器管理员在本机维护；管理端只能选择子集，不能远程扩大为根目录。</p>
            </div>
            <div class="detail-section">
              <ElAlert title="外部存储插件的授权、刷新、上传、查询、回读和续传能力均待真实接口验证" type="warning" :closable="false" show-icon />
            </div>
          </ElTabPane>
          <ElTabPane label="配置与租约" name="config">
            <div class="stat-strip">
              <div class="stat-strip__item"><span>中心期望</span><strong class="code-text">{{ selectedNode.expected }}</strong></div>
              <div class="stat-strip__item"><span>节点已应用</span><strong class="code-text">{{ selectedNode.applied }}</strong></div>
              <div class="stat-strip__item"><span>运行实际使用</span><strong class="code-text">{{ selectedNode.running }}</strong></div>
            </div>
            <dl class="description-grid node-config-grid">
              <div class="description-item"><dt>执行租约</dt><dd>{{ selectedNode.lease }}</dd></div>
              <div class="description-item"><dt>最后中心收报</dt><dd>{{ selectedNode.lastSeen }}</dd></div>
              <div v-if="isRealMode" class="description-item"><dt>中心启用状态</dt><dd>{{ selectedNode.enabled ? '已启用' : '已禁用' }}</dd></div>
            </dl>
            <ElAlert v-if="selectedNode.expected !== selectedNode.applied" title="配置已保存但尚未被节点应用" :description="isRealMode ? '中心期望与节点已应用不一致；具体拒绝原因以节点事件和诊断证据为准，上一已知有效配置继续生效。' : 'DEMO 拒绝原因：新增来源不在本机白名单。上一已知有效配置继续生效，不能显示为配置立即成功。'" type="warning" :closable="false" show-icon />
            <ElAlert v-else-if="selectedNode.status === '离线'" title="离线期间运行结果未知" description="有效租约内的离线执行只有补报后才能确认，当前页面不将最后心跳伪装成实时成功。" type="info" :closable="false" show-icon />
          </ElTabPane>
          <ElTabPane :label="isRealMode ? '受控诊断' : '固定诊断'" name="diagnostics">
            <div class="node-diagnostic__head">
              <div><strong>node-diagnostics/v1</strong><p class="form-note">最近采样：{{ diagnosticRanAt || selectedNode.lastDiagnostic }} · 固定检查项，无脚本参数</p></div>
              <ElButton :icon="Tools" :loading="diagnosticLoading" :disabled="diagnosticUnavailable(selectedNode)" :title="diagnosticUnavailable(selectedNode) ? '当前状态无法取得新诊断' : '运行固定 Schema 诊断'" @click="runDiagnostic(selectedNode)">运行诊断</ElButton>
            </div>
            <ElAlert v-if="diagnosticError" class="node-diagnostic__error" :title="`真实诊断失败：${diagnosticError}`" type="error" :closable="false" show-icon />
            <ElAlert v-else-if="isRealMode && !diagnosticLoading && !diagnosticChecks.length" class="node-diagnostic__error" title="尚未取得本次真实诊断；空结果不会被填充为通过" type="info" :closable="false" show-icon />
            <ElTable :data="diagnosticItems" size="small" v-loading="diagnosticLoading" :empty-text="isRealMode ? '暂无真实诊断检查项' : '暂无 DEMO 诊断检查项'">
              <ElTableColumn prop="check" label="检查项" min-width="140" />
              <ElTableColumn label="结果" width="110"><template #default="{ row }"><StatusTag :status="row.status" :type="row.status === '通过' ? 'success' : row.status === '阻断' || row.status === '拒绝' ? 'danger' : row.status === '未执行' ? 'neutral' : 'warning'" /></template></ElTableColumn>
              <ElTableColumn prop="evidence" label="脱敏证据" min-width="250" />
            </ElTable>
            <ElButton class="node-copy-report" :icon="CopyDocument" @click="copyDiagnostic">复制固定 Schema 报告</ElButton>
          </ElTabPane>
          <ElTabPane label="接入审计" name="audit">
            <ul class="info-list">
              <li class="info-list__row"><span class="info-list__label">注册令牌</span><span class="info-list__value">一次性、哈希保存；明文不再展示</span></li>
              <li class="info-list__row"><span class="info-list__label">身份私钥</span><span class="info-list__value">仅保存在节点本机</span></li>
              <li class="info-list__row"><span class="info-list__label">选定协议</span><span class="info-list__value code-text">{{ selectedNode.protocol }}</span></li>
              <li class="info-list__row"><span class="info-list__label">{{ isRealMode ? '最近真实收报' : '最近 DEMO 审计' }}</span><span class="info-list__value">{{ selectedNode.lastSeen }}</span></li>
            </ul>
            <ElAlert title="本页不展示节点访问凭据、私钥、存储授权包或签名 URL" type="info" :closable="false" show-icon />
          </ElTabPane>
        </ElTabs>
      </template>
      <template #footer>
        <ElButton v-if="selectedNode?.status === '待审批'" type="primary" :loading="approvingNodeIds.includes(selectedNode.id)" @click="selectedNode && approveNode(selectedNode)">审批节点</ElButton>
        <ElButton v-if="selectedNode?.status === '待接入'" type="primary" @click="resumeWizard(selectedNode)">{{ isRealMode ? '继续真实接入' : '继续模拟接入' }}</ElButton>
        <ElButton :icon="Tools" :disabled="!selectedNode || diagnosticUnavailable(selectedNode)" :title="!selectedNode || diagnosticUnavailable(selectedNode) ? '当前状态无法取得新诊断' : '运行固定 Schema 诊断'" @click="selectedNode && runDiagnostic(selectedNode)">固定诊断</ElButton>
        <ElButton v-if="selectedNode && !selectedNode.enabled" type="primary" @click="enableNode(selectedNode)">启用节点</ElButton>
        <ElButton v-else-if="selectedNode && canDisableNode(selectedNode)" type="danger" plain :loading="disablingNodeIds.includes(selectedNode.id)" @click="disableNode(selectedNode)">禁用节点</ElButton>
        <ElButton v-else-if="selectedNode" disabled title="当前状态无需重复禁用，或节点尚未接入">禁用节点</ElButton>
        <ElButton v-if="selectedNode" type="danger" plain :loading="deletingNode" @click="openDeleteNode(selectedNode)">删除节点</ElButton>
      </template>
    </BaseDrawer>

    <ElDialog v-model="editDialogOpen" title="编辑节点" width="520px" :close-on-click-modal="false">
      <template v-if="selectedNode">
        <ElForm label-position="top" @submit.prevent="saveAdminEdit">
          <ElFormItem label="节点名称" required><ElInput v-model="editNodeForm.name" maxlength="80" :disabled="editSavingNode" /></ElFormItem>
          <ElFormItem label="主机备注"><ElInput v-model="editNodeForm.host" maxlength="200" :disabled="editSavingNode" placeholder="例如：杭州机房 · 生产服务器" /></ElFormItem>
        </ElForm>
        <ElAlert v-if="editNodeError" :title="editNodeError" type="error" :closable="false" show-icon />
      </template>
      <template #footer><ElButton :disabled="editSavingNode" @click="editDialogOpen = false">取消</ElButton><ElButton type="primary" :loading="editSavingNode" @click="saveAdminEdit">保存</ElButton></template>
    </ElDialog>

    <ElDialog v-model="deleteDialogOpen" title="删除节点" width="560px" append-to-body :close-on-click-modal="false" :close-on-press-escape="!deletingNode" :show-close="!deletingNode" class="admin-delete-dialog">
      <template v-if="deleteTarget">
        <dl class="description-grid delete-resource-summary">
          <div class="description-item"><dt>节点</dt><dd>{{ deleteTarget.name }}</dd></div>
          <div class="description-item"><dt>节点 ID</dt><dd class="code-text">{{ deleteTarget.id }}</dd></div>
        </dl>
        <ElForm label-position="top" class="delete-options">
          <ElFormItem><ElCheckbox v-model="deleteUninstall" :disabled="deletingNode">卸载该节点安装的备份 Agent（保留用户数据目录）</ElCheckbox></ElFormItem>
          <ElFormItem><ElCheckbox v-model="deleteContents" :disabled="deletingNode" data-testid="admin-node-delete-contents">同时删除节点关联的云端备份文件</ElCheckbox></ElFormItem>
        </ElForm>
        <ElAlert v-if="deleteContents" title="关联备份内容将被永久删除，且无法恢复。" type="error" :closable="false" show-icon class="delete-warning" />
        <ElAlert v-if="deleteError" :title="deleteError" type="error" :closable="false" show-icon class="delete-warning" />
      </template>
      <template #footer>
        <ElButton :disabled="deletingNode" @click="deleteDialogOpen = false">取消</ElButton>
        <ElButton type="danger" :loading="deletingNode" @click="confirmDeleteNode">{{ deleteContents ? '确认删除节点及内容' : '确认删除节点' }}</ElButton>
      </template>
    </ElDialog>

    <ElDialog v-model="wizard.visible" :title="isRealMode ? '添加真实节点' : '添加 DEMO 节点'" width="780px" :close-on-click-modal="false" @closed="wizardClosed" class="node-wizard-dialog">
      <ElSteps :active="wizard.step" align-center class="wizard-steps" finish-status="success">
        <ElStep title="填写节点信息" description="名称与安装目录" />
        <ElStep title="执行安装命令" description="一条命令完成接入" />
        <ElStep title="完成" :description="isRealMode ? '真实 Agent 主动注册' : '模拟 Agent 主动注册'" />
      </ElSteps>
      <ElAlert v-if="wizardError" class="wizard-error" :title="wizardError" type="error" :closable="false" show-icon />

      <div v-if="wizard.step === 0" class="wizard-panel">
        <ElAlert :title="isRealMode ? '创建会提交至真实控制面；注册与审批结果以节点快照为准' : '默认预审批最简接入；人工审批模式下，注册后仍需在节点列表二次确认'" type="info" :closable="false" show-icon />
        <ElForm label-position="top" class="wizard-form">
          <div class="wizard-form__two">
            <ElFormItem label="节点名称" required><ElInput v-model="wizard.name" :placeholder="isRealMode ? '例如：杭州生产节点-08' : '例如：DEMO-杭州生产节点-08'" maxlength="50" show-word-limit /></ElFormItem>
            <ElFormItem label="所属组织" required><ElSelect v-model="wizard.org" style="width: 100%" :disabled="isRealMode" :title="isRealMode ? '真实创建 API 使用当前登录组织' : undefined"><ElOption v-for="org in wizardOrgOptions" :key="org" :label="org" :value="org" /></ElSelect></ElFormItem>
          </div>
          <ElFormItem label="预期主机标识（可选）"><ElInput v-model="wizard.host" :placeholder="isRealMode ? '填写预期主机标识，不连接主机验证' : '仅填写 DEMO 标识，不校验真实主机'" /></ElFormItem>
          <ElFormItem label="审批方式">
            <ElRadioGroup v-model="wizard.approval">
              <ElRadio value="pre">预审批：创建动作即审批，注册后接入</ElRadio>
              <ElRadio value="manual">人工审批：注册后等待管理员确认</ElRadio>
            </ElRadioGroup>
          </ElFormItem>
          <template v-if="isRealMode">
            <ElFormItem label="允许备份的源目录" required :error="wizardPathErrors.allowRoot">
              <ElInput v-model="wizard.allowRoot" placeholder="/www/backup" />
            </ElFormItem>
            <div class="wizard-form__two">
              <ElFormItem label="程序安装目录" required :error="wizardPathErrors.installDir">
                <ElInput v-model="wizard.installDir" placeholder="/opt/l2-cloud-backup-agent" />
              </ElFormItem>
              <ElFormItem label="数据目录" required :error="wizardPathErrors.dataDir">
                <ElInput v-model="wizard.dataDir" placeholder="/var/lib/l2-cloud-backup-agent" />
              </ElFormItem>
            </div>
            <p class="form-note">三个目录均须为不含 .、..、控制字符或反斜杠的 POSIX 绝对路径；节点创建后配置锁定。</p>
          </template>
        </ElForm>
      </div>

      <div v-else-if="wizard.step === 1" class="wizard-panel">
        <template v-if="isRealMode">
          <ElAlert title="在源服务器执行下面这一条完整命令。命令包含一次性注册令牌，请勿分享或粘贴到公共日志。" type="warning" :closable="false" show-icon />
          <h3 class="install-heading">安装命令</h3>
          <div class="command-box" data-testid="admin-node-install-command"><code>{{ installCommand }}</code></div>
          <div class="install-copy-actions">
            <ElButton class="copy-install-command" type="primary" :icon="CopyDocument" @click="copyInstallCommand">一键复制完整命令</ElButton>
            <ElButton text @click="manualInstallCopy = true; void nextTick(selectInstallCommand)">手动选择命令</ElButton>
            <ElButton text type="primary" :loading="tokenLoading" @click="reissueToken">撤销并重新生成</ElButton>
          </div>
          <div v-if="manualInstallCopy" class="manual-install-copy"><textarea ref="installCommandElement" :value="installCommand" readonly aria-label="手动复制完整安装命令" @focus="selectInstallCommand" @click="selectInstallCommand" /><p>命令已全选，请按 Ctrl+C（macOS 使用 Command+C）复制。</p></div>
          <section class="installation-log" aria-labelledby="admin-installation-log-title">
            <div class="installation-log__header">
              <div><h3 id="admin-installation-log-title">实时安装日志</h3><p>每秒自动刷新 · 节点 {{ wizard.createdNodeId }}</p></div>
              <StatusTag :status="installationStatus.status" :type="installationStatus.type" data-testid="admin-installation-status" />
            </div>
            <ElAlert v-if="installationLogError" :title="installationLogError" type="warning" :closable="false" show-icon class="installation-log__error" />
            <div ref="installationLogElement" class="installation-log__body" role="log" aria-live="polite" aria-label="实时安装日志" data-testid="admin-installation-logs">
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
          <div class="token-box"><code>{{ wizard.token }}</code><ElButton :icon="CopyDocument" @click="copyText(wizard.token, '一次性 DEMO 令牌')">复制令牌</ElButton></div>
          <h3 class="install-heading">安装命令</h3>
          <div class="command-box"><code>{{ installCommand }}</code><ElButton text :icon="CopyDocument" aria-label="复制安装命令" @click="copyText(installCommand, '安装命令')" /></div>
          <p class="install-copy">DEMO 地址与令牌仅用于展示，不会连接真实服务器。</p>
        </template>
      </div>

      <div v-else class="wizard-panel">
        <div v-if="!wizard.registered" class="wizard-result">
          <div class="wizard-result__icon wizard-result__icon--waiting"><ElIcon :size="28" :class="{ 'is-loading': !isRealMode || registrationChecking }"><Refresh /></ElIcon></div>
          <h3>{{ isRealMode ? '等待真实 Agent 主动注册' : '正在等待 DEMO Agent 主动注册' }}</h3>
          <p>节点 {{ wizardCreatedNode?.name }} 保持“待接入”。中心不会连接源服务器入站端口，也不会把等待状态显示为成功。</p>
          <ElButton v-if="isRealMode" type="primary" :icon="Refresh" :loading="registrationChecking" @click="checkRegistration">刷新真实注册状态</ElButton>
          <ElButton v-else type="primary" :icon="CircleCheck" @click="simulateRegistered">模拟收到注册</ElButton>
          <ElButton v-if="isRealMode" :loading="tokenLoading" @click="reissueToken">重新生成安装命令</ElButton>
          <ElButton @click="mockInfo(isRealMode ? '仍等待注册：请核对安装命令是否完整执行、服务是否运行、TLS 与出站网络；可刷新节点快照。' : '仍等待注册：请核对 DEMO 安装命令、TLS 与出站网络。')">仍无法接入</ElButton>
        </div>
        <div v-else class="wizard-result">
          <div class="wizard-result__icon"><ElIcon :size="28"><CircleCheck /></ElIcon></div>
          <h3>{{ isRealMode ? (wizard.registered ? '真实节点已返回注册心跳' : '中心已返回节点状态，尚未证明 Agent 注册') : (wizard.approval === 'pre' ? 'DEMO 节点已接入' : '注册信息已提交，等待人工审批') }}</h3>
          <p>{{ isRealMode ? '当前结果来自真实节点快照；配置、授权和运行状态仍需分别核查。' : (wizard.approval === 'pre' ? '已模拟节点身份、协议 1.0 与初始配置。接下来可在详情中查看三版本和诊断。' : '当前不会下发正式配置和存储授权。关闭向导后，在节点列表执行审批二次确认。') }}</p>
          <StatusTag :status="isRealMode ? (wizardCreatedNode?.status || '状态未知') : (wizard.approval === 'pre' ? '已接入' : '待审批')" :type="isRealMode ? statusTone(wizardCreatedNode?.status || '状态未知') : (wizard.approval === 'pre' ? 'success' : 'info')" />
        </div>
      </div>

      <template #footer>
        <template v-if="wizard.step === 0"><ElButton @click="wizard.visible = false">取消</ElButton><ElButton type="primary" :loading="enrollmentLoading" @click="createEnrollment">{{ isRealMode ? '创建并生成安装命令' : '预创建并生成一次性令牌' }}</ElButton></template>
        <template v-else-if="wizard.step === 1"><ElButton @click="wizard.visible = false">{{ isRealMode ? '关闭' : '取消并撤销' }}</ElButton><ElButton v-if="!isRealMode" type="primary" @click="beginWaiting">我已执行安装，开始模拟等待</ElButton></template>
        <template v-else-if="!wizard.registered"><ElButton @click="wizard.visible = false">稍后处理</ElButton></template>
        <ElButton v-else type="primary" @click="wizard.visible = false">完成</ElButton>
      </template>
    </ElDialog>
  </div>
</template>

<style scoped>
.nodes-load-error, .wizard-error, .node-diagnostic__error { margin-bottom: 16px; }
.nodes-table :deep(.el-table__row) { cursor: pointer; }
.node-detail__summary { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 16px; }
.node-roots { display: flex; flex-direction: column; gap: 8px; }
.node-roots code { padding: 10px 12px; color: var(--ink-secondary); background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 6px; font-family: var(--font-mono); font-size: 12px; word-break: break-all; }
.node-config-grid { margin: 20px 0; }
.node-diagnostic__head { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; margin-bottom: 16px; }
.node-copy-report { margin-top: 16px; }
.wizard-form { margin-top: 20px; }
.wizard-form__two { display: grid; grid-template-columns: 1.2fr 1fr; gap: 16px; }
.wizard-token__label { display: flex; align-items: center; gap: 8px; margin: 20px 0 8px; color: var(--ink-secondary); font-weight: 500; }
.wizard-token__label svg { width: 16px; height: 16px; }
.wizard-reissue { margin-top: 4px; padding-left: 0; }
.wizard-subtitle { margin: 20px 0 8px; font-size: 13px; font-weight: 600; }
.wizard-result__icon--waiting { color: var(--accent); background: var(--accent-soft); }
.install-heading { margin: 22px 0 10px; font-size: 14px; }
.install-copy-actions { display: flex; align-items: center; gap: 12px; margin-top: 12px; }
.copy-install-command { flex: 1; min-height: 40px; margin: 0; font-weight: 600; }
.manual-install-copy { margin-top: 12px; }
.manual-install-copy textarea { width: 100%; min-height: 120px; padding: 12px; color: var(--ink); background: var(--surface-subtle); border: 1px solid var(--line-strong); border-radius: 6px; font: 12px/1.6 var(--font-mono); resize: vertical; }
.manual-install-copy textarea:focus { outline: 2px solid var(--accent); outline-offset: 2px; }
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
.delete-resource-summary { margin: 0 0 18px; }
.delete-options { display: grid; gap: 12px; }
.delete-options :deep(.el-radio) { height: auto; min-height: 32px; white-space: normal; }
.delete-warning { margin-top: 16px; }
@media (max-width: 767px) {
  .node-detail__summary, .node-diagnostic__head { align-items: flex-start; flex-direction: column; }
  .wizard-form__two { grid-template-columns: 1fr; gap: 0; }
  .command-box { flex-direction: column; }
}
</style>
