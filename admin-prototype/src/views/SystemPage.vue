<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { useMediaQuery } from '../composables/useMediaQuery'
import {
  Bell,
  CircleCheck,
  Document,
  Download,
  Files,
  Monitor,
  Refresh,
  Warning,
} from '@element-plus/icons-vue'
import PageHeader from '../components/PageHeader.vue'
import PanelCard from '../components/PanelCard.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusTag from '../components/StatusTag.vue'
import BaseDrawer from '../components/BaseDrawer.vue'
import TrendChart from '../components/TrendChart.vue'
import { downloadCsv, mockSuccess } from '../utils/prototype'
import { isRealMode } from '../config/runtime'
import { formatDateTime } from '../utils/format'
import { apiFetch } from '../services/api'
import { statusLabel } from '../utils/status-label'

type HealthStatus = '健康' | '降级' | '未启用'

interface ServiceHealth {
  id: string
  name: string
  category: string
  status: HealthStatus
  version: string
  primaryMetric: string
  secondaryMetric: string
  checkedAt: string
  description: string
  dependencies: string[]
  events: string[]
}

interface AlertItem {
  id: string
  level: '严重' | '警告' | '提示'
  title: string
  resource: string
  time: string
  status: string
  description: string
}

interface BackupEvidence {
  id: string
  type: string
  completedAt: string
  duration: string
  size: string
  copyLocation: string
  integrity: string
  state: string
  restoreReport: string | null
  restoreTime: string | null
  notes: string
}

interface DeadLetter {
  id: string
  type: string
  reason: string
  attempts: number
  sideEffect: string
  status: string
}

interface QueueStatus {
  name: string
  pending: number
  oldest: string
  status: string
}

interface SystemMetrics {
  dbSize: string | number
  commandsPending: number
  eventsPending: number
  activeSessions: number
}

interface SystemResponse {
  components: ServiceHealth[]
  jobs: DeadLetter[]
  backupStatus: BackupEvidence | null
  queues: QueueStatus[]
  metrics: SystemMetrics
}

const services = ref<ServiceHealth[]>(isRealMode ? [] : [
  { id: 'api', name: 'API', category: '控制面', status: '健康', version: 'DEMO v1.4.0', primaryMetric: 'P95 186 ms', secondaryMetric: '4 副本 · 错误率 0.12%', checkedAt: '16:30:20', description: '用户与 Agent API 的就绪状态；外部 Provider 调用不计入本地 API 延迟。', dependencies: ['PostgreSQL 可读写', '配置签名密钥可用', '会话存储可访问'], events: ['16:28  readiness 通过', '16:15  P95 低于 300 ms 演示预算'] },
  { id: 'worker', name: 'Worker', category: '后台执行', status: '健康', version: 'DEMO v1.4.0', primaryMetric: '2 / 2 活跃', secondaryMetric: '心跳 8 秒前 · 租约正常', checkedAt: '16:30:18', description: '持久 Jobs 的消费者；Worker 租约过期不代表外部副作用未发生。', dependencies: ['PostgreSQL Jobs 可领取', '通知通道有界重试'], events: ['16:29  完成保留预览 DEMO-JOB-812', '16:10  通知重试恢复'] },
  { id: 'postgres', name: 'PostgreSQL', category: '权威元数据', status: '健康', version: 'DEMO 16.4', primaryMetric: '18 / 80 连接', secondaryMetric: '复制延迟 0 s · 磁盘 41%', checkedAt: '16:30:20', description: '业务元数据、命令、事件和 Jobs 的权威存储；仅展示健康，不开放 SQL 控制台。', dependencies: ['数据卷可写', 'WAL 归档路径可用', '连接池总量低于预算'], events: ['16:30  只读/写入探针通过', '16:00  最近逻辑备份已完成'] },
  { id: 'redis', name: 'Redis', category: '可选加速', status: '未启用', version: 'DEMO 未部署', primaryMetric: 'DB 轮询模式', secondaryMetric: '正式命令不依赖 Redis', checkedAt: '16:30:20', description: '可选的缓存与共享唤醒组件。未启用不会导致正式命令或最终结果丢失。', dependencies: ['无强制依赖'], events: ['当前使用 PostgreSQL 持久命令轮询'] },
  { id: 'jobs', name: 'Jobs', category: '持久任务', status: '降级', version: 'DEMO 队列', primaryMetric: '23 待执行', secondaryMetric: '2 条死信 · 最老等待 4 分钟', checkedAt: '16:30:16', description: '中心后台任务队列。死信需确认外部副作用后重试，不能盲目重复执行。', dependencies: ['Worker 可领取', '任务租约与幂等键正常'], events: ['16:26  DEMO-JOB-778 通知渠道超时', '16:24  DEMO-JOB-776 外部副作用未知'] },
  { id: 'outbox', name: 'Outbox', category: '结果补报', status: '降级', version: 'DEMO 事件通道', primaryMetric: '126 待确认', secondaryMetric: '最老终态 12 分钟 · 3 节点', checkedAt: '16:30:12', description: '等待中心确认的事件汇总。最老终态超过演示告警阈值，需要优先处理补报。', dependencies: ['Agent 出站连接恢复', '中心事件幂等入库'], events: ['16:29  节点 DEMO-NODE-07 正在补报', '16:18  最老终态超过 10 分钟'] },
])

const deadLetters = ref<DeadLetter[]>(isRealMode ? [] : [
  { id: 'DEMO-JOB-778', type: 'Webhook 通知', reason: '目的端连续 5 次超时', attempts: 5, sideEffect: '未收到供应商回执，可能已投递', status: '死信' },
  { id: 'DEMO-JOB-776', type: '存储能力探测', reason: '测试目录写入后响应丢失', attempts: 4, sideEffect: '测试对象可能存在，禁止盲目重复写入', status: '死信' },
])
const alerts = ref<AlertItem[]>(isRealMode ? [] : [
  { id: 'DEMO-ALERT-301', level: '严重', title: 'Outbox 最老终态超过 10 分钟', resource: 'Outbox / DEMO-NODE-07', time: '2026-11-16 16:18', status: '待处理', description: '节点可能离线或中心确认延迟；终态尚未同步，不能按时间伪造成成功。' },
  { id: 'DEMO-ALERT-302', level: '警告', title: 'Jobs 存在 2 条死信', resource: '中心 Worker', time: '2026-11-16 16:24', status: '待处理', description: '外部副作用状态不完全确定，重试前需操作员确认。' },
  { id: 'DEMO-ALERT-303', level: '警告', title: '最新中心备份没有恢复演练证据', resource: 'DEMO-BACKUP-1116', time: '2026-11-16 16:02', status: '待处理', description: '备份文件完成和完整性通过不等于可恢复；需要实际下载、解密与恢复样本。' },
  { id: 'DEMO-ALERT-288', level: '提示', title: 'API P95 曾超过演示预算', resource: 'API / 用户请求池', time: '2026-11-16 14:40', status: '已恢复', description: '持续 3 分钟后恢复，恢复通知已发送。' },
])
const backups = ref<BackupEvidence[]>(isRealMode ? [] : [
  { id: 'DEMO-BACKUP-1116', type: 'PostgreSQL 逻辑备份', completedAt: '2026-11-16 16:00', duration: '4 分 18 秒', size: '2.8 GiB', copyLocation: 'DEMO-独立对象存储 / 密钥副本分离', integrity: 'SHA-256 通过', state: '备份完成 / 恢复未验证', restoreReport: null, restoreTime: null, notes: '最近一次备份没有实际下载、解密与恢复样本证据，因此不能显示可恢复。' },
  { id: 'DEMO-BACKUP-1115', type: 'PostgreSQL 逻辑备份', completedAt: '2026-11-15 16:00', duration: '4 分 02 秒', size: '2.7 GiB', copyLocation: 'DEMO-独立对象存储 / 密钥副本分离', integrity: 'SHA-256 通过', state: '备份完成 / 恢复未验证', restoreReport: null, restoreTime: null, notes: '仅完成备份和摘要检查。' },
  { id: 'DEMO-BACKUP-1015', type: '月度恢复演练样本', completedAt: '2026-10-15 10:00', duration: '下载与恢复 37 分钟', size: '2.4 GiB', copyLocation: 'DEMO-离线介质 / 独立故障域', integrity: '摘要与密钥检查通过', state: '指定样本恢复演练通过', restoreReport: 'DEMO-RESTORE-REPORT-1015', restoreTime: '2026-10-15 10:37', notes: '只证明当次 DEMO 数据库与网站样本恢复，不证明当前最新备份或全部业务可恢复。' },
])

const isMobile = useMediaQuery('(max-width: 767px)')
const activeTab = ref('health')
const healthFilter = ref('全部状态')
const refreshing = ref(false)
const selectedService = ref<ServiceHealth | null>(null)
const serviceDrawer = ref(false)
const checkingService = ref('')
const selectedAlert = ref<AlertItem | null>(null)
const alertDrawer = ref(false)
const retryVisible = ref(false)
const retryAcknowledged = ref(false)
const retrying = ref(false)
const metricRange = ref('24小时')
const selectedBackup = ref<BackupEvidence | null>(null)
const backupDrawer = ref(false)
const runbookVisible = ref(false)
const queues = ref<QueueStatus[]>([])
const systemMetrics = ref<SystemMetrics | null>(null)
const errorMessage = ref('')
const readOnlyReason = '真实系统 API 仅提供只读快照，未提供该写操作。'
let requestSequence = 0

const healthyCount = computed(() => services.value.filter(item => item.status === '健康').length)
const activeAlertCount = computed(() => alerts.value.filter(item => item.status === '待处理').length)
const visibleServices = computed(() => services.value.filter(item => healthFilter.value === '全部状态' || item.status === healthFilter.value))
const metricData = computed(() => metricRange.value === '24小时'
  ? { labels: ['10时', '12时', '14时', '16时'], api: [164, 192, 318, 186], jobs: [42, 68, 55, 73] }
  : { labels: ['11/10', '11/12', '11/14', '11/16'], api: [172, 181, 205, 186], jobs: [48, 52, 61, 73] })
const deadCount = computed(() => deadLetters.value.filter(item => item.status === '死信').length)
const latestBackup = computed(() => backups.value[0] ?? null)
const latestBackupLabel = computed(() => {
  if (!latestBackup.value) return '未返回'
  return latestBackup.value.restoreReport ? '有样本证据' : '未验证'
})
const latestBackupNote = computed(() => latestBackup.value ? statusLabel(latestBackup.value.state) : '真实系统 API 未返回中心备份状态')
const commandsPending = computed(() => systemMetrics.value?.commandsPending ?? '—')

onMounted(() => {
  if (!isRealMode) return
  services.value = []
  deadLetters.value = []
  alerts.value = []
  backups.value = []
  queues.value = []
  systemMetrics.value = null
  selectedService.value = null
  selectedBackup.value = null
  void loadSystem()
})

function healthType(status: HealthStatus) {
  if (status === '健康') return 'success' as const
  if (status === '降级') return 'warning' as const
  return 'neutral' as const
}
function levelType(level: AlertItem['level']) {
  if (level === '严重') return 'danger' as const
  if (level === '警告') return 'warning' as const
  return 'info' as const
}
function openService(service: ServiceHealth) {
  selectedService.value = service
  serviceDrawer.value = true
}
function checkService(service: ServiceHealth) {
  if (isRealMode) {
    ElMessage.info(readOnlyReason)
    return
  }
  checkingService.value = service.id
  window.setTimeout(() => {
    checkingService.value = ''
    mockSuccess(`${service.name} 健康检查已更新`)
  }, 500)
}
async function loadSystem(notify = false) {
  if (!isRealMode) {
    refreshing.value = true
    window.setTimeout(() => {
      refreshing.value = false
      mockSuccess('系统健康与指标已刷新')
    }, 600)
    return
  }
  const request = ++requestSequence
  refreshing.value = true
  errorMessage.value = ''
  try {
    const response = await apiFetch<SystemResponse>('/api/admin/v1/system')
    if (request !== requestSequence) return
    services.value = response.components
    deadLetters.value = response.jobs
    backups.value = response.backupStatus ? [response.backupStatus] : []
    queues.value = response.queues
    systemMetrics.value = response.metrics
    alerts.value = []
    if (selectedService.value) {
      selectedService.value = response.components.find(item => item.id === selectedService.value?.id) ?? null
      if (!selectedService.value) serviceDrawer.value = false
    }
    if (selectedBackup.value) {
      selectedBackup.value = response.backupStatus?.id === selectedBackup.value.id ? response.backupStatus : null
      if (!selectedBackup.value) backupDrawer.value = false
    }
    if (notify) ElMessage.success('已刷新真实系统运行快照')
  } catch (error) {
    if (request === requestSequence) {
      errorMessage.value = error instanceof Error ? error.message : '真实系统运行快照加载失败。'
      if (notify) ElMessage.error(errorMessage.value)
    }
  } finally {
    if (request === requestSequence) refreshing.value = false
  }
}
function refreshAll() {
  void loadSystem(true)
}
function openAlert(alert: AlertItem) {
  selectedAlert.value = alert
  alertDrawer.value = true
}
function acknowledgeAlert(alert: AlertItem) {
  if (isRealMode) {
    ElMessage.info(readOnlyReason)
    return
  }
  alert.status = '已确认'
  mockSuccess(`${alert.id} 已标记确认`)
}
function silenceAlert(alert: AlertItem) {
  if (isRealMode) {
    ElMessage.info(readOnlyReason)
    return
  }
  alert.status = '已静默 1 小时'
  mockSuccess(`${alert.id} 已静默 1 小时`)
}
function openRetry() {
  if (isRealMode) {
    ElMessage.info('真实系统 API 未提供死信重试接口，未修改任务状态。')
    return
  }
  retryAcknowledged.value = false
  retryVisible.value = true
}
function retryDeadLetters() {
  if (isRealMode) {
    ElMessage.info('真实系统 API 未提供死信重试接口，未修改任务状态。')
    return
  }
  retrying.value = true
  window.setTimeout(() => {
    deadLetters.value.forEach(item => { item.status = '已重新入队' })
    const jobs = services.value.find(item => item.id === 'jobs')
    if (jobs) {
      jobs.primaryMetric = '25 待执行'
      jobs.secondaryMetric = '0 条死信 · 等待重新领取'
      jobs.status = '健康'
    }
    retrying.value = false
    retryVisible.value = false
    mockSuccess('2 条死信已重新入队，未宣称外部操作成功')
  }, 650)
}
function openBackup(backup: BackupEvidence) {
  selectedBackup.value = backup
  backupDrawer.value = true
}
function downloadReport(backup: BackupEvidence) {
  if (isRealMode) {
    ElMessage.info('真实系统 API 未提供恢复报告下载接口。')
    return
  }
  if (!backup.restoreReport) return
  downloadCsv('DEMO-中心恢复演练证据.csv', ['报告', '备份样本', '恢复完成时间', '范围说明'], [[backup.restoreReport, backup.id, backup.restoreTime || '—', backup.notes]])
}
</script>

<template>
  <div>
    <PageHeader title="系统运行" :description="isRealMode ? '观察真实控制面、持久任务、队列与中心自备份；恢复能力仍以实际演练证据为准。' : '观察控制面、持久任务与中心自备份；所有指标为 DEMO，不代表真实 SLA 或恢复能力。'">
      <template #badge><StatusTag :status="isRealMode ? 'REAL · 运行快照' : 'DEMO · 运行快照'" type="info" /></template>
      <template #actions>
        <ElButton :icon="Document" @click="runbookVisible = true">恢复演练要求</ElButton>
        <ElButton type="primary" :icon="Refresh" :loading="refreshing" @click="refreshAll">刷新运行状态</ElButton>
      </template>
    </PageHeader>

    <ElAlert v-if="isRealMode && errorMessage" type="error" show-icon :closable="false" class="backup-alert" :title="errorMessage" />

    <div class="metric-grid">
      <MetricCard label="核心服务健康" :value="`${healthyCount} / ${services.length}`" :note="isRealMode ? '来自真实组件快照' : 'Redis 未启用属于可选状态'" :icon="Monitor" :tone="services.length && healthyCount === services.length ? 'success' : 'warning'" />
      <MetricCard :label="isRealMode ? '待执行命令' : '活动告警'" :value="`${isRealMode ? commandsPending : activeAlertCount} 条`" :note="isRealMode ? '真实控制面当前指标' : '按问题聚合，不重复轰炸'" :icon="Bell" :tone="isRealMode ? 'info' : activeAlertCount ? 'danger' : 'success'" />
      <MetricCard label="死信任务" :value="`${deadCount} 条`" :note="isRealMode ? '只读展示，未提供重试接口' : '重试前确认外部副作用'" :icon="Files" :tone="deadCount ? 'warning' : 'success'" />
      <MetricCard label="最新备份恢复证据" :value="latestBackupLabel" :note="latestBackupNote" :icon="Warning" :tone="latestBackup?.restoreReport ? 'success' : 'warning'" />
    </div>

    <PanelCard flush>
      <ElTabs v-model="activeTab" class="page-tabs">
        <ElTabPane label="服务健康" name="health" />
        <ElTabPane label="指标与告警" name="metrics" />
        <ElTabPane label="中心备份与恢复证据" name="backups" />
      </ElTabs>

      <template v-if="activeTab === 'health'">
        <div class="health-toolbar">
          <div><h2>控制面与持久任务</h2><p>健康接口、依赖与最近证据分开观察。</p></div>
          <ElSelect v-model="healthFilter" aria-label="按健康状态筛选"><ElOption v-for="status in ['全部状态', '健康', '降级', '未启用']" :key="status" :label="status" :value="status" /></ElSelect>
        </div>
        <ElTable v-loading="isRealMode && refreshing" :data="visibleServices" row-key="id">
          <ElTableColumn label="服务" min-width="170">
            <template #default="{ row }"><span class="cell-title">{{ row.name }}</span><span class="cell-sub">{{ row.category }} · {{ row.version }}</span></template>
          </ElTableColumn>
          <ElTableColumn label="状态" width="100"><template #default="{ row }"><StatusTag :status="row.status" :type="healthType(row.status)" /></template></ElTableColumn>
          <ElTableColumn label="核心指标" min-width="160"><template #default="{ row }"><span class="cell-main numeric">{{ row.primaryMetric }}</span></template></ElTableColumn>
          <ElTableColumn label="依赖 / 队列上下文" min-width="245"><template #default="{ row }">{{ row.secondaryMetric }}</template></ElTableColumn>
          <ElTableColumn label="检查时间" width="105"><template #default="{ row }"><span class="numeric">{{ row.checkedAt }}</span></template></ElTableColumn>
          <ElTableColumn label="操作" width="175" :fixed="isMobile ? false : 'right'">
            <template #default="{ row }"><ElButton text type="primary" @click="openService(row)">详情</ElButton><ElButton v-if="!isRealMode" text :loading="checkingService === row.id" :disabled="isRealMode" :title="isRealMode ? readOnlyReason : '重新检查该组件'" @click="checkService(row)">重新检查</ElButton></template>
          </ElTableColumn>
        </ElTable>

        <section class="deadletter-section">
          <div class="subsection-header">
            <div><h2>死信任务</h2><p>重新入队不等于外部操作成功；未知副作用仍需核查。</p></div>
            <ElTooltip v-if="!isRealMode" :content="isRealMode ? '真实系统 API 未提供死信重试接口' : deadCount ? '确认外部副作用后重新入队' : '当前没有可重试死信'" placement="top"><span><ElButton type="warning" :disabled="isRealMode || !deadCount" :title="isRealMode ? '真实系统 API 未提供死信重试接口' : ''" @click="openRetry">确认并重试死信</ElButton></span></ElTooltip>
          </div>
          <ElTable :data="deadLetters" size="small">
            <ElTableColumn prop="id" label="任务 ID" min-width="150" />
            <ElTableColumn prop="type" label="类型" min-width="130" />
            <ElTableColumn prop="reason" label="死信原因" min-width="230" />
            <ElTableColumn prop="sideEffect" label="外部副作用判断" min-width="250" />
            <ElTableColumn label="状态" width="120"><template #default="{ row }"><StatusTag :status="row.status" :type="row.status === '死信' ? 'danger' : 'primary'" /></template></ElTableColumn>
          </ElTable>
        </section>
        <ElAlert type="info" :closable="false" show-icon class="bottom-alert" title="本页面不提供 SQL 控制台、通用 Shell 或任意数据库命令入口" />
      </template>

      <template v-else-if="activeTab === 'metrics'">
        <div class="metric-toolbar"><div><h2>{{ isRealMode ? '当前运行指标' : '指标趋势' }}</h2><p>{{ isRealMode ? '来自 GET /api/admin/v1/system 的当前快照，不伪造历史时间序列。' : 'DEMO 时间序列；外部云盘延迟不混入本地 API 指标。' }}</p></div><ElRadioGroup v-if="!isRealMode" v-model="metricRange"><ElRadioButton label="24小时" value="24小时" /><ElRadioButton label="7天" value="7天" /></ElRadioGroup></div>
        <div v-if="!isRealMode" class="chart-grid">
          <section class="chart-section"><h4>API P95 延迟</h4><p>演示预算 ≤ 300 ms</p><TrendChart :data="metricData.api" :labels="metricData.labels" unit=" ms" /></section>
          <section class="chart-section"><h4>Jobs 待执行数</h4><p>含死信与等待租约任务</p><TrendChart :data="metricData.jobs" :labels="metricData.labels" unit=" 条" color="#246b9e" /></section>
        </div>
        <div v-else class="chart-grid">
          <section class="chart-section"><h4>数据库大小</h4><p>dbSize · 当前快照</p><strong class="cell-title numeric">{{ systemMetrics?.dbSize ?? '—' }}</strong></section>
          <section class="chart-section"><h4>待执行命令</h4><p>commandsPending · 当前快照</p><strong class="cell-title numeric">{{ systemMetrics?.commandsPending ?? '—' }} 条</strong></section>
          <section class="chart-section"><h4>待补报事件</h4><p>eventsPending · 当前快照</p><strong class="cell-title numeric">{{ systemMetrics?.eventsPending ?? '—' }} 条</strong></section>
          <section class="chart-section"><h4>活动会话</h4><p>activeSessions · 当前快照</p><strong class="cell-title numeric">{{ systemMetrics?.activeSessions ?? '—' }} 个</strong></section>
        </div>
        <template v-if="isRealMode">
          <div class="alerts-heading"><h2>队列状态</h2><p>待执行数量、最老等待和状态均来自真实快照。</p></div>
          <ElTable :data="queues" row-key="name">
            <ElTableColumn prop="name" label="队列" min-width="220" />
            <ElTableColumn prop="pending" label="待执行" min-width="120" />
            <ElTableColumn prop="oldest" label="最老等待" min-width="180" />
            <ElTableColumn label="状态" min-width="140"><template #default="{ row }"><StatusTag :status="row.status" /></template></ElTableColumn>
            <template #empty><ElEmpty description="真实系统 API 未返回队列记录" /></template>
          </ElTable>
          <ElAlert type="info" :closable="false" show-icon class="bottom-alert" title="当前系统 API 未返回告警列表，也未提供确认或静默写接口；不会展示或修改 DEMO 告警。" />
        </template>
        <template v-else>
          <div class="alerts-heading"><h2>告警与通知状态</h2><p>确认、静默和恢复是不同状态。</p></div>
          <ElTable :data="alerts" row-key="id">
            <ElTableColumn label="级别" width="85"><template #default="{ row }"><StatusTag :status="row.level" :type="levelType(row.level)" /></template></ElTableColumn>
            <ElTableColumn label="告警" min-width="260"><template #default="{ row }"><button class="text-link cell-title" @click="openAlert(row)">{{ row.title }}</button><span class="cell-sub">{{ row.id }} · {{ row.time }}</span></template></ElTableColumn>
            <ElTableColumn prop="resource" label="资源" min-width="190" />
            <ElTableColumn label="状态" width="130"><template #default="{ row }"><StatusTag :status="row.status" :type="row.status === '待处理' ? 'warning' : row.status === '已恢复' ? 'success' : 'neutral'" /></template></ElTableColumn>
            <ElTableColumn label="操作" width="210" :fixed="isMobile ? false : 'right'">
              <template #default="{ row }"><template v-if="row.status === '待处理'"><ElButton text type="primary" @click="acknowledgeAlert(row)">确认</ElButton><ElButton text @click="silenceAlert(row)">静默 1 小时</ElButton></template><span v-else class="muted">已记录处置</span></template>
            </ElTableColumn>
          </ElTable>
        </template>
      </template>

      <template v-else>
        <ElAlert v-if="latestBackup" :type="latestBackup.restoreReport ? 'info' : 'warning'" :closable="false" show-icon class="backup-alert">
          <template #title>最新中心备份：{{ statusLabel(latestBackup.state) }}</template>
          <template #default>{{ latestBackup.notes }} 没有实际下载、密钥解封、恢复与样本验证，就不能显示“可恢复”。</template>
        </ElAlert>
        <ElAlert v-else type="info" :closable="false" show-icon class="backup-alert" title="真实系统 API 未返回中心备份状态，不能推断备份或恢复能力。" />
        <div class="backup-heading"><div><h2>中心自备份记录</h2><p>逻辑备份、独立副本、密钥可用性与恢复证据分别核验。</p></div><ElButton :icon="Refresh" :loading="isRealMode && refreshing" @click="refreshAll">{{ isRealMode ? '刷新备份状态' : '检查新鲜度' }}</ElButton></div>
        <ElTable v-loading="isRealMode && refreshing" :data="backups" row-key="id">
          <ElTableColumn label="备份 / 类型" min-width="220"><template #default="{ row }"><button class="text-link cell-title" @click="openBackup(row)">{{ row.id }}</button><span class="cell-sub">{{ row.type }}</span></template></ElTableColumn>
          <ElTableColumn prop="completedAt" label="完成时间" min-width="160" />
          <ElTableColumn label="大小 / 耗时" min-width="130"><template #default="{ row }"><span class="cell-main">{{ row.size }}</span><span class="cell-sub">{{ row.duration }}</span></template></ElTableColumn>
          <ElTableColumn prop="integrity" label="完整性" min-width="160" />
          <ElTableColumn label="恢复证据" min-width="215"><template #default="{ row }"><StatusTag :status="row.restoreReport ? '有指定样本演练证据' : '无演练，不可宣称可恢复'" :type="row.restoreReport ? 'success' : 'warning'" /><span class="cell-sub">{{ statusLabel(row.state) }}</span></template></ElTableColumn>
          <ElTableColumn label="操作" width="90" :fixed="isMobile ? false : 'right'"><template #default="{ row }"><ElButton text type="primary" @click="openBackup(row)">证据</ElButton></template></ElTableColumn>
        </ElTable>
      </template>
    </PanelCard>

    <BaseDrawer v-model="serviceDrawer" :title="selectedService ? `${selectedService.name} 服务详情` : '服务详情'" :subtitle="selectedService?.category" width="580px">
      <template v-if="selectedService">
        <StatusTag :status="selectedService.status" :type="healthType(selectedService.status)" />
        <p class="drawer-description">{{ selectedService.description }}</p>
        <dl class="description-grid detail-section">
          <div class="description-item"><dt>版本</dt><dd>{{ selectedService.version }}</dd></div>
          <div class="description-item"><dt>最近检查</dt><dd>{{ selectedService.checkedAt }}{{ isRealMode ? '' : ' · DEMO' }}</dd></div>
          <div class="description-item"><dt>核心指标</dt><dd>{{ selectedService.primaryMetric }}</dd></div>
          <div class="description-item"><dt>队列 / 依赖指标</dt><dd>{{ selectedService.secondaryMetric }}</dd></div>
        </dl>
        <section class="detail-section"><h3>就绪依赖</h3><ul class="info-list"><li v-for="dependency in selectedService.dependencies" :key="dependency" class="info-list__row"><span>{{ dependency }}</span><CircleCheck :size="16" class="text-success" /></li></ul></section>
        <section class="detail-section"><h3>最近健康证据</h3><ul class="plain-list"><li v-for="event in selectedService.events" :key="event">{{ event }}</li></ul></section>
      </template>
      <template #footer><ElButton @click="serviceDrawer = false">关闭</ElButton><ElButton v-if="selectedService && !isRealMode" type="primary" :loading="checkingService === selectedService.id" :disabled="isRealMode" :title="isRealMode ? readOnlyReason : '重新检查该组件'" @click="checkService(selectedService)">重新检查</ElButton></template>
    </BaseDrawer>

    <BaseDrawer v-model="alertDrawer" :title="selectedAlert?.title || '告警详情'" :subtitle="selectedAlert?.id" width="540px">
      <template v-if="selectedAlert">
        <StatusTag :status="selectedAlert.level" :type="levelType(selectedAlert.level)" />
        <p class="drawer-description">{{ selectedAlert.description }}</p>
        <dl class="description-grid detail-section"><div class="description-item"><dt>资源</dt><dd>{{ selectedAlert.resource }}</dd></div><div class="description-item"><dt>发生时间</dt><dd>{{ selectedAlert.time }}</dd></div><div class="description-item"><dt>当前状态</dt><dd>{{ statusLabel(selectedAlert.status) }}</dd></div><div class="description-item"><dt>通知聚合</dt><dd>{{ isRealMode ? '来自真实系统快照' : '相同问题在演示时间窗内只发送一次' }}</dd></div></dl>
      </template>
      <template #footer><ElButton @click="alertDrawer = false">关闭</ElButton><template v-if="selectedAlert?.status === '待处理'"><ElButton @click="silenceAlert(selectedAlert)">静默 1 小时</ElButton><ElButton type="primary" @click="acknowledgeAlert(selectedAlert)">确认告警</ElButton></template></template>
    </BaseDrawer>

    <BaseDrawer v-model="backupDrawer" :title="selectedBackup?.id || '备份证据'" :subtitle="selectedBackup?.type" width="620px">
      <template v-if="selectedBackup">
        <StatusTag :status="selectedBackup.state" :type="selectedBackup.restoreReport ? 'success' : 'warning'" />
        <p class="drawer-description">{{ selectedBackup.notes }}</p>
        <dl class="description-grid detail-section">
          <div class="description-item"><dt>备份完成</dt><dd>{{ formatDateTime(selectedBackup.completedAt) }}</dd></div>
          <div class="description-item"><dt>大小 / 耗时</dt><dd>{{ selectedBackup.size }} / {{ selectedBackup.duration }}</dd></div>
          <div class="description-item"><dt>独立副本</dt><dd>{{ selectedBackup.copyLocation }}</dd></div>
          <div class="description-item"><dt>完整性证据</dt><dd>{{ selectedBackup.integrity }}</dd></div>
          <div class="description-item"><dt>恢复报告</dt><dd>{{ selectedBackup.restoreReport || '无' }}</dd></div>
          <div class="description-item"><dt>恢复完成时间</dt><dd>{{ selectedBackup.restoreTime || '未执行恢复演练' }}</dd></div>
        </dl>
        <ElAlert :type="selectedBackup.restoreReport ? 'info' : 'warning'" :closable="false" class="detail-section" :title="selectedBackup.restoreReport ? '证据仅覆盖该次指定样本，不能外推为全部业务或最新备份可恢复' : '缺少实际恢复证据；只能确认备份任务与完整性检查完成'" />
      </template>
      <template #footer>
        <ElButton @click="backupDrawer = false">关闭</ElButton>
        <ElTooltip v-if="!isRealMode" :disabled="!isRealMode && Boolean(selectedBackup?.restoreReport)" :content="isRealMode ? '真实系统 API 未提供恢复报告下载接口' : '没有恢复演练报告可导出；请先按演练要求生成真实证据'" placement="top">
          <span><ElButton :icon="Download" :disabled="isRealMode || !selectedBackup?.restoreReport" :title="isRealMode ? '真实系统 API 未提供恢复报告下载接口' : ''" @click="selectedBackup && downloadReport(selectedBackup)">导出恢复报告</ElButton></span>
        </ElTooltip>
      </template>
    </BaseDrawer>

    <ElDialog v-model="retryVisible" title="确认重新入队死信任务" width="580px">
      <ElAlert type="warning" :closable="false" title="重新入队可能重复外部副作用；本 DEMO 不会调用真实通知或 Provider" class="dialog-alert" />
      <div class="retry-list"><div v-for="item in deadLetters" :key="item.id"><strong>{{ item.id }} · {{ item.type }}</strong><p>{{ item.sideEffect }}</p></div></div>
      <ElCheckbox v-model="retryAcknowledged" class="retry-check">我已理解：重新入队不代表外部操作成功，未知副作用仍需后续核查</ElCheckbox>
      <template #footer><ElButton @click="retryVisible = false">取消</ElButton><ElButton type="warning" :disabled="!retryAcknowledged" :loading="retrying" title="勾选副作用确认后可重试" @click="retryDeadLetters">确认重新入队</ElButton></template>
    </ElDialog>

    <ElDialog v-model="runbookVisible" title="中心恢复演练最低证据" width="620px">
      <ol class="runbook-list">
        <li><strong>隔离恢复环境</strong><span>不与旧中心并行写配置，不执行任何物理删除。</span></li>
        <li><strong>取得独立备份与密钥</strong><span>恢复工具不能依赖已损坏中心登录。</span></li>
        <li><strong>实际下载并校验</strong><span>验证备份文件、摘要、Schema 和恢复工具版本。</span></li>
        <li><strong>恢复指定业务样本</strong><span>记录数据库或网站样本、恢复点、耗时和缺失项。</span></li>
        <li><strong>保存证据并设置有效期</strong><span>样本通过不等于全部业务通过；新备份仍需按周期演练。</span></li>
      </ol>
      <template #footer><ElButton type="primary" @click="runbookVisible = false">我已了解</ElButton></template>
    </ElDialog>
  </div>
</template>

<style scoped>
.page-tabs { padding: 0 20px; }
.page-tabs :deep(.el-tabs__header) { margin-bottom: 0; }
.page-tabs :deep(.el-tabs__nav-wrap::after) { display: none; }
.page-tabs :deep(.el-tabs__content) { display: none; }
.health-toolbar, .metric-toolbar, .subsection-header, .backup-heading { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 20px; }
.health-toolbar :deep(.el-select) { width: 160px; flex: 0 0 160px; }
.health-toolbar h2, .metric-toolbar h2, .subsection-header h2, .backup-heading h2, .alerts-heading h2 { margin: 0; font-size: 15px; }
.health-toolbar p, .metric-toolbar p, .subsection-header p, .backup-heading p, .alerts-heading p { margin-top: 4px; color: var(--muted); font-size: 13px; }
.deadletter-section { border-top: 1px solid var(--line); }
.bottom-alert { margin: 20px; }
.chart-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; padding: 0 20px 20px; }
.chart-section { min-width: 0; padding: 16px; background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 8px; }
.chart-section h4 { margin: 0; font-size: 14px; }
.chart-section > p { margin: 4px 0 8px; color: var(--muted); font-size: 12px; }
.alerts-heading { padding: 20px; border-top: 1px solid var(--line); }
.backup-alert { margin: 20px; }
.backup-heading { padding-top: 0; }
.drawer-description { margin-top: 16px; color: var(--ink-secondary); line-height: 1.65; }
.plain-list { margin: 0; padding-left: 20px; color: var(--ink-secondary); line-height: 1.9; }
.dialog-alert { margin-bottom: 16px; }
.retry-list { display: flex; flex-direction: column; gap: 12px; }
.retry-list > div { padding: 12px; background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 8px; }
.retry-list p { margin-top: 4px; color: var(--muted); font-size: 13px; }
.retry-check { margin-top: 20px; white-space: normal; }
.retry-check :deep(.el-checkbox__label) { line-height: 1.6; }
.runbook-list { margin: 0; padding-left: 22px; }
.runbook-list li { padding: 0 0 16px 6px; }
.runbook-list strong, .runbook-list span { display: block; }
.runbook-list span { margin-top: 4px; color: var(--muted); }
@media (max-width: 1023px) { .chart-grid { grid-template-columns: 1fr; } }
@media (max-width: 767px) {
  .page-tabs { padding: 0 16px; overflow-x: auto; }
  .health-toolbar, .metric-toolbar, .subsection-header, .backup-heading { align-items: flex-start; flex-direction: column; padding: 16px; }
  .health-toolbar :deep(.el-select) { width: 100%; flex-basis: auto; }
  .backup-alert, .bottom-alert { margin: 16px; }
}
</style>
