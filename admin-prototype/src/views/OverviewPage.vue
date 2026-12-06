<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import {
  AlarmClock,
  ArrowRight,
  CircleCheck,
  Connection,
  Document,
  Refresh,
  TrendCharts,
  Warning,
} from '@element-plus/icons-vue'
import PageHeader from '../components/PageHeader.vue'
import MetricCard from '../components/MetricCard.vue'
import PanelCard from '../components/PanelCard.vue'
import StatusTag from '../components/StatusTag.vue'
import BaseDrawer from '../components/BaseDrawer.vue'
import TrendChart from '../components/TrendChart.vue'
import { copyText, mockSuccess } from '../utils/prototype'
import { isRealMode } from '../config/runtime'
import { apiFetch } from '../services/api'

type Tone = 'success' | 'warning' | 'danger' | 'info' | 'neutral' | 'primary'
type MetricTone = 'default' | 'success' | 'warning' | 'danger' | 'info'
type Risk = {
  id: string
  title: string
  description: string
  status: string
  tone: Tone
  route: string
  query: Record<string, string>
  action: string
}
type DemoEvent = {
  id: string
  title: string
  description: string
  time: string
  status: string
  tone: Tone
  source: string
  requestId: string
  detail: string
  route: string
  query: Record<string, string>
}
type OverviewMetric = {
  label: string
  value: string
  note: string
  trend?: string
  tone: MetricTone
}
type NodeHealth = {
  id: string
  name: string
  org: string
  status: string
  tone: Tone
  config: string
  fresh: string
  spool: number
}
type OrgHealth = {
  name: string
  nodes: string
  tasks: string
  risks: string
  tone: Tone
}
type TrendSeries = {
  data: number[]
  unit: string
  color: string
  note: string
}
type OverviewTrends = {
  labels: string[]
  traffic: TrendSeries
  qualified: TrendSeries
}
type OverviewResponse = {
  metrics: OverviewMetric[] | Record<string, OverviewMetric>
  risks: Risk[]
  trends: OverviewTrends
  nodeHealth: NodeHealth[]
  orgHealth: OrgHealth[]
  events: DemoEvent[]
}

const router = useRouter()
const refreshing = ref(false)
const initialLoading = ref(isRealMode)
const loadError = ref('')
const riskExpanded = ref(false)
const trendMode = ref<'traffic' | 'qualified'>('traffic')
const healthMode = ref<'nodes' | 'orgs'>('nodes')
const onlyExceptions = ref(false)
const eventDrawer = ref(false)
const selectedEvent = ref<DemoEvent | null>(null)
let overviewRequest = 0

const demoMetrics: OverviewMetric[] = [
  { label: '待处理异常', value: '5', note: '2 项高优先级，含结果未知', trend: '需先核查', tone: 'danger' },
  { label: '节点在线', value: '9 / 11', note: '1 台离线，1 台待审批', trend: '最后汇总 16:20', tone: 'info' },
  { label: '24h 合格备份', value: '37 / 42', note: '仅计强核验且已提交', trend: '3 项未按计划', tone: 'success' },
  { label: '结果待核查', value: '3', note: '离线补报 2，上传未知 1', trend: '不伪装成功', tone: 'warning' },
]
const metricIcons = [Warning, Connection, CircleCheck, AlarmClock]
const metrics = ref<OverviewMetric[]>(isRealMode ? [] : demoMetrics)

const demoRisks: Risk[] = [
  {
    id: 'risk-demo-01',
    title: 'DEMO-华东生产节点-02 已离线 47 分钟',
    description: '租约仍在有效期内，但离线结果尚未补报；当前不能确认 15:30 的运行结果。',
    status: '结果未知',
    tone: 'danger',
    route: '/admin/nodes',
    query: { node: 'demo-node-hz-02' },
    action: '核查节点',
  },
  {
    id: 'risk-demo-02',
    title: 'DEMO-订单库归档任务核验不匹配',
    description: '远端回读摘要与本地封存摘要不一致，备份集未提交，旧合格版本仍受保护。',
    status: '核验失败',
    tone: 'danger',
    route: '/admin/system',
    query: { task: 'demo-task-orders' },
    action: '查看运行',
  },
  {
    id: 'risk-demo-03',
    title: 'DEMO-华南网站节点配置尚未应用',
    description: '中心期望 v23，节点已应用 v21；最近一次拒绝原因为本地白名单不包含新目录。',
    status: '配置滞后',
    tone: 'warning',
    route: '/admin/nodes',
    query: { node: 'demo-node-gz-01' },
    action: '处理配置',
  },
  {
    id: 'risk-demo-04',
    title: 'DEMO-共享存储授权将在 5 小时后到期',
    description: '外部存储插件的刷新与委派能力仍待实测，不能承诺自动续期或离线续用。',
    status: '待 P0 验证',
    tone: 'warning',
    route: '/admin/nodes',
    query: { node: 'demo-node-bj-01' },
    action: '查看授权',
  },
  {
    id: 'risk-demo-05',
    title: 'DEMO-归档节点 spool 已达 86%',
    description: '已停止接收新任务；未确认终态和待核查包不会被自动删除。',
    status: '停止新任务',
    tone: 'warning',
    route: '/admin/nodes',
    query: { node: 'demo-node-wh-03' },
    action: '查看暂存',
  },
]
const risks = ref<Risk[]>(isRealMode ? [] : demoRisks)

const demoNodeHealth: NodeHealth[] = [
  { id: 'demo-node-hz-02', name: 'DEMO-华东生产节点-02', org: '演示-华东事业部', status: '离线', tone: 'danger', config: 'v18 / v18 / v17', fresh: '结果未知', spool: 64 },
  { id: 'demo-node-gz-01', name: 'DEMO-华南网站节点-01', org: '演示-华南事业部', status: '配置滞后', tone: 'warning', config: 'v23 / v21 / v21', fresh: '18 分钟前', spool: 71 },
  { id: 'demo-node-wh-03', name: 'DEMO-华中归档节点-03', org: '演示-共享服务中心', status: '降级', tone: 'warning', config: 'v12 / v12 / v11', fresh: '2 小时前', spool: 86 },
  { id: 'demo-node-bj-01', name: 'DEMO-北京数据库节点-01', org: '演示-共享服务中心', status: '在线', tone: 'success', config: 'v31 / v31 / v30', fresh: '26 分钟前', spool: 42 },
]
const nodeHealth = ref<NodeHealth[]>(isRealMode ? [] : demoNodeHealth)

const demoOrgHealth: OrgHealth[] = [
  { name: '演示-华东事业部', nodes: '3 / 4 在线', tasks: '12 / 14 合格', risks: '2 项待处理', tone: 'danger' },
  { name: '演示-华南事业部', nodes: '2 / 2 在线', tasks: '7 / 9 合格', risks: '1 项配置滞后', tone: 'warning' },
  { name: '演示-共享服务中心', nodes: '4 / 5 在线', tasks: '18 / 19 合格', risks: '1 项容量风险', tone: 'warning' },
]
const orgHealth = ref<OrgHealth[]>(isRealMode ? [] : demoOrgHealth)

const demoEvents: DemoEvent[] = [
  {
    id: 'demo-event-1042', title: '上传结果转为待核查', time: '16:18', status: '结果未知', tone: 'danger', source: 'DEMO-华东生产节点-02', requestId: 'demo-req-9f2a71',
    description: '上传请求发出后连接中断，中心未收到对象回执。', detail: 'Agent 已保留上传 intent 与本地封存包。后续必须先查询上传会话和远端对象证据，不能直接作为失败重传，也不能显示为成功。', route: '/admin/nodes', query: { node: 'demo-node-hz-02' },
  },
  {
    id: 'demo-event-1041', title: '配置应用被拒绝', time: '16:05', status: '已拒绝', tone: 'warning', source: 'DEMO-华南网站节点-01', requestId: 'demo-req-67c120',
    description: '新增来源目录不在节点本地白名单内。', detail: '中心期望配置已保存为 v23，但节点继续使用上一已知有效的 v21。需要源服务器管理员在本机添加白名单，管理端不能远程扩大边界。', route: '/admin/nodes', query: { node: 'demo-node-gz-01' },
  },
  {
    id: 'demo-event-1039', title: '完整回读核验通过', time: '15:52', status: '强核验', tone: 'success', source: 'DEMO-北京数据库节点-01', requestId: 'demo-req-21d8a4',
    description: 'DEMO-账务数据库归档完成全量密文回读比对。', detail: '该记录仅表示 DEMO 数据中的密文字节完整性核验通过。外部存储插件真实接口能力仍待验证，恢复可用性还需独立的解密与暂存恢复演练。', route: '/admin/system', query: { task: 'demo-task-finance' },
  },
  {
    id: 'demo-event-1036', title: '暂存水位超过停止阈值', time: '15:40', status: '已降级', tone: 'warning', source: 'DEMO-华中归档节点-03', requestId: 'demo-req-1b881c',
    description: 'spool 使用率达到 86%，已停止接受新工作。', detail: '节点不会为了释放空间删除唯一未确认副本，也不会触碰源目录。需先完成结果对账或增加经审批的暂存容量。', route: '/admin/nodes', query: { node: 'demo-node-wh-03' },
  },
  {
    id: 'demo-event-1031', title: '节点注册审批已完成', time: '15:12', status: '已接入', tone: 'success', source: 'DEMO-测试接入节点-04', requestId: 'demo-req-74a901',
    description: '一次性注册令牌已消费，选定协议版本为 1.0。', detail: '该事件是原型中的模拟准入结果，不代表任何真实服务器已安装 Agent。', route: '/admin/nodes', query: {},
  },
]
const events = ref<DemoEvent[]>(isRealMode ? [] : demoEvents)

const demoTrends: OverviewTrends = {
  labels: ['10:00', '11:00', '12:00', '13:00', '14:00', '15:00', '16:00'],
  traffic: { data: [42, 56, 48, 71, 66, 83, 62], unit: ' GiB', color: '#1f2de6', note: '最近 7 个 DEMO 采样窗口的上传字节，不代表真实吞吐。' },
  qualified: { data: [18, 21, 19, 24, 22, 25, 20], unit: ' 份', color: '#13795b', note: '仅统计满足强核验并已提交的 DEMO 备份集。' },
}
const trends = ref<OverviewTrends>(isRealMode
  ? {
      labels: [],
      traffic: { data: [], unit: ' GiB', color: '#1f2de6', note: '真实上传量采样' },
      qualified: { data: [], unit: ' 份', color: '#13795b', note: '真实合格备份采样' },
    }
  : demoTrends)

const visibleRisks = computed(() => riskExpanded.value ? risks.value : risks.value.slice(0, 4))
const visibleEvents = computed(() => onlyExceptions.value ? events.value.filter((event) => event.tone === 'danger' || event.tone === 'warning') : events.value)
const trendData = computed(() => trends.value[trendMode.value])
const trendLabels = computed(() => trends.value.labels)
const hasTrendData = computed(() => trendData.value.data.length > 0)
const latestTrendLabel = computed(() => `${trendLabels.value.at(-1) || '暂无采样'}${isRealMode ? '' : ' DEMO 采样'}`)

async function loadOverview(showSuccess = false) {
  const request = ++overviewRequest
  refreshing.value = true
  loadError.value = ''
  try {
    const result = await apiFetch<OverviewResponse>('/api/admin/v1/overview')
    if (request !== overviewRequest) return
    metrics.value = Array.isArray(result.metrics) ? result.metrics : Object.values(result.metrics || {})
    risks.value = Array.isArray(result.risks) ? result.risks : []
    nodeHealth.value = Array.isArray(result.nodeHealth) ? result.nodeHealth : []
    orgHealth.value = Array.isArray(result.orgHealth) ? result.orgHealth : []
    events.value = Array.isArray(result.events) ? result.events : []
    if (result.trends) trends.value = result.trends
    if (showSuccess) ElMessage.success('已刷新真实总览快照')
  } catch (error) {
    if (request !== overviewRequest) return
    loadError.value = error instanceof Error ? error.message : '真实总览快照加载失败'
    ElMessage.error(loadError.value)
  } finally {
    if (request === overviewRequest) {
      refreshing.value = false
      initialLoading.value = false
    }
  }
}

function refresh() {
  if (isRealMode) { void loadOverview(true); return }
  refreshing.value = true
  window.setTimeout(() => {
    refreshing.value = false
    mockSuccess('已刷新 DEMO 总览快照')
  }, 550)
}

function openRisk(risk: Risk) {
  router.push({ path: risk.route, query: risk.query })
}

function openEvent(event: DemoEvent) {
  selectedEvent.value = event
  eventDrawer.value = true
}

function enterEventSource() {
  if (!selectedEvent.value) return
  router.push({ path: selectedEvent.value.route, query: selectedEvent.value.query })
  eventDrawer.value = false
}

onMounted(() => { if (isRealMode) void loadOverview() })
</script>

<template>
  <div class="overview-page" v-loading="initialLoading">
    <PageHeader title="平台总览" :description="isRealMode ? '异常与待办优先。指标、趋势和事件来自真实管理 API；外部存储插件真实能力仍待验证。' : '异常与待办优先。所有指标、事件和时间均为可辨识的 DEMO 模拟数据，外部存储插件真实能力仍待验证。'">
      <template #badge><StatusTag :status="isRealMode ? 'REAL 真实数据' : 'DEMO 模拟数据'" type="info" /></template>
      <template #actions>
        <ElButton :icon="Connection" @click="router.push('/admin/nodes')">节点管理</ElButton>
        <ElButton type="primary" :icon="Refresh" :loading="refreshing" @click="refresh">刷新动态</ElButton>
      </template>
    </PageHeader>

    <ElAlert v-if="isRealMode && loadError" class="overview-load-error" :title="`真实总览加载失败：${loadError}`" type="error" :closable="false" show-icon>
      <ElButton size="small" @click="loadOverview()">重试</ElButton>
    </ElAlert>

    <div v-if="metrics.length" class="metric-grid" aria-label="平台关键指标">
      <MetricCard v-for="(metric, index) in metrics" :key="`${metric.label}-${index}`" :label="metric.label" :value="metric.value" :note="metric.note" :trend="metric.trend" :tone="metric.tone" :icon="metricIcons[index] || Document" />
    </div>
    <ElEmpty v-else-if="!initialLoading" description="暂无真实总览指标" :image-size="72" />

    <div class="dashboard-grid">
      <PanelCard title="异常与待办" subtitle="按数据可恢复性与撤销风险排序，而不是按通知时间排序">
        <template #actions>
          <ElButton v-if="risks.length > 4" text type="primary" @click="riskExpanded = !riskExpanded">
            {{ riskExpanded ? '收起' : `查看全部 ${risks.length} 项` }}
          </ElButton>
        </template>
        <ul v-if="visibleRisks.length" class="risk-list">
          <li v-for="risk in visibleRisks" :key="risk.id" class="risk-item" :class="`risk-item--${risk.tone}`">
            <span class="risk-item__marker" aria-hidden="true" />
            <div class="risk-item__body">
              <div class="risk-item__title">
                <span>{{ risk.title }}</span>
                <StatusTag :status="risk.status" :type="risk.tone" />
              </div>
              <p>{{ risk.description }}</p>
            </div>
            <ElButton class="risk-item__action" text type="primary" @click="openRisk(risk)">
              {{ risk.action }}<ElIcon class="el-icon--right"><ArrowRight /></ElIcon>
            </ElButton>
          </li>
        </ul>
        <ElEmpty v-else-if="!initialLoading" :description="isRealMode ? '当前没有真实异常与待办' : '当前没有 DEMO 异常与待办'" :image-size="72" />
      </PanelCard>

      <PanelCard title="传输与合格备份趋势" :subtitle="trendData.note">
        <template #actions>
          <ElRadioGroup v-model="trendMode" size="small" aria-label="趋势指标">
            <ElRadioButton value="traffic">上传量</ElRadioButton>
            <ElRadioButton value="qualified">合格备份</ElRadioButton>
          </ElRadioGroup>
        </template>
        <div class="overview-trend">
          <div class="overview-trend__latest">
            <span>{{ latestTrendLabel }}</span>
            <strong>{{ hasTrendData ? `${trendData.data.at(-1)}${trendData.unit}` : '—' }}</strong>
          </div>
          <TrendChart v-if="hasTrendData" :data="trendData.data" :labels="trendLabels" :unit="trendData.unit" :color="trendData.color" />
          <ElEmpty v-else-if="!initialLoading" :description="isRealMode ? '暂无真实趋势采样' : '暂无 DEMO 趋势采样'" :image-size="72" />
          <div class="overview-trend__legend"><TrendCharts class="overview-trend__icon" /> 上传 API 成功不计入合格备份；未知结果单独告警。</div>
        </div>
      </PanelCard>
    </div>

    <div class="dashboard-grid dashboard-grid--equal">
      <PanelCard title="组织与节点健康" flush>
        <template #actions>
          <ElRadioGroup v-model="healthMode" size="small" aria-label="健康表维度">
            <ElRadioButton value="nodes">节点</ElRadioButton>
            <ElRadioButton value="orgs">组织</ElRadioButton>
          </ElRadioGroup>
        </template>
        <ElTable v-if="healthMode === 'nodes'" :data="nodeHealth" :aria-label="isRealMode ? '真实节点健康表' : 'DEMO 节点健康表'" :empty-text="isRealMode ? '暂无真实节点健康数据' : '暂无 DEMO 节点健康数据'">
          <ElTableColumn label="节点 / 组织" min-width="210">
            <template #default="{ row }">
              <button class="text-link cell-title" @click="router.push({ path: '/admin/nodes', query: { node: row.id } })">{{ row.name }}</button>
              <span class="cell-sub">{{ row.org }}</span>
            </template>
          </ElTableColumn>
          <ElTableColumn label="状态" width="105"><template #default="{ row }"><StatusTag :status="row.status" :type="row.tone" /></template></ElTableColumn>
          <ElTableColumn label="三版本" width="160"><template #default="{ row }"><span class="code-text">{{ row.config }}</span></template></ElTableColumn>
          <ElTableColumn label="备份新鲜度" width="115" prop="fresh" />
          <ElTableColumn label="spool" width="100"><template #default="{ row }"><span :class="row.spool >= 85 ? 'text-danger' : ''">{{ row.spool === null || row.spool === undefined ? '未上报' : `${row.spool}%` }}</span></template></ElTableColumn>
        </ElTable>
        <ElTable v-else :data="orgHealth" :aria-label="isRealMode ? '真实组织健康表' : 'DEMO 组织健康表'" :empty-text="isRealMode ? '暂无真实组织健康数据' : '暂无 DEMO 组织健康数据'">
          <ElTableColumn label="组织" min-width="190" prop="name" />
          <ElTableColumn label="节点" min-width="120" prop="nodes" />
          <ElTableColumn label="任务" min-width="120" prop="tasks" />
          <ElTableColumn label="风险" min-width="140"><template #default="{ row }"><StatusTag :status="row.risks" :type="row.tone" /></template></ElTableColumn>
        </ElTable>
      </PanelCard>

      <PanelCard title="最近事件" :subtitle="isRealMode ? '中心收报时间；来自真实管理 API' : '中心收报时间；DEMO 数据时间不代表真实生产事件'">
        <template #actions><ElSwitch v-model="onlyExceptions" active-text="仅看异常" aria-label="仅显示异常事件" /></template>
        <ul v-if="visibleEvents.length" class="event-list">
          <li v-for="event in visibleEvents" :key="event.id" class="event-item" :class="`event-item--${event.tone}`">
            <button class="overview-event" @click="openEvent(event)">
              <span class="event-item__head"><strong>{{ event.title }}</strong><time>{{ event.time }}</time></span>
              <span class="overview-event__source">{{ event.source }}</span>
              <p>{{ event.description }}</p>
            </button>
          </li>
        </ul>
        <ElEmpty v-else-if="!initialLoading" :description="isRealMode ? '当前筛选下没有真实事件' : '当前筛选下没有 DEMO 异常事件'" :image-size="72" />
      </PanelCard>
    </div>

    <BaseDrawer v-model="eventDrawer" :title="selectedEvent?.title || '事件详情'" :subtitle="selectedEvent?.id" width="600px">
      <template v-if="selectedEvent">
        <div class="detail-section">
          <div class="overview-drawer__status"><StatusTag :status="selectedEvent.status" :type="selectedEvent.tone" /><span class="muted">{{ isRealMode ? '真实事件' : 'DEMO' }} {{ selectedEvent.time }} 收报</span></div>
          <dl class="description-grid">
            <div class="description-item"><dt>来源</dt><dd>{{ selectedEvent.source }}</dd></div>
            <div class="description-item"><dt>请求 ID</dt><dd class="code-text">{{ selectedEvent.requestId }}</dd></div>
          </dl>
        </div>
        <div class="detail-section">
          <h3>事件说明</h3>
          <p class="overview-detail-copy">{{ selectedEvent.detail }}</p>
        </div>
        <ElAlert :title="isRealMode ? '事件来自真实管理 API；外部副作用仍以对应证据为准' : '原型事件不代表真实 Agent 或外部存储插件接口回执'" type="info" :closable="false" show-icon />
      </template>
      <template #footer>
        <ElButton :icon="Document" @click="selectedEvent && copyText(selectedEvent.requestId, '请求 ID')">复制请求 ID</ElButton>
        <ElButton type="primary" @click="enterEventSource">进入来源详情</ElButton>
      </template>
    </BaseDrawer>
  </div>
</template>

<style scoped>
.overview-load-error { margin-bottom: 20px; }
.overview-trend__latest { display: flex; align-items: baseline; justify-content: space-between; gap: 16px; margin-bottom: 8px; color: var(--muted); font-size: 13px; }
.overview-trend__latest strong { color: var(--ink); font-size: 20px; font-variant-numeric: tabular-nums; }
.overview-trend__legend { display: flex; align-items: center; gap: 8px; padding-top: 12px; color: var(--muted); border-top: 1px solid var(--line); font-size: 12px; }
.overview-trend__icon { width: 16px; height: 16px; color: var(--accent); }
.overview-event { display: block; width: 100%; padding: 0; border: 0; background: transparent; cursor: pointer; text-align: left; }
.event-list { align-self: stretch; width: 100%; max-height: 340px; overflow-y: auto; padding-right: 6px; text-align: left; }
.overview-event:hover strong { color: var(--accent); }
.overview-event__source { display: block; margin-top: 4px; color: var(--ink-secondary); font-size: 12px; }
.overview-drawer__status { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 20px; }
.overview-detail-copy { color: var(--ink-secondary); line-height: 1.7; }
@media (max-width: 767px) {
  .risk-item { flex-wrap: wrap; }
  .risk-item__action { margin-left: 20px; }
}
</style>
