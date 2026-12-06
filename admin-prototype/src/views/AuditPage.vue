<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import { useMediaQuery } from '../composables/useMediaQuery'
import {
  Download,
  Refresh,
} from '@element-plus/icons-vue'
import PageHeader from '../components/PageHeader.vue'
import PanelCard from '../components/PanelCard.vue'
import StatusTag from '../components/StatusTag.vue'
import TableToolbar from '../components/TableToolbar.vue'
import BaseDrawer from '../components/BaseDrawer.vue'
import { copyText, downloadCsv, mockSuccess } from '../utils/prototype'
import { isRealMode } from '../config/runtime'
import { apiFetch } from '../services/api'
import { statusLabel } from '../utils/status-label'

type AuditResult = '成功' | '失败' | '已拒绝' | '处理中'

interface AuditEvent {
  id: string
  time: string
  operator?: string
  ownerUser?: string
  actor: string
  actorId: string
  action: string
  actionGroup: string
  resource: string
  resourceType: string
  result: AuditResult
  requestId: string
  sessionId: string
  ip: string
  org: string
  summary: string
  before: Record<string, string>
  after: Record<string, string>
  chain: string[]
  previousHash: string
  eventHash: string
}

interface AuditSummary {
  total: number
  failures: number
  sensitive: number
}

interface ChainStatus {
  status: string
  checkedAt: string
  message: string
  headHash?: string
}

interface AuditResponse {
  items: AuditEvent[]
  summary: AuditSummary
  chainStatus: ChainStatus
}

const events = ref<AuditEvent[]>(isRealMode ? [] : [
  {
    id: 'DEMO-EVT-9018', time: '2026-11-16 16:22:18', actor: '陈* / 演示管理员', actorId: 'usr_demo_01',
    action: '修改保留策略', actionGroup: '配置变更', resource: 'DEMO-TASK-官网数据库', resourceType: '备份任务', result: '成功',
    requestId: 'req_demo_8f1a29', sessionId: 'ses_demo_•••71', ip: '10.24.*.*', org: 'DEMO-默认组织',
    summary: '最近合格版本由 5 份调整为 7 份；不触发远端物理删除。',
    before: { retainQualified: '5', retentionDays: '30', remoteDelete: 'false', credential: '••••••' },
    after: { retainQualified: '7', retentionDays: '30', remoteDelete: 'false', credential: '••••••' },
    chain: ['DEMO-EVT-9017', 'DEMO-EVT-9016'], previousHash: 'sha256:91a0…c841', eventHash: 'sha256:0f71…a92d',
  },
  {
    id: 'DEMO-EVT-9017', time: '2026-11-16 16:20:04', actor: '系统 / 保留 Worker', actorId: 'svc_demo_retention',
    action: '重算保留预览', actionGroup: '清理保护', resource: 'DEMO-PREVIEW-1616', resourceType: '保留预览', result: '成功',
    requestId: 'req_demo_8f1a10', sessionId: 'svc_demo_•••02', ip: '内部任务', org: 'DEMO-默认组织',
    summary: '生成逻辑过期候选 3 份；未创建物理删除计划。',
    before: { previewVersion: '15', candidateCount: '2', deletePlan: 'null' },
    after: { previewVersion: '16', candidateCount: '3', deletePlan: 'null' },
    chain: ['DEMO-EVT-9016'], previousHash: 'sha256:119c…80b2', eventHash: 'sha256:91a0…c841',
  },
  {
    id: 'DEMO-EVT-9016', time: '2026-11-16 16:18:42', actor: '周* / 恢复操作员', actorId: 'usr_demo_07',
    action: '申请暂存恢复', actionGroup: '恢复操作', resource: 'DEMO-SET-71C4', resourceType: '备份集', result: '处理中',
    requestId: 'req_demo_8f19dd', sessionId: 'ses_demo_•••38', ip: '172.18.*.*', org: 'DEMO-默认组织',
    summary: '恢复目标为独立暂存目录；MFA 校验通过，未覆盖生产路径。',
    before: { restoreJob: 'null', productionOverwrite: 'false', mfa: 'pending' },
    after: { restoreJob: 'DEMO-RESTORE-031', productionOverwrite: 'false', mfa: 'passed' },
    chain: ['DEMO-EVT-9015'], previousHash: 'sha256:73dd…a018', eventHash: 'sha256:119c…80b2',
  },
  {
    id: 'DEMO-EVT-9015', time: '2026-11-16 16:11:09', actor: '王* / 节点管理员', actorId: 'usr_demo_03',
    action: '禁用节点', actionGroup: '节点管理', resource: 'DEMO-NODE-华南-02', resourceType: '备份节点', result: '失败',
    requestId: 'req_demo_8f180a', sessionId: 'ses_demo_•••19', ip: '10.24.*.*', org: 'DEMO-默认组织',
    summary: '节点当前离线，软件撤销无法即时下发；操作转为等待租约收敛。',
    before: { nodeState: 'offline-unknown', desiredState: 'enabled', lease: 'valid' },
    after: { nodeState: 'offline-unknown', desiredState: 'disable-pending', lease: 'valid' },
    chain: [], previousHash: 'sha256:4a10…c912', eventHash: 'sha256:73dd…a018',
  },
  {
    id: 'DEMO-EVT-9014', time: '2026-11-16 15:58:31', actor: '外部会话 / 未知主体', actorId: 'anon_demo',
    action: '导出审计记录', actionGroup: '登录认证', resource: 'DEMO-AUDIT-EXPORT', resourceType: '审计导出', result: '已拒绝',
    requestId: 'req_demo_8f16b2', sessionId: 'anon', ip: '203.0.*.*', org: '未知组织',
    summary: '权限校验失败，未生成 CSV；来源地址已脱敏。',
    before: { permission: 'unverified', exportCreated: 'false' },
    after: { permission: 'denied', exportCreated: 'false', reason: 'audit:export missing' },
    chain: [], previousHash: 'sha256:812e…f41a', eventHash: 'sha256:4a10…c912',
  },
  {
    id: 'DEMO-EVT-9013', time: '2026-11-16 15:42:16', actor: '林* / 存储管理员', actorId: 'usr_demo_05',
    action: '刷新存储授权', actionGroup: '授权管理', resource: 'DEMO-ACC-存储账号-02', resourceType: '存储账号', result: '成功',
    requestId: 'req_demo_8f14ca', sessionId: 'ses_demo_•••52', ip: '10.24.*.*', org: 'DEMO-默认组织',
    summary: '凭据代数由 10 更新为 11；原始令牌不进入审计载荷。',
    before: { credentialGeneration: '10', refreshToken: '••••••', authState: 'expiring' },
    after: { credentialGeneration: '11', refreshToken: '••••••', authState: 'healthy' },
    chain: [], previousHash: 'sha256:031c…e881', eventHash: 'sha256:812e…f41a',
  },
  {
    id: 'DEMO-EVT-9012', time: '2026-11-16 15:30:02', actor: '陈* / 演示管理员', actorId: 'usr_demo_01',
    action: '锁定备份版本', actionGroup: '清理保护', resource: 'DEMO-SET-8A19', resourceType: '备份集', result: '成功',
    requestId: 'req_demo_8f12ef', sessionId: 'ses_demo_•••71', ip: '10.24.*.*', org: 'DEMO-默认组织',
    summary: '加入手动保护集合，不改变远端对象状态。',
    before: { manualLock: 'false', objectDeleted: 'false' },
    after: { manualLock: 'true', objectDeleted: 'false', actorNote: 'DEMO 审计复核' },
    chain: [], previousHash: 'sha256:712a…bd20', eventHash: 'sha256:031c…e881',
  },
])

const isMobile = useMediaQuery('(max-width: 767px)')
const search = ref('')
const actionFilter = ref('全部动作')
const resultFilter = ref('全部结果')
const dateRange = ref<string[]>([])
const currentPage = ref(1)
const pageSize = 5
const refreshing = ref(false)
const verifying = ref(false)
const exporting = ref(false)
const selected = ref<AuditEvent | null>(null)
const drawerVisible = ref(false)
const detailTab = ref('diff')
const exportVisible = ref(false)
const summary = ref<AuditSummary | null>(null)
const chainStatus = ref<ChainStatus>(isRealMode
  ? { status: '加载中', checkedAt: '', message: '正在读取真实审计链状态。' }
  : {
      status: '完整',
      checkedAt: '2026-11-16 16:25 · DEMO',
      message: 'DEMO 序号连续、前序摘要匹配；不代表真实防篡改存储。',
      headHash: 'sha256:0f71…a92d',
    })
const errorMessage = ref('')
let requestSequence = 0

const filteredEvents = computed(() => {
  if (isRealMode) return events.value
  const keyword = search.value.trim().toLowerCase()
  return events.value.filter((item) => {
    const matchesKeyword = !keyword || `${item.id} ${item.actor} ${item.actorId} ${item.action} ${item.resource} ${item.requestId}`.toLowerCase().includes(keyword)
    const matchesAction = actionFilter.value === '全部动作' || item.actionGroup === actionFilter.value
    const matchesResult = resultFilter.value === '全部结果' || item.result === resultFilter.value
    const date = item.time.slice(0, 10)
    const matchesStart = !dateRange.value[0] || date >= dateRange.value[0]
    const matchesEnd = !dateRange.value[1] || date <= dateRange.value[1]
    return matchesKeyword && matchesAction && matchesResult && matchesStart && matchesEnd
  })
})
const pagedEvents = computed(() => isRealMode
  ? events.value
  : filteredEvents.value.slice((currentPage.value - 1) * pageSize, currentPage.value * pageSize))
const totalEvents = computed(() => isRealMode ? summary.value?.total ?? 0 : filteredEvents.value.length)
const chainIsHealthy = computed(() => /完整|通过|healthy|valid/i.test(chainStatus.value.status)
  && !/不完整|未通过|失败|异常|缺口|broken|invalid/i.test(chainStatus.value.status))
const chainStatusType = computed(() => {
  if (/不完整|未通过|失败|异常|缺口|broken|invalid|failed/i.test(chainStatus.value.status)) return 'danger' as const
  if (chainIsHealthy.value) return 'success' as const
  return 'warning' as const
})
const chainStatusLabel = computed(() => statusLabel(chainStatus.value.status))
const diffRows = computed(() => {
  if (!selected.value) return []
  const keys = [...new Set([...Object.keys(selected.value.before), ...Object.keys(selected.value.after)])]
  return keys.map(key => {
    const before = selected.value?.before[key] ?? '—'
    const after = selected.value?.after[key] ?? '—'
    return { key, before, after, changed: before !== after }
  })
})
const relatedEvents = computed(() => {
  if (!selected.value) return []
  return selected.value.chain.map(id => events.value.find(item => item.id === id)).filter((item): item is AuditEvent => Boolean(item))
})

watch([search, actionFilter, resultFilter, dateRange], () => {
  if (currentPage.value !== 1) {
    currentPage.value = 1
    return
  }
  if (isRealMode) void loadAudit()
})
watch(currentPage, () => {
  if (isRealMode) void loadAudit()
})

onMounted(() => {
  if (!isRealMode) return
  events.value = []
  summary.value = null
  selected.value = null
  chainStatus.value = { status: '加载中', checkedAt: '', message: '正在读取真实审计链状态。' }
  void loadAudit()
})

function resultType(result: AuditResult) {
  if (result === '成功') return 'success' as const
  if (result === '失败' || result === '已拒绝') return 'danger' as const
  return 'primary' as const
}

function openDetail(item: AuditEvent) {
  selected.value = item
  detailTab.value = 'diff'
  drawerVisible.value = true
}

function resetFilters() {
  search.value = ''
  actionFilter.value = '全部动作'
  resultFilter.value = '全部结果'
  dateRange.value = []
}

function auditFilters(includePage: boolean) {
  const filters: Record<string, string | number> = {}
  if (search.value.trim()) filters.search = search.value.trim()
  if (actionFilter.value !== '全部动作') filters.action = actionFilter.value
  if (resultFilter.value !== '全部结果') filters.result = resultFilter.value
  if (dateRange.value[0]) filters.start = dateRange.value[0]
  if (dateRange.value[1]) filters.end = dateRange.value[1]
  if (includePage) filters.page = currentPage.value
  return filters
}

async function loadAudit(notify = false) {
  if (!isRealMode) {
    refreshing.value = true
    window.setTimeout(() => {
      refreshing.value = false
      mockSuccess('审计事件已刷新')
    }, 500)
    return
  }
  const request = ++requestSequence
  refreshing.value = true
  errorMessage.value = ''
  try {
    const params = new URLSearchParams()
    Object.entries(auditFilters(true)).forEach(([key, value]) => params.set(key, String(value)))
    const response = await apiFetch<AuditResponse>(`/api/admin/v1/audit?${params.toString()}`)
    if (request !== requestSequence) return
    events.value = response.items
    summary.value = response.summary
    chainStatus.value = response.chainStatus
    if (notify) ElMessage.success('已刷新真实审计事件')
  } catch (error) {
    if (request === requestSequence) {
      errorMessage.value = error instanceof Error ? error.message : '真实审计事件加载失败。'
      if (notify) ElMessage.error(errorMessage.value)
    }
  } finally {
    if (request === requestSequence) refreshing.value = false
  }
}

function refreshList() {
  void loadAudit(true)
}

async function verifyIntegrity() {
  if (!isRealMode) {
    verifying.value = true
    window.setTimeout(() => {
      verifying.value = false
      chainStatus.value = {
        status: '完整', checkedAt: '2026-11-16 16:45 · DEMO',
        message: 'DEMO 审计链完整，未发现序号缺口。', headHash: 'sha256:0f71…a92d',
      }
      mockSuccess('审计链完整，未发现序号缺口')
    }, 650)
    return
  }
  if (verifying.value) return
  verifying.value = true
  errorMessage.value = ''
  try {
    const response = await apiFetch<ChainStatus | { chainStatus: ChainStatus }>('/api/admin/v1/audit/integrity', { method: 'POST' })
    const result = 'chainStatus' in response ? response.chainStatus : response
    if (!result || typeof result.status !== 'string') throw new Error('完整性校验响应缺少 chainStatus。')
    chainStatus.value = result
    if (result.status === 'VALID') ElMessage.success(result.message || '审计链完整性校验已完成')
    else ElMessage.error(result.message || '审计链完整性校验未通过')
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '审计链完整性校验失败。'
    ElMessage.error(errorMessage.value)
  } finally {
    verifying.value = false
  }
}

async function exportCsv() {
  if (!isRealMode) {
    downloadCsv('DEMO-安全审计-脱敏.csv', ['事件ID', '时间', '主体', '动作', '资源', '结果', '请求ID', '来源'], filteredEvents.value.map(item => [
      item.id, item.time, item.actor, item.action, item.resource, item.result, item.requestId, item.ip,
    ]))
    exportVisible.value = false
    return
  }
  if (exporting.value || !totalEvents.value) return
  exporting.value = true
  errorMessage.value = ''
  try {
    const response = await apiFetch<{ csv: string }>('/api/admin/v1/audit/export', {
      method: 'POST',
      json: auditFilters(false),
    })
    if (typeof response.csv !== 'string') throw new Error('审计导出响应缺少 csv。')
    const blob = new Blob([response.csv], { type: 'text/csv;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = '安全审计-脱敏.csv'
    link.click()
    URL.revokeObjectURL(url)
    exportVisible.value = false
    ElMessage.success('已导出服务端生成的脱敏审计 CSV')
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '审计 CSV 导出失败。'
    ElMessage.error(errorMessage.value)
  } finally {
    exporting.value = false
  }
}
</script>

<template>
  <div>
    <PageHeader title="安全审计">
      <template #badge><StatusTag :status="isRealMode ? 'REAL · 只读审计' : 'DEMO · 只读审计'" type="info" /></template>
      <template #actions>
        <ElButton :icon="Refresh" :loading="verifying" @click="verifyIntegrity">验证完整性</ElButton>
        <ElButton type="primary" :icon="Download" @click="exportVisible = true">导出脱敏 CSV</ElButton>
      </template>
    </PageHeader>

    <ElAlert v-if="isRealMode && errorMessage" type="error" show-icon :closable="false" class="integrity-panel" :title="errorMessage" />

    <PanelCard flush class="table-panel">
      <TableToolbar v-model:search="search" placeholder="搜索主体、资源、事件或请求 ID" :refreshing="refreshing" @refresh="refreshList">
        <template #filters>
          <ElSelect v-model="actionFilter" aria-label="按动作类型筛选">
            <ElOption v-for="action in ['全部动作', '登录认证', '配置变更', '恢复操作', '节点管理', '授权管理', '清理保护']" :key="action" :label="action" :value="action" />
          </ElSelect>
          <ElSelect v-model="resultFilter" aria-label="按结果筛选">
            <ElOption v-for="result in ['全部结果', '成功', '失败', '已拒绝', '处理中']" :key="result" :label="result" :value="result" />
          </ElSelect>
          <ElDatePicker v-model="dateRange" type="daterange" value-format="YYYY-MM-DD" start-placeholder="开始日期" end-placeholder="结束日期" range-separator="至" class="date-filter" aria-label="按日期范围筛选" />
        </template>
        <template #actions><ElButton @click="resetFilters">重置筛选</ElButton></template>
      </TableToolbar>

      <ElTable v-loading="isRealMode && refreshing" :data="pagedEvents" row-key="id">
        <ElTableColumn label="时间" width="170"><template #default="{ row }"><span class="cell-main numeric">{{ row.time }}</span></template></ElTableColumn>
        <ElTableColumn label="操作者" min-width="140" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ row.operator || row.actor }}</span></template></ElTableColumn>
        <ElTableColumn label="所属用户" min-width="140" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ row.ownerUser || row.org || '—' }}</span></template></ElTableColumn>
        <ElTableColumn label="动作" min-width="130" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ row.action }}</span></template></ElTableColumn>
        <ElTableColumn label="资源" min-width="180" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ row.resource }}</span></template></ElTableColumn>
        <ElTableColumn label="结果" width="90"><template #default="{ row }"><StatusTag :status="row.result" :type="resultType(row.result)" /></template></ElTableColumn>
        <ElTableColumn label="请求 ID" min-width="150" show-overflow-tooltip><template #default="{ row }"><code class="code-text">{{ row.requestId }}</code></template></ElTableColumn>
        <ElTableColumn label="操作" width="85" :fixed="isMobile ? false : 'right'"><template #default="{ row }"><div class="table-actions"><ElButton text type="primary" @click="openDetail(row)">详情</ElButton></div></template></ElTableColumn>
        <template #empty><ElEmpty :description="isRealMode && errorMessage ? '审计事件加载失败，请根据上方错误处理后重试' : '当前组合筛选下没有审计事件'" /></template>
      </ElTable>
      <div class="pagination-bar">
        <span>筛选结果 {{ totalEvents }} 条 · 导出遵循相同筛选条件</span>
        <ElPagination v-model:current-page="currentPage" :page-size="pageSize" :total="totalEvents" layout="prev, pager, next" background />
      </div>
    </PanelCard>

    <BaseDrawer v-model="drawerVisible" :title="selected?.action || '审计详情'" :subtitle="selected ? `${selected.id} · ${selected.time}` : ''" width="680px">
      <template v-if="selected">
        <div class="drawer-summary">
          <StatusTag :status="selected.result" :type="resultType(selected.result)" />
          <p>{{ selected.summary }}</p>
        </div>
        <dl class="description-grid detail-section">
          <div class="description-item"><dt>操作主体</dt><dd>{{ selected.actor }}</dd></div>
          <div class="description-item"><dt>组织</dt><dd>{{ selected.org }}</dd></div>
          <div class="description-item"><dt>资源</dt><dd>{{ selected.resource }}</dd></div>
          <div class="description-item"><dt>来源 / 会话</dt><dd>{{ selected.ip }} / {{ selected.sessionId }}</dd></div>
          <div class="description-item"><dt>请求 ID</dt><dd class="code-text">{{ selected.requestId }}</dd></div>
          <div class="description-item"><dt>事件 ID</dt><dd class="code-text">{{ selected.id }}</dd></div>
        </dl>

        <ElTabs v-model="detailTab" class="detail-section">
          <ElTabPane label="JSON 差异" name="diff">
            <div class="redaction-note">{{ isRealMode ? '敏感字段仅展示服务端返回的脱敏前后载荷；前端不读取原始凭据。' : '敏感字段仅显示掩码；差异由 DEMO 前后载荷生成。' }}</div>
            <ElTable :data="diffRows" size="small">
              <ElTableColumn prop="key" label="字段" min-width="160" />
              <ElTableColumn label="变更前" min-width="145"><template #default="{ row }"><code :class="{ 'diff-old': row.changed }">{{ row.before }}</code></template></ElTableColumn>
              <ElTableColumn label="变更后" min-width="145"><template #default="{ row }"><code :class="{ 'diff-new': row.changed }">{{ row.after }}</code></template></ElTableColumn>
            </ElTable>
            <div class="json-grid">
              <section><h4>变更前 JSON</h4><pre class="code-block">{{ JSON.stringify(selected.before, null, 2) }}</pre></section>
              <section><h4>变更后 JSON</h4><pre class="code-block">{{ JSON.stringify(selected.after, null, 2) }}</pre></section>
            </div>
          </ElTabPane>
          <ElTabPane :label="`关联链 (${relatedEvents.length})`" name="chain">
            <div v-if="relatedEvents.length" class="chain-list">
              <article v-for="(item, index) in relatedEvents" :key="item.id" class="chain-item">
                <span class="chain-node"><Connection :size="15" /></span>
                <div><strong>{{ item.action }}</strong><p>{{ item.summary }}</p><span class="code-text">{{ item.id }} · {{ item.requestId }}</span></div>
                <ElButton text type="primary" @click="openDetail(item)">查看事件</ElButton>
                <span v-if="index < relatedEvents.length - 1" class="chain-line" aria-hidden="true" />
              </article>
            </div>
            <ElEmpty v-else :description="isRealMode && selected.chain.length ? '关联事件不在当前分页结果中' : '该事件是关联链起点，没有更早事件'" />
          </ElTabPane>
          <ElTabPane label="完整性证据" name="integrity">
            <dl class="description-grid">
              <div class="description-item"><dt>前序事件摘要</dt><dd class="code-text">{{ selected.previousHash }}</dd></div>
              <div class="description-item"><dt>当前事件摘要</dt><dd class="code-text">{{ selected.eventHash }}</dd></div>
              <div class="description-item"><dt>链接规则</dt><dd>SHA-256(previousHash + canonicalEvent)</dd></div>
              <div class="description-item"><dt>校验结果</dt><dd><StatusTag :status="chainStatus.status" :type="chainStatusType" /></dd></div>
            </dl>
            <ElAlert type="info" :closable="false" title="审计界面只读，不提供修改、删除或补写事件入口" class="integrity-alert" />
          </ElTabPane>
        </ElTabs>
      </template>
      <template #footer>
        <ElButton @click="drawerVisible = false">关闭</ElButton>
        <ElButton v-if="selected" @click="copyText(selected.requestId, '请求 ID')">复制请求 ID</ElButton>
      </template>
    </BaseDrawer>

    <ElDialog v-model="exportVisible" title="导出脱敏审计 CSV" width="500px">
      <p class="export-copy">将导出当前组合筛选下的 <strong>{{ totalEvents }}</strong> 条{{ isRealMode ? '真实脱敏' : ' DEMO' }}事件，而不是仅当前页。</p>
      <ul class="export-list">
        <li>包含主体、动作、资源、结果、请求 ID 和脱敏来源。</li>
        <li>不包含会话原值、访问令牌、存储凭据、签名 URL 或完整文件路径。</li>
        <li>{{ isRealMode ? 'CSV 由服务端按当前筛选生成，前端只下载返回内容。' : '文件通过浏览器生成，不代表真实后端导出任务。' }}</li>
      </ul>
      <template #footer><ElButton @click="exportVisible = false">取消</ElButton><ElTooltip :disabled="totalEvents > 0" content="当前筛选没有可导出的审计事件" placement="top"><span><ElButton type="primary" :icon="Download" :disabled="!totalEvents" :loading="exporting" @click="exportCsv">确认导出</ElButton></span></ElTooltip></template>
    </ElDialog>
  </div>
</template>

<style scoped>
.integrity-panel { margin-bottom: 20px; }
.integrity-row { display: flex; align-items: center; gap: 16px; }
.integrity-icon { display: grid; place-items: center; width: 40px; height: 40px; flex: 0 0 40px; color: var(--success); background: var(--success-soft); border-radius: 8px; }
.integrity-copy { flex: 1; min-width: 0; }
.integrity-copy p { margin-top: 4px; color: var(--muted); font-size: 13px; }
.integrity-proof { display: flex; flex-direction: column; gap: 4px; }
.integrity-proof span { color: var(--muted); font-size: 12px; }
.integrity-proof code { font-family: var(--font-mono); font-size: 12px; }
.table-panel { margin-bottom: 20px; }
.date-filter { width: 250px; }
.drawer-summary { display: flex; align-items: flex-start; gap: 12px; }
.drawer-summary p { color: var(--ink-secondary); line-height: 1.6; }
.redaction-note { margin-bottom: 12px; padding: 10px 12px; color: var(--info); background: var(--info-soft); border-radius: 6px; font-size: 13px; }
.diff-old, .diff-new { display: inline-block; padding: 2px 5px; border-radius: 4px; font-family: var(--font-mono); font-size: 12px; word-break: break-all; }
.diff-old { color: var(--danger); background: var(--danger-soft); text-decoration: line-through; }
.diff-new { color: var(--success); background: var(--success-soft); }
.json-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-top: 16px; }
.json-grid h4 { margin: 0 0 8px; font-size: 13px; }
.chain-list { display: flex; flex-direction: column; }
.chain-item { position: relative; display: grid; grid-template-columns: 28px 1fr auto; gap: 12px; padding: 12px 0 20px; }
.chain-node { display: grid; place-items: center; width: 28px; height: 28px; color: var(--accent); background: var(--accent-soft); border-radius: 50%; }
.chain-item strong { font-size: 14px; }
.chain-item p { margin: 4px 0 8px; color: var(--muted); font-size: 13px; }
.chain-line { position: absolute; left: 14px; top: 42px; bottom: 0; width: 1px; background: var(--line-strong); }
.integrity-alert { margin-top: 20px; }
.export-copy { color: var(--ink-secondary); }
.export-list { margin: 16px 0 0; padding-left: 20px; color: var(--muted); line-height: 1.8; }
@media (max-width: 1279px) { .date-filter { width: 230px; } }
@media (max-width: 767px) {
  .integrity-row {
    display: grid;
    grid-template-columns: 40px minmax(0, 1fr) auto;
    grid-template-areas: "icon copy status" "icon proof proof";
    align-items: start;
  }
  .integrity-icon { grid-area: icon; }
  .integrity-copy { grid-area: copy; overflow-wrap: anywhere; }
  .integrity-proof { grid-area: proof; min-width: 0; }
  .integrity-proof code { overflow-wrap: anywhere; }
  .integrity-row > .status-tag { grid-area: status; }
  .json-grid { grid-template-columns: 1fr; }
  .chain-item { grid-template-columns: 28px 1fr; }
  .chain-item .el-button { grid-column: 2; justify-self: start; }
}
</style>
