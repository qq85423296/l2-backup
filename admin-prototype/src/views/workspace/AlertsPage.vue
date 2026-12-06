<script setup lang="ts">
import { computed, nextTick, onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import type { FormInstance, FormRules } from 'element-plus'
import {
  ChatDotRound,
  CircleCheck,
  Link,
  Message,
  Plus,
  Setting,
} from '@element-plus/icons-vue'
import PageHeader from '../../components/PageHeader.vue'
import PanelCard from '../../components/PanelCard.vue'
import StatusTag from '../../components/StatusTag.vue'
import TableToolbar from '../../components/TableToolbar.vue'
import BaseDrawer from '../../components/BaseDrawer.vue'
import { useMediaQuery } from '../../composables/useMediaQuery'
import { mockInfo, mockSuccess } from '../../utils/prototype'
import { workspaceState } from '../../stores/workspace'
import type { AlertItem, Tone } from '../../stores/workspace'
import { ElMessage, ElMessageBox } from 'element-plus'
import { isRealMode } from '../../config/runtime'
import { refreshWorkspace } from '../../stores/live'
import { apiFetch } from '../../services/api'
import {
  buildChannelBody,
  channelTypeFields,
  channelTypeLabel,
  channelTypeLabels,
  createChannel,
  deleteChannel,
  listChannels,
  testChannel as testChannelApi,
  updateChannel,
  type ChannelType,
  type NotificationChannel,
} from '../../services/channels'

const router = useRouter()
const isMobile = useMediaQuery('(max-width: 767px)')
const activeTab = ref<'events' | 'channels' | 'subscriptions'>('events')
const eventSearch = ref('')
const levelFilter = ref('全部级别')
const statusFilter = ref('全部状态')
const channelSearch = ref('')
const channelStatusFilter = ref('全部状态')
const refreshing = ref(false)
const selected = ref<AlertItem | null>(null)
const detailOpen = ref(false)
const silenceOpen = ref(false)
const silenceFormRef = ref<FormInstance>()
const silenceForm = reactive({ duration: '4', reason: '' })
const testingChannelIds = ref<string[]>([])
const retryingDeliveryIds = ref<string[]>([])
const mutatingAlertIds = ref<string[]>([])
const silenceSubmitting = ref(false)
const channelFormVisible = ref(false)
const channelFormSaving = ref(false)
const channelFormError = ref('')
const channelForm = reactive<{ id: string; name: string; type: ChannelType; config: Record<string, string> }>({ id: '', name: '', type: 'email', config: {} })
const savingSubscriptions = ref(false)
const subscriptionSavedAt = ref('尚未在本次访问中保存')

type RealChannel = NotificationChannel
type RealSubscriptions = typeof workspaceState.subscriptions
type NotificationDelivery = import('../../services/channels').NotificationDelivery
const deliveries = ref<NotificationDelivery[]>([])
const silenceRules: FormRules = {
  duration: [{ required: true, message: '请选择 DEMO 静默时长', trigger: 'change' }],
  reason: [
    { required: true, message: '请填写静默原因', trigger: 'blur' },
    { min: 6, max: 300, message: '静默原因需为 6–300 个字符', trigger: 'blur' },
  ],
}
const subscriptionOptions = [
  { key: 'success' as const, title: '备份成功' },
  { key: 'failure' as const, title: '执行失败' },
  { key: 'unknown' as const, title: '结果未知 / 离线待补报' },
  { key: 'storage' as const, title: '存储授权风险' },
  { key: 'recovery' as const, title: '恢复演练' },
]

const alerts = computed(() => workspaceState.alerts)
const statuses = computed(() => ['全部状态', ...new Set(alerts.value.map(alert => alert.status))])
const filteredAlerts = computed(() => {
  const keyword = eventSearch.value.trim().toLowerCase()
  return alerts.value.filter((alert) => {
    const matchesKeyword = !keyword || `${alert.id} ${alert.title} ${alert.source} ${alert.description} ${alert.channel}`.toLowerCase().includes(keyword)
    const matchesLevel = levelFilter.value === '全部级别' || alert.level === levelFilter.value
    const matchesStatus = statusFilter.value === '全部状态' || alert.status === statusFilter.value
    return matchesKeyword && matchesLevel && matchesStatus
  })
})
const filteredChannels = computed(() => {
  const keyword = channelSearch.value.trim().toLowerCase()
  return workspaceState.channels.filter((channel) => {
    const matchesKeyword = !keyword || `${channel.id} ${channel.name} ${channel.type} ${channel.target} ${channel.lastTest}`.toLowerCase().includes(keyword)
    const matchesStatus = channelStatusFilter.value === '全部状态' || channel.status === channelStatusFilter.value
    return matchesKeyword && matchesStatus
  })
})
const quietSummary = computed(() => {
  const start = workspaceState.subscriptions.quietStart
  const end = workspaceState.subscriptions.quietEnd
  if (start === end) return `${start}（Asia/Shanghai，全天免打扰）`
  return start < end
    ? `每天 ${start} 至 ${end}（Asia/Shanghai，同日时段）`
    : `每天 ${start} 至次日 ${end}（Asia/Shanghai，跨天时段）`
})

function realError(error: unknown, fallback: string) {
  return error instanceof Error ? error.message : fallback
}

function syncSelectedAlert() {
  if (selected.value) selected.value = workspaceState.alerts.find(item => item.id === selected.value?.id) ?? null
}

async function loadChannelsAndDeliveries() {
  const [channelItems, deliveryPage] = await Promise.all([
    listChannels(),
    apiFetch<{ items: NotificationDelivery[] }>('/api/v1/notification-deliveries'),
  ])
  workspaceState.channels = channelItems.slice()
  deliveries.value = deliveryPage.items.slice()
}

async function loadRealNotificationData() {
  await refreshWorkspace()
  const [subscriptions] = await Promise.all([
    apiFetch<RealSubscriptions>('/api/v1/notification-subscriptions'),
    loadChannelsAndDeliveries(),
  ])
  Object.assign(workspaceState.subscriptions, subscriptions)
  syncSelectedAlert()
}

async function refreshAfterMutation() {
  try {
    await loadRealNotificationData()
  } catch {
    ElMessage.warning('服务端操作已完成，但最新快照刷新失败；请稍后手动刷新')
  }
}

async function refreshChannelsAfterMutation() {
  try {
    await loadChannelsAndDeliveries()
  } catch {
    ElMessage.warning('投递已结束，但渠道或投递记录刷新失败；请稍后手动刷新')
  }
}

/** 服务端 status 已是中文（待发送/发送中/已成功/已失败）；机器码在 statusCode。 */
function deliveryStatusText(delivery: NotificationDelivery) {
  const known: Record<string, string> = { PENDING: '待发送', SENDING: '发送中', SUCCEEDED: '已成功', FAILED: '已失败' }
  return known[delivery.statusCode || ''] || delivery.status || '待发送'
}

function deliveryStatusTone(delivery: NotificationDelivery): Tone {
  const code = delivery.statusCode || ''
  if (code === 'SUCCEEDED' || delivery.status === '已成功') return 'success'
  if (code === 'FAILED' || delivery.status === '已失败') return 'danger'
  return 'info'
}

/** 平台响应摘要：从 responseExcerpt JSON 提取已脱敏的中文 summary；不展示原文。 */
function deliverySummary(delivery: NotificationDelivery) {
  try {
    const parsed = JSON.parse(delivery.responseExcerpt)
    if (parsed && typeof parsed === 'object' && typeof parsed.summary === 'string') return parsed.summary
  } catch { /* responseExcerpt 不是 JSON 时展示通用文案 */ }
  return ''
}

function eventStatusType(alert: AlertItem): Tone {
  return alert.status === '已静默' ? 'info' : alert.tone
}

function openDetail(alert: AlertItem) {
  selected.value = alert
  detailOpen.value = true
}

function openSilence(alert: AlertItem) {
  selected.value = alert
  silenceForm.duration = '4'
  silenceForm.reason = ''
  silenceOpen.value = true
  nextTick(() => silenceFormRef.value?.clearValidate())
}

function openChannelForm(channel?: RealChannel) {
  channelFormError.value = ''
  if (channel) {
    channelForm.id = channel.id
    channelForm.name = channel.name
    channelForm.type = channel.type
  } else {
    channelForm.id = ''
    channelForm.name = ''
    channelForm.type = 'email'
  }
  // 列表不返回 config/密钥；编辑时初始为空，留空表示沿用已保存值。
  const fields = channelTypeFields[channelForm.type] || []
  channelForm.config = Object.fromEntries(fields.map(field => [field.key, '']))
  channelFormVisible.value = true
}
function channelFieldList() {
  return channelTypeFields[channelForm.type] || []
}
async function saveChannelForm() {
  if (channelFormSaving.value) return
  const name = channelForm.name.trim()
  if (!name) { channelFormError.value = '请填写渠道名称'; return }
  const config: Record<string, string> = {}
  const isNew = !channelForm.id
  for (const field of channelFieldList()) {
    const value = (channelForm.config[field.key] || '').trim()
    if (field.required && !value && (isNew || field.key !== 'to')) {
      if (isNew) { channelFormError.value = `请填写${field.label}`; return }
    }
    config[field.key] = value
  }
  channelFormSaving.value = true
  channelFormError.value = ''
  try {
    if (isRealMode) {
      const body = buildChannelBody(name, channelForm.type, config)
      if (channelForm.id) await updateChannel(channelForm.id, body)
      else await createChannel(body)
    }
    channelFormVisible.value = false
    if (isRealMode) ElMessage.success(channelForm.id ? '通知渠道已更新' : '通知渠道已创建')
    else mockSuccess('已保存 DEMO 渠道')
    await refreshChannelsAfterMutation()
  } catch (error) {
    channelFormError.value = realError(error, '保存通知渠道失败')
  } finally {
    channelFormSaving.value = false
  }
}
async function removeChannel(channel: RealChannel) {
  try {
    await ElMessageBox.confirm(`删除渠道「${channel.name}」？历史投递记录保留。`, '删除渠道', { type: 'warning', confirmButtonText: '删除', cancelButtonText: '取消' })
  } catch { return }
  try {
    if (isRealMode) await deleteChannel(channel.id)
    else workspaceState.channels = workspaceState.channels.filter(item => item.id !== channel.id)
    if (isRealMode) ElMessage.success('通知渠道已删除')
    else mockSuccess('已删除 DEMO 渠道')
    await refreshChannelsAfterMutation()
  } catch (error) {
    ElMessage.error(realError(error, '删除通知渠道失败'))
  }
}

function formatDemoDeadline(hours: number) {
  const date = new Date(new Date('2026-11-17T09:48:00+08:00').getTime() + hours * 60 * 60 * 1000)
  const parts = new Intl.DateTimeFormat('zh-CN', {
    timeZone: 'Asia/Shanghai', year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
  }).formatToParts(date)
  const value = (type: Intl.DateTimeFormatPartTypes) => parts.find(part => part.type === type)?.value ?? ''
  return `${value('year')}-${value('month')}-${value('day')} ${value('hour')}:${value('minute')}`
}

async function submitSilence() {
  const alert = selected.value
  if (!alert || !silenceFormRef.value || silenceSubmitting.value) return
  const valid = await silenceFormRef.value.validate().catch(() => false)
  if (!valid) return
  const hours = Number(silenceForm.duration)
  if (isRealMode) {
    silenceSubmitting.value = true
    try {
      const result = await apiFetch<{ alert: AlertItem }>(`/api/v1/alerts/${encodeURIComponent(alert.id)}/silence`, {
        method: 'POST',
        json: { durationHours: hours, reason: silenceForm.reason.trim() },
      })
      const current = workspaceState.alerts.find(item => item.id === alert.id)
      if (current) Object.assign(current, result.alert)
      selected.value = current ?? result.alert
      silenceOpen.value = false
      await refreshAfterMutation()
      ElMessage.success(`已真实静默 ${hours} 小时，截止时间与原因已持久化`)
    } catch (error) {
      ElMessage.error(realError(error, '保存真实告警静默失败'))
    } finally {
      silenceSubmitting.value = false
    }
    return
  }
  if (alert.status !== '已静默') alert.statusBeforeSilence = alert.status
  alert.silencedUntil = formatDemoDeadline(hours)
  alert.silenceReason = silenceForm.reason.trim()
  alert.status = '已静默'
  silenceOpen.value = false
  mockSuccess(`已记录 ${hours} 小时 DEMO 静默，未修改真实通知调度`)
}

async function removeSilence(alert: AlertItem) {
  if (isRealMode) {
    if (mutatingAlertIds.value.includes(alert.id)) return
    mutatingAlertIds.value.push(alert.id)
    try {
      const result = await apiFetch<{ alert: AlertItem }>(`/api/v1/alerts/${encodeURIComponent(alert.id)}/silence`, {
        method: 'DELETE',
      })
      const current = workspaceState.alerts.find(item => item.id === alert.id)
      if (current) Object.assign(current, result.alert)
      selected.value = current ?? result.alert
      await refreshAfterMutation()
      ElMessage.success('已解除真实静默并恢复告警原状态')
    } catch (error) {
      ElMessage.error(realError(error, '解除真实告警静默失败'))
    } finally {
      mutatingAlertIds.value = mutatingAlertIds.value.filter(id => id !== alert.id)
    }
    return
  }
  alert.status = alert.statusBeforeSilence || '未处理'
  alert.statusBeforeSilence = ''
  alert.silencedUntil = ''
  alert.silenceReason = ''
  mockSuccess('已解除 DEMO 静默并恢复原事件状态，未触发真实通知')
}

function openSource(alert: AlertItem) {
  detailOpen.value = false
  router.push(alert.route)
}

async function testChannel(channel: RealChannel) {
  if (testingChannelIds.value.includes(channel.id)) return
  testingChannelIds.value.push(channel.id)
  if (!isRealMode) {
    window.setTimeout(() => {
      channel.lastTest = '2026-11-17 09:48（DEMO 模拟测试）'
      testingChannelIds.value = testingChannelIds.value.filter(id => id !== channel.id)
      mockSuccess(`已更新「${channel.name}」的模拟测试时间；未发送真实邮件或 Webhook`)
    }, 650)
    return
  }
  try {
    const delivery = await testChannelApi(channel.id)
    await refreshChannelsAfterMutation()
    if (delivery.statusCode === 'SUCCEEDED') ElMessage.success(`「${channel.name}」真实投递成功，投递记录已保存`)
    else ElMessage.error(delivery.errorMessage || deliverySummary(delivery) || '真实投递失败，失败记录已保存')
  } catch (error) {
    ElMessage.error(realError(error, '真实渠道测试失败；如已创建投递记录，可在下方重试'))
    await loadChannelsAndDeliveries().catch(() => {})
  } finally {
    testingChannelIds.value = testingChannelIds.value.filter(id => id !== channel.id)
  }
}

async function retryDelivery(delivery: NotificationDelivery) {
  if (retryingDeliveryIds.value.includes(delivery.id)) return
  retryingDeliveryIds.value.push(delivery.id)
  try {
    const result = await apiFetch<NotificationDelivery>(`/api/v1/notification-deliveries/${encodeURIComponent(delivery.id)}/retry`, {
      method: 'POST', json: {},
    })
    await refreshChannelsAfterMutation()
    if (result.statusCode === 'SUCCEEDED') ElMessage.success('真实重试成功，新投递记录已保存')
    else ElMessage.error(result.errorMessage || deliverySummary(result) || '真实重试失败，新失败记录已保存')
  } catch (error) {
    ElMessage.error(realError(error, '真实投递重试失败'))
    await loadChannelsAndDeliveries().catch(() => {})
  } finally {
    retryingDeliveryIds.value = retryingDeliveryIds.value.filter(id => id !== delivery.id)
  }
}

async function saveSubscriptions() {
  if (!isRealMode) {
    if (!workspaceState.subscriptions.quietStart || !workspaceState.subscriptions.quietEnd) {
      mockInfo('请完整设置 DEMO 免打扰开始与结束时间')
      return
    }
    subscriptionSavedAt.value = '2026-11-17 09:48（DEMO）'
    mockSuccess('已保存当前 DEMO 订阅展示状态；不会创建或修改真实通知任务')
    return
  }
  if (savingSubscriptions.value) return
  if (!workspaceState.subscriptions.quietStart || !workspaceState.subscriptions.quietEnd) {
    ElMessage.info('请完整设置真实免打扰开始与结束时间')
    return
  }
  savingSubscriptions.value = true
  try {
    const saved = await apiFetch<RealSubscriptions>('/api/v1/notification-subscriptions', {
      method: 'PUT',
      json: {
        success: workspaceState.subscriptions.success,
        failure: workspaceState.subscriptions.failure,
        unknown: workspaceState.subscriptions.unknown,
        storage: workspaceState.subscriptions.storage,
        recovery: workspaceState.subscriptions.recovery,
        quietStart: workspaceState.subscriptions.quietStart,
        quietEnd: workspaceState.subscriptions.quietEnd,
      },
    })
    Object.assign(workspaceState.subscriptions, saved)
    subscriptionSavedAt.value = new Date().toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai' })
    ElMessage.success('真实订阅与免打扰时段已保存')
  } catch (error) {
    ElMessage.error(realError(error, '保存真实订阅失败'))
    try {
      const current = await apiFetch<RealSubscriptions>('/api/v1/notification-subscriptions')
      Object.assign(workspaceState.subscriptions, current)
    } catch { /* 保留原始保存错误，不用第二次错误覆盖 */ }
  } finally {
    savingSubscriptions.value = false
  }
}

async function refreshCurrent() {
  if (!isRealMode) {
    refreshing.value = true
    window.setTimeout(() => {
      refreshing.value = false
      mockSuccess('已刷新本地 DEMO 视图，未请求通知服务')
    }, 450)
    return
  }
  refreshing.value = true
  try {
    await loadRealNotificationData()
    ElMessage.success('已刷新真实告警、订阅、渠道与投递记录')
  } catch (error) {
    ElMessage.error(error instanceof Error ? error.message : '刷新真实告警快照失败')
  } finally {
    refreshing.value = false
  }
}

function resetEventFilters() {
  eventSearch.value = ''
  levelFilter.value = '全部级别'
  statusFilter.value = '全部状态'
}

onMounted(() => {
  if (!isRealMode) return
  loadRealNotificationData().catch(error => {
    ElMessage.error(realError(error, '加载真实告警通知数据失败'))
  })
})
</script>

<template>
  <div class="alerts-page">
    <PageHeader title="告警通知">
      <template #actions><ElButton type="primary" :icon="Setting" @click="activeTab = 'subscriptions'">通知设置</ElButton></template>
    </PageHeader>

    <PanelCard flush>
      <ElTabs v-model="activeTab" class="page-tabs">
        <ElTabPane label="告警列表" name="events" />
        <ElTabPane label="通知渠道" name="channels" />
        <ElTabPane label="通知设置" name="subscriptions" />
      </ElTabs>

      <template v-if="activeTab === 'events'">
        <TableToolbar v-model:search="eventSearch" placeholder="搜索事件、来源、描述或通知渠道" :refreshing="refreshing" @refresh="refreshCurrent">
          <template #filters>
            <ElSelect v-model="levelFilter" aria-label="按告警级别筛选"><ElOption v-for="level in ['全部级别', '高', '中', '信息']" :key="level" :label="level" :value="level" /></ElSelect>
            <ElSelect v-model="statusFilter" aria-label="按告警状态筛选"><ElOption v-for="status in statuses" :key="status" :label="status" :value="status" /></ElSelect>
          </template>
          <template #actions><ElButton @click="resetEventFilters">重置筛选</ElButton></template>
        </TableToolbar>
        <ElTable :data="filteredAlerts" row-key="id">
          <ElTableColumn label="事件" min-width="285">
            <template #default="{ row }"><button class="text-link cell-title" @click="openDetail(row)">{{ row.title }}</button><span class="cell-sub code-text">{{ row.id }}</span></template>
          </ElTableColumn>
          <ElTableColumn prop="source" label="来源" min-width="210" show-overflow-tooltip />
          <ElTableColumn label="级别" width="85">
            <template #default="{ row }"><StatusTag :status="row.level" :type="row.tone" /></template>
          </ElTableColumn>
          <ElTableColumn prop="time" label="发生时间" width="155" />
          <ElTableColumn label="状态 / 静默" min-width="180">
            <template #default="{ row }"><StatusTag :status="row.status" :type="eventStatusType(row)" /><span v-if="row.silencedUntil" class="cell-sub">静默至 {{ row.silencedUntil }}</span></template>
          </ElTableColumn>
          <ElTableColumn label="操作" width="190" :fixed="isMobile ? false : 'right'">
            <template #default="{ row }"><div class="table-actions"><ElButton text type="primary" @click="openDetail(row)">详情</ElButton><ElButton v-if="row.status === '已静默'" text type="warning" :loading="mutatingAlertIds.includes(row.id)" @click="removeSilence(row)">解除静默</ElButton><ElButton v-else text type="primary" @click="openSilence(row)">设置静默</ElButton></div></template>
          </ElTableColumn>
          <template #empty><ElEmpty :description="isRealMode ? '当前授权与筛选下没有真实告警事件' : '当前筛选下没有 DEMO 告警事件'" /></template>
        </ElTable>
        <div class="pagination-bar"><span>共 {{ filteredAlerts.length }} 条事件</span></div>
      </template>

      <template v-else-if="activeTab === 'channels'">
        <TableToolbar v-model:search="channelSearch" placeholder="搜索渠道、目标或测试记录" :refreshing="refreshing" @refresh="refreshCurrent">
          <template #filters><ElSelect v-model="channelStatusFilter" aria-label="按渠道状态筛选"><ElOption label="全部状态" value="全部状态" /><ElOption label="已启用" value="已启用" /><ElOption label="已停用" value="已停用" /></ElSelect></template>
          <template #actions><ElButton type="primary" :icon="Plus" data-testid="add-channel" @click="openChannelForm()">新增渠道</ElButton></template>
        </TableToolbar>
        <ElTable :data="filteredChannels" row-key="id">
          <ElTableColumn label="渠道" min-width="200" show-overflow-tooltip>
            <template #default="{ row }"><span class="channel-name"><ElIcon><Message v-if="row.type === 'email'" /><ChatDotRound v-else-if="channelTypeLabel(row.type).includes('微信')" /><Link v-else /></ElIcon><span><strong>{{ row.name }}</strong></span></span></template>
          </ElTableColumn>
          <ElTableColumn label="类型" width="150"><template #default="{ row }"><span class="cell-main">{{ channelTypeLabel(row.type) }}</span></template></ElTableColumn>
          <ElTableColumn prop="target" label="目标（脱敏）" min-width="260" show-overflow-tooltip />
          <ElTableColumn label="状态" width="100"><template #default="{ row }"><StatusTag :status="row.status" :type="row.enabled === false ? 'info' : 'success'" /></template></ElTableColumn>
          <ElTableColumn prop="lastTest" label="最近投递" min-width="200" show-overflow-tooltip />
          <ElTableColumn label="操作" width="250" :fixed="isMobile ? false : 'right'">
            <template #default="{ row }"><div class="table-actions">
              <ElButton text type="primary" :loading="testingChannelIds.includes(row.id)" @click="testChannel(row)">{{ isRealMode ? '发送测试' : '模拟测试' }}</ElButton>
              <ElButton text type="primary" @click="openChannelForm(row)">编辑</ElButton>
              <ElButton text type="danger" @click="removeChannel(row)">删除</ElButton>
            </div></template>
          </ElTableColumn>
          <template #empty><ElEmpty :description="isRealMode ? '尚未配置通知渠道，点击“新增渠道”创建' : '当前筛选下没有 DEMO 通知渠道'" /></template>
        </ElTable>
        <div class="pagination-bar"><span>共 {{ filteredChannels.length }} 个渠道</span></div>

        <section v-if="isRealMode" class="delivery-section" aria-label="真实通知投递记录">
          <div class="delivery-heading"><h3>投递记录</h3><ElButton text type="primary" :loading="refreshing" @click="refreshCurrent">刷新记录</ElButton></div>
          <ElTable :data="deliveries" row-key="id">
            <ElTableColumn label="渠道 / 投递" min-width="210"><template #default="{ row }"><strong>{{ row.channelName }}</strong><span class="cell-sub code-text">{{ row.kind }} · 第 {{ row.attempt }} 次 · {{ row.id }}</span></template></ElTableColumn>
            <ElTableColumn label="状态" width="105"><template #default="{ row }"><StatusTag :status="deliveryStatusText(row)" :type="deliveryStatusTone(row)" /></template></ElTableColumn>
            <ElTableColumn label="响应" width="90"><template #default="{ row }">{{ row.responseStatus ?? '—' }}</template></ElTableColumn>
            <ElTableColumn label="结果 / 错误" min-width="240" show-overflow-tooltip><template #default="{ row }">{{ row.errorMessage || deliverySummary(row) || '已记录' }}<span v-if="row.errorCode" class="cell-sub code-text">{{ row.errorCode }}</span></template></ElTableColumn>
            <ElTableColumn prop="createdAt" label="创建时间" min-width="185" />
            <ElTableColumn label="操作" width="100" :fixed="isMobile ? false : 'right'"><template #default="{ row }"><div class="table-actions"><ElButton v-if="row.status === 'FAILED'" text type="primary" :loading="retryingDeliveryIds.includes(row.id)" @click="retryDelivery(row)">真实重试</ElButton><span v-else>—</span></div></template></ElTableColumn>
            <template #empty><ElEmpty description="尚无真实渠道测试或重试记录" /></template>
          </ElTable>
        </section>
      </template>

      <template v-else>
        <ElForm label-position="top" class="subscription-form" @submit.prevent>
          <section class="subscription-section">
            <h3>事件订阅</h3>
            <div class="subscription-list">
              <label v-for="item in subscriptionOptions" :key="item.key" class="subscription-row">
                <strong>{{ item.title }}</strong>
                <ElSwitch v-model="workspaceState.subscriptions[item.key]" :aria-label="`订阅${item.title}`" :disabled="savingSubscriptions" />
              </label>
            </div>
          </section>
          <section class="subscription-section quiet-section">
            <div class="quiet-copy"><h3>免打扰时段</h3></div>
            <div class="quiet-fields">
              <ElFormItem label="开始时间"><ElTimeSelect v-model="workspaceState.subscriptions.quietStart" start="00:00" end="23:30" step="00:30" placeholder="开始时间" :disabled="savingSubscriptions" /></ElFormItem>
              <ElFormItem label="结束时间"><ElTimeSelect v-model="workspaceState.subscriptions.quietEnd" start="00:00" end="23:30" step="00:30" placeholder="结束时间" :disabled="savingSubscriptions" /></ElFormItem>
            </div>
            <div class="quiet-summary"><CircleCheck :size="16" /> {{ quietSummary }}</div>
          </section>
          <div class="subscription-footer"><span v-if="isRealMode && subscriptionSavedAt !== '尚未在本次访问中保存'">最近保存：{{ subscriptionSavedAt }}</span><ElButton type="primary" :loading="savingSubscriptions" @click="saveSubscriptions">保存订阅</ElButton></div>
        </ElForm>
      </template>
    </PanelCard>

    <BaseDrawer v-model="detailOpen" :title="selected?.title || '告警详情'" :subtitle="selected ? `${selected.id} · ${selected.time}` : ''" width="600px">
      <template v-if="selected">
        <div class="drawer-tags"><StatusTag :status="selected.level" :type="selected.tone" /><StatusTag :status="selected.status" :type="eventStatusType(selected)" /></div>
        <p class="alert-description">{{ selected.description }}</p>
        <dl class="description-grid detail-section">
          <div class="description-item"><dt>来源</dt><dd>{{ selected.source }}</dd></div>
          <div class="description-item"><dt>通知渠道</dt><dd>{{ selected.channel }}</dd></div>
          <div class="description-item"><dt>静默截止</dt><dd>{{ selected.silencedUntil || '未设置' }}</dd></div>
        </dl>
        <section v-if="selected.silenceReason" class="detail-section"><h3>{{ isRealMode ? '真实静默原因' : 'DEMO 静默原因' }}</h3><p class="silence-reason">{{ selected.silenceReason }}</p></section>
      </template>
      <template #footer>
        <ElButton @click="detailOpen = false">关闭</ElButton>
        <ElButton v-if="selected" @click="openSource(selected)">查看关联资源</ElButton>
        <ElButton v-if="selected" type="primary" :loading="mutatingAlertIds.includes(selected.id)" @click="selected.status === '已静默' ? removeSilence(selected) : openSilence(selected)">{{ selected.status === '已静默' ? `解除${isRealMode ? '' : ' DEMO'}静默` : `设置${isRealMode ? '' : ' DEMO'}静默` }}</ElButton>
      </template>
    </BaseDrawer>

    <ElDialog v-model="silenceOpen" title="设置静默" width="540px">
      <ElForm ref="silenceFormRef" :model="silenceForm" :rules="silenceRules" label-position="top" @submit.prevent>
        <ElFormItem label="静默时长" prop="duration">
          <ElSelect v-model="silenceForm.duration" class="full-width"><ElOption label="1 小时" value="1" /><ElOption label="4 小时" value="4" /><ElOption label="24 小时" value="24" /><ElOption label="7 天" value="168" /></ElSelect>
        </ElFormItem>
        <ElFormItem label="静默原因（必填）" prop="reason"><ElInput v-model="silenceForm.reason" type="textarea" :rows="4" maxlength="300" show-word-limit placeholder="说明为什么暂时静默，以及后续由谁跟进" /></ElFormItem>
      </ElForm>
      <template #footer><ElButton @click="silenceOpen = false">取消</ElButton><ElButton type="primary" :loading="silenceSubmitting" @click="submitSilence">保存静默</ElButton></template>
    </ElDialog>

    <ElDialog v-model="channelFormVisible" :title="channelForm.id ? `编辑渠道 · ${channelForm.name}` : '新增通知渠道'" :width="isMobile ? '94%' : '560px'" :close-on-click-modal="false" class="channel-form-dialog">
      <ElForm label-position="top" @submit.prevent="saveChannelForm">
        <ElFormItem label="渠道名称" required><ElInput v-model="channelForm.name" maxlength="80" :disabled="channelFormSaving" placeholder="例如：值班邮箱" /></ElFormItem>
        <ElFormItem label="渠道类型" required>
          <ElSelect v-model="channelForm.type" class="full-width" :disabled="channelFormSaving || Boolean(channelForm.id)" aria-label="渠道类型">
            <ElOption v-for="(label, type) in channelTypeLabels" :key="type" :label="label" :value="type" />
          </ElSelect>
        </ElFormItem>
        <ElFormItem v-if="channelForm.type === 'webhook'" label="Webhook 地址" required>
          <ElInput v-model="channelForm.config.url" :disabled="channelFormSaving" placeholder="https://ops.example.cn/hooks/backup" autocomplete="off" />
        </ElFormItem>
        <ElFormItem v-for="field in channelFieldList()" :key="field.key" :label="field.label" :required="field.required">
          <ElInput v-model="channelForm.config[field.key]" :type="field.secret ? 'password' : 'text'" :disabled="channelFormSaving" :placeholder="field.placeholder" autocomplete="off" />
        </ElFormItem>
      </ElForm>
      <ElAlert v-if="channelForm.id" type="info" :closable="false" show-icon title="敏感字段留空表示沿用服务端已保存的值；界面不回显任何密钥。" />
      <ElAlert v-if="channelFormError" :title="channelFormError" type="error" :closable="false" show-icon />
      <template #footer><ElButton :disabled="channelFormSaving" @click="channelFormVisible = false">取消</ElButton><ElButton type="primary" :loading="channelFormSaving" data-testid="save-channel" @click="saveChannelForm">保存渠道</ElButton></template>
    </ElDialog>
  </div>
</template>

<style scoped>
.page-alert { margin-bottom: 20px; }
.page-tabs { padding: 0 20px; border-bottom: 1px solid var(--line); }
.page-tabs :deep(.el-tabs__header) { margin: 0; }
.page-tabs :deep(.el-tabs__nav-wrap::after) { display: none; }
.channel-name { display: flex; align-items: center; gap: 10px; }
.channel-name > .el-icon { width: 32px; height: 32px; color: var(--info); background: var(--info-soft); border-radius: 7px; }
.channel-name strong, .channel-name small { display: block; }
.channel-name strong { color: var(--ink); font-weight: 500; }
.channel-name small { margin-top: 3px; color: var(--muted); }
.delivery-section { padding: 20px; border-top: 1px solid var(--line); }
.delivery-heading { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; margin-bottom: 12px; }
.delivery-heading h3 { font-size: 14px; }
.delivery-heading p { margin-top: 5px; color: var(--muted); font-size: 13px; line-height: 1.65; }
.delivery-section strong { color: var(--ink); font-weight: 500; }
.subscription-form { padding: 0 20px; }
.subscription-section { padding: 20px 0; border-bottom: 1px solid var(--line); }
.subscription-section h3 { font-size: 14px; }
.subscription-section > p, .quiet-copy p { margin-top: 5px; color: var(--muted); font-size: 13px; line-height: 1.65; }
.subscription-list { margin-top: 12px; }
.subscription-row { display: flex; align-items: center; justify-content: space-between; gap: 20px; padding: 12px 0; border-bottom: 1px solid #edf0f2; cursor: pointer; }
.subscription-row:last-child { border-bottom: 0; }
.subscription-row strong, .subscription-row small { display: block; }
.subscription-row strong { font-weight: 500; }
.subscription-row small { margin-top: 3px; color: var(--muted); font-size: 13px; }
.quiet-section { display: grid; grid-template-columns: minmax(0, 1fr) minmax(300px, .8fr); gap: 12px 32px; }
.quiet-fields { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
.quiet-fields :deep(.el-select) { width: 100%; }
.quiet-summary { grid-column: 2; display: flex; align-items: center; gap: 6px; color: var(--info); font-size: 12px; }
.subscription-footer { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 16px 0; color: var(--muted); font-size: 13px; }
.drawer-tags { display: flex; gap: 8px; }
.alert-description { margin-top: 16px; color: var(--ink-secondary); line-height: 1.7; }
.silence-reason { color: var(--ink-secondary); line-height: 1.7; white-space: pre-wrap; }
.dialog-alert { margin-bottom: 20px; }
.full-width { width: 100%; }
.demo-time-note { color: var(--muted); font-size: 12px; }
@media (max-width: 767px) {
  .page-tabs { padding: 0 16px; }
  .subscription-form { padding: 0 16px; }
  .quiet-section { grid-template-columns: 1fr; }
  .quiet-summary { grid-column: 1; }
  .subscription-footer { align-items: flex-start; flex-direction: column; }
  .subscription-footer .el-button, .el-dialog__footer .el-button, .detail-drawer__footer .el-button { min-height: 44px; }
}
</style>
