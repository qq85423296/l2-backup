<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { AlarmClock, ArrowRight, CircleCheck, Connection, FolderOpened, List, Plus, Refresh, Warning } from '@element-plus/icons-vue'
import PageHeader from '../../components/PageHeader.vue'
import MetricCard from '../../components/MetricCard.vue'
import PanelCard from '../../components/PanelCard.vue'
import StatusTag from '../../components/StatusTag.vue'
import TrendChart from '../../components/TrendChart.vue'
import { workspaceState } from '../../stores/workspace'
import { useMediaQuery } from '../../composables/useMediaQuery'
import { mockSuccess } from '../../utils/prototype'
import { ElMessage } from 'element-plus'
import { isRealMode } from '../../config/runtime'
import { refreshWorkspace } from '../../stores/live'
import { apiFetch } from '../../services/api'
import { createDirectoryPickerFlow, directoryPickerBridgeAvailable } from '../../utils/directory-picker'

const router = useRouter()
const isMobile = useMediaQuery('(max-width: 767px)')
const refreshing = ref(false)
const gatewayRefreshing = ref(false)
const gatewayPicking = ref(false)
const gateway = computed(() => workspaceState.gateway)
const gatewayReady = computed(() => Boolean(gateway.value?.authorizedPaths?.length))
// 宿主包装方在 Vue 启动前注册 window.l2DirectoryPicker；存在该桥接时才提供内嵌选择入口。
const gatewayPickerReady = computed(() => directoryPickerBridgeAvailable())
const gatewayPickerGuide = computed(() => gatewayPickerReady.value
  ? '请点击“选择授权目录”选择要保护的目录；也可以先在应用设置中完成授权，再点击刷新目录授权。系统会按当前用户身份校验目录权限，不会展示其他用户的目录。'
  : '请在应用设置中为本应用添加要保护的目录，然后点击刷新目录授权。系统会按当前用户身份校验目录权限，不会展示其他用户的目录。')
const pendingAlerts = computed(() => workspaceState.alerts.filter((alert) => ['未处理', '跟进中'].includes(alert.status)))
const onlineCount = computed(() => workspaceState.nodes.filter((node) => isRealMode ? node.status === '在线' : node.status !== '状态未知').length)
const unknownNodeCount = computed(() => workspaceState.nodes.filter((node) => node.status === '状态未知').length)
const successCount = computed(() => workspaceState.runs.filter((run) => run.status === '成功').length)
const nextTasks = computed(() => workspaceState.tasks.filter((task) => task.enabled).slice(0, 3))
const recentRuns = computed(() => workspaceState.runs.slice(0, 4))
const activeRunCount = computed(() => workspaceState.runs.filter((run) => ['运行中', '排队中'].includes(run.status)).length)
const latestVersion = computed(() => [...workspaceState.versions].filter((version) => version.verification === '强核验').sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0])
const latestRecovery = computed(() => workspaceState.recovery[0])
const recoveryActionLabel = computed(() => {
  const recovery = latestRecovery.value
  if (!recovery) return '查看演练记录'
  if (recovery.reviewed) return '查看复核记录'
  return ['待人工复核', '已完成'].includes(recovery.status) && recovery.finishedAt !== '尚未完成' ? '继续人工复核' : '查看演练进度'
})
const trend = computed(() => {
  if (!isRealMode) return { labels: ['11/11', '11/12', '11/13', '11/14', '11/15', '11/16', '11/17'], data: [3, 4, 2, 5, 4, 3, 4] }
  const now = new Date()
  const days = Array.from({ length: 7 }, (_, index) => {
    const date = new Date(now.getFullYear(), now.getMonth(), now.getDate() - (6 - index))
    const key = `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`
    return { key, label: `${String(date.getMonth() + 1).padStart(2, '0')}/${String(date.getDate()).padStart(2, '0')}` }
  })
  return {
    labels: days.map(day => day.label),
    data: days.map(day => workspaceState.versions.filter(version => version.verification === '强核验' && version.createdAt.slice(0, 10) === day.key).length),
  }
})
const todayVersionCount = computed(() => trend.value.data[trend.value.data.length - 1] ?? 0)

async function refresh() {
  if (!isRealMode) {
    refreshing.value = true
    window.setTimeout(() => { refreshing.value = false; mockSuccess('已刷新用户端 DEMO 快照') }, 450)
    return
  }
  refreshing.value = true
  try {
    await refreshWorkspace()
    ElMessage.success('已刷新真实工作区快照')
  } catch (error) {
    ElMessage.error(error instanceof Error ? error.message : '刷新真实工作区快照失败')
  } finally {
    refreshing.value = false
  }
}

async function refreshGatewayDirectories() {
  if (gatewayRefreshing.value) return
  gatewayRefreshing.value = true
  try {
    await apiFetch('/api/v1/gateway/directories', { method: 'POST', json: {} })
    await refreshWorkspace()
    ElMessage.success('已刷新目录授权')
  } catch (error) {
    ElMessage.error(error instanceof Error ? error.message : '刷新目录授权失败')
  } finally {
    gatewayRefreshing.value = false
  }
}

const gatewayPickerFlow = createDirectoryPickerFlow({
  syncDirectories: () => apiFetch('/api/v1/gateway/directories', { method: 'POST', json: {} }),
  refreshWorkspace: () => refreshWorkspace(),
})

async function pickGatewayDirectory() {
  if (gatewayPicking.value) return
  gatewayPicking.value = true
  try {
    // start() 在用户手势调用链内同步发起桥接调用；取消不报错，重复点击由单飞忽略。
    const result = await gatewayPickerFlow.start()
    if (result.kind === 'granted') {
      ElMessage.success('已更新目录授权，以服务器最新授权为准')
    } else if (result.kind === 'failed') {
      ElMessage.error(result.message)
    } else if (result.kind === 'unavailable') {
      ElMessage.warning(result.message)
    }
  } finally {
    gatewayPicking.value = false
  }
}
</script>

<template>
  <div>
    <PageHeader title="我的备份总览" :description="isRealMode ? `${workspaceState.profile.name}，这里只展示你获授权的 ${workspaceState.profile.scope}。数据来自共享真实快照。` : '演示·周启，这里只展示你获授权的华东生产节点组。快照时间 2026-11-17 09:30，所有数据均为 DEMO。'">
      <template #badge><StatusTag :status="isRealMode ? '内部用户 · REAL' : '内部用户 · DEMO'" type="info" /></template>
      <template #actions>
        <ElButton :icon="Plus" @click="router.push('/app/tasks?create=1')">新建备份</ElButton>
        <ElButton type="primary" :icon="Refresh" :loading="refreshing" @click="refresh">刷新快照</ElButton>
      </template>
    </PageHeader>

    <PanelCard v-if="isRealMode && gateway?.enabled" title="本机备份设置" subtitle="先授权目录，再选择目标位置和备份策略；授权仅对当前用户生效">
      <div v-if="!gatewayReady" class="gateway-setup">
        <ElAlert type="warning" :closable="false" show-icon title="还没有已授权的目录"
          :description="gatewayPickerGuide" />
        <div class="gateway-setup__actions">
          <ElButton v-if="gatewayPickerReady" type="primary" :icon="FolderOpened" :loading="gatewayPicking" @click="pickGatewayDirectory">选择授权目录</ElButton>
          <ElButton :type="gatewayPickerReady ? 'default' : 'primary'" :loading="gatewayRefreshing" @click="refreshGatewayDirectories">刷新目录授权</ElButton>
        </div>
      </div>
      <div v-else class="gateway-setup">
        <p class="gateway-setup__summary">已授权 {{ gateway.authorizedPaths.length }} 个目录；目标位置使用你的本机备份空间，备份策略由你创建的任务决定。撤销目录授权后，相关任务会自动暂停。</p>
        <ul class="gateway-setup__paths">
          <li v-for="path in gateway.authorizedPaths" :key="path"><code>{{ path }}</code></li>
        </ul>
        <div class="gateway-setup__actions">
          <ElButton type="primary" :icon="Plus" @click="router.push('/app/tasks?create=1')">设置备份策略</ElButton>
          <ElButton v-if="gatewayPickerReady" :icon="FolderOpened" :loading="gatewayPicking" @click="pickGatewayDirectory">选择授权目录</ElButton>
          <ElButton :loading="gatewayRefreshing" @click="refreshGatewayDirectories">刷新目录授权</ElButton>
        </div>
      </div>
    </PanelCard>

    <div class="metric-grid" aria-label="我的备份关键指标">
      <MetricCard label="最近合格版本" :value="latestVersion ? latestVersion.createdAt.slice(5, 16) : '暂无合格版本'" note="满足任务最低核验要求" :trend="latestVersion?.verification ?? '等待首次强核验'" tone="success" :icon="CircleCheck" />
      <MetricCard label="节点连接" :value="`${onlineCount} / ${workspaceState.nodes.length}`" :note="`${unknownNodeCount} 台状态未知，等待补报`" trend="不猜测结果" tone="info" :icon="Connection" />
      <MetricCard :label="isRealMode ? '快照运行成功' : '样本运行成功'" :value="`${successCount} / ${workspaceState.runs.length}`" :note="isRealMode ? '仅统计当前真实快照中的运行' : '仅统计当前 DEMO 运行样本'" :trend="`${activeRunCount} 次活动中`" :icon="List" />
      <MetricCard label="待处理事项" :value="String(pendingAlerts.length)" note="结果未知、授权临期与配置待应用" trend="优先核查" tone="danger" :icon="Warning" />
    </div>

    <div class="dashboard-grid">
      <PanelCard title="需要你的处理" subtitle="按恢复风险和状态不确定性排序，而不是只按时间排列">
        <ul class="risk-list">
          <li v-for="alert in pendingAlerts" :key="alert.id" class="risk-item" :class="`risk-item--${alert.tone}`">
            <span class="risk-item__marker" aria-hidden="true" />
            <div class="risk-item__body">
              <div class="risk-item__title"><span>{{ alert.title }}</span><StatusTag :status="alert.level === '高' ? '高优先级' : '待跟进'" :type="alert.tone" /></div>
              <p>{{ alert.description }}</p>
              <span class="cell-sub">{{ alert.source }} · {{ alert.time }}</span>
            </div>
            <ElButton class="risk-item__action" text type="primary" @click="router.push(alert.route)">处理<ElIcon class="el-icon--right"><ArrowRight /></ElIcon></ElButton>
          </li>
        </ul>
      </PanelCard>

      <PanelCard title="最近 7 天合格版本" :subtitle="isRealMode ? '仅统计共享真实快照中满足最低核验并提交的备份集，不代表上传 API 次数' : '仅统计满足最低核验并提交的 DEMO 备份集，不代表上传 API 次数'">
        <div class="workspace-trend-value"><span>本日已提交</span><strong>{{ todayVersionCount }} <small>份</small></strong></div>
        <TrendChart :data="trend.data" :labels="trend.labels" unit=" 份" color="#13795b" />
        <div class="workspace-inline-note"><AlarmClock />离线期间没有补报前，不计入成功或失败。</div>
      </PanelCard>
    </div>

    <div class="dashboard-grid dashboard-grid--equal">
      <PanelCard title="接下来的计划" subtitle="计划时间使用 Asia/Shanghai；节点状态未确认时不会伪造下次成功">
        <template #actions><ElButton text type="primary" @click="router.push('/app/tasks')">全部任务</ElButton></template>
        <ul class="schedule-list">
          <li v-for="task in nextTasks" :key="task.id">
            <div><strong>{{ task.name }}</strong><span>{{ task.schedule }} · {{ task.nodeName }}</span></div>
            <div><StatusTag :status="task.nextRun.includes('等待') || task.nextRun.includes('配置') ? '需核查' : '已计划'" :type="task.nextRun.includes('等待') || task.nextRun.includes('配置') ? 'warning' : 'info'" /><time>{{ task.nextRun }}</time></div>
          </li>
        </ul>
      </PanelCard>
      <PanelCard title="当前暂存恢复" subtitle="恢复只进入独立目录，业务可用性需要人工复核">
        <template #actions><ElButton text type="primary" @click="router.push('/app/recovery')">演练记录</ElButton></template>
        <div v-if="latestRecovery" class="recovery-summary">
          <div class="recovery-summary__head"><strong>{{ latestRecovery.taskName }}</strong><StatusTag :status="latestRecovery.status" :type="latestRecovery.tone" /></div>
          <code>{{ latestRecovery.path }}</code>
          <dl class="description-grid">
            <div class="description-item"><dt>目标节点</dt><dd>{{ latestRecovery.targetNode }}</dd></div>
            <div class="description-item"><dt>完成时间</dt><dd>{{ latestRecovery.finishedAt }}</dd></div>
          </dl>
          <ElButton type="primary" plain @click="router.push({ path: '/app/recovery', query: { recovery: latestRecovery.id } })">{{ recoveryActionLabel }}</ElButton>
        </div>
        <ElEmpty v-else description="暂无暂存恢复记录" :image-size="64" />
      </PanelCard>
    </div>

    <PanelCard title="最近执行" subtitle="运行、上传和合格版本是不同状态" flush>
      <ElTable :data="recentRuns">
        <ElTableColumn label="任务 / 运行" min-width="240"><template #default="{ row }"><span class="cell-title">{{ row.taskName }}</span><code class="cell-sub">{{ row.id }}</code></template></ElTableColumn>
        <ElTableColumn label="节点" min-width="190" prop="nodeName" />
        <ElTableColumn label="开始时间" width="160" prop="startedAt" />
        <ElTableColumn label="阶段" min-width="150" prop="stage" />
        <ElTableColumn label="结果" width="110"><template #default="{ row }"><StatusTag :status="row.status" :type="row.tone" /></template></ElTableColumn>
        <ElTableColumn label="操作" width="90" :fixed="isMobile ? false : 'right'"><template #default="{ row }"><ElButton text type="primary" @click="router.push({ path: '/app/runs', query: { run: row.id } })">详情</ElButton></template></ElTableColumn>
      </ElTable>
    </PanelCard>
  </div>
</template>

<style scoped>
.workspace-trend-value { display: flex; align-items: baseline; justify-content: space-between; margin-bottom: 4px; color: var(--muted); font-size: 12px; }
.workspace-trend-value strong { color: var(--ink); font-size: 28px; }
.workspace-trend-value small { font-size: 13px; font-weight: 400; }
.workspace-inline-note { display: flex; align-items: center; gap: 7px; color: var(--muted); font-size: 12px; }
.workspace-inline-note :deep(svg) { width: 15px; }
.gateway-setup { display: flex; flex-direction: column; align-items: flex-start; gap: 14px; }
.gateway-setup__summary { margin: 0; color: var(--ink-secondary); line-height: 1.7; }
.gateway-setup__paths { display: flex; flex-direction: column; gap: 6px; width: 100%; margin: 0; padding: 0; list-style: none; }
.gateway-setup__paths code { display: inline-block; padding: 4px 8px; background: var(--surface-subtle); border-radius: 5px; font-family: var(--font-mono); font-size: 12px; overflow-wrap: anywhere; }
.gateway-setup__actions { display: flex; gap: 10px; flex-wrap: wrap; }
.schedule-list { margin: 0; padding: 0; list-style: none; }
.schedule-list li { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; padding: 14px 0; border-bottom: 1px solid var(--line); }
.schedule-list li:last-child { border-bottom: 0; }
.schedule-list li > div { display: flex; flex-direction: column; gap: 5px; }
.schedule-list li > div:last-child { align-items: flex-end; text-align: right; }
.schedule-list span, .schedule-list time { color: var(--muted); font-size: 12px; }
.recovery-summary { display: flex; flex-direction: column; align-items: flex-start; gap: 16px; }
.recovery-summary__head { display: flex; align-items: center; justify-content: space-between; gap: 12px; width: 100%; }
.recovery-summary code { max-width: 100%; padding: 10px 12px; color: var(--ink-secondary); background: var(--surface-subtle); border-radius: 6px; font-family: var(--font-mono); font-size: 12px; overflow-wrap: anywhere; }
@media (max-width: 767px) {
  .schedule-list li { flex-direction: column; }
  .schedule-list li > div:last-child { align-items: flex-start; text-align: left; }
}
</style>
