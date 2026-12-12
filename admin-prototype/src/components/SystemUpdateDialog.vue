<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import { Download, Refresh } from '@element-plus/icons-vue'
import { applyUpdate, checkUpdates, getHealthStatus, getUpdateStatus } from '../services/updates'
import {
  formatVersion, healthyTargetVersion, updateIsActive,
  type UpdateSnapshot, type UpdateStatus,
} from '../types/updates'

const visible = defineModel<boolean>({ default: false })
const props = withDefaults(defineProps<{ currentVersion?: string }>(), { currentVersion: '' })
const emit = defineEmits<{ snapshot: [value: UpdateSnapshot] }>()
const snapshot = ref<UpdateSnapshot | null>(null)
const status = ref<UpdateStatus | null>(null)
const checking = ref(false)
const applying = ref(false)
const loading = ref(false)
const error = ref('')
const notice = ref('服务正在重启，连接恢复后会继续确认更新结果。')
let pollTimer: number | undefined
let polling = false
let pollInFlight = false
let pollStartedAt = 0

const busy = computed(() => applying.value || updateIsActive(status.value))
const targetVersion = computed(() => status.value?.targetVersion || snapshot.value?.latestVersion || '')
const displayCurrent = computed(() => snapshot.value?.currentVersion || props.currentVersion || status.value?.currentVersion || '')
const canApply = computed(() => Boolean(snapshot.value?.canApply && !busy.value && !checking.value))
const stateText = computed(() => {
  if (checking.value) return '正在检查更新'
  const labels: Record<string, string> = {
    CHECKING: '检查更新', DOWNLOADING: '下载更新包', VERIFYING: '验证更新包',
    STAGED: '准备安装', APPLYING: '安装更新', RESTARTING: '自动重启服务',
    SUCCEEDED: '更新完成', FAILED: '更新失败', ROLLED_BACK: '已恢复原版本',
  }
  return status.value ? labels[status.value.state] || '处理中' : snapshot.value?.updateAvailable ? '发现新版本' : '当前已是最新版本'
})
const progress = computed(() => {
  const values: Record<string, number> = {
    CHECKING: 10, DOWNLOADING: 30, VERIFYING: 50, STAGED: 62,
    APPLYING: 76, RESTARTING: 90, SUCCEEDED: 100,
  }
  return status.value ? values[status.value.state] || 0 : 0
})
const downloadedText = computed(() => {
  const bytes = status.value?.downloadedBytes || 0
  if (!bytes) return ''
  if (bytes >= 1024 * 1024) return `已下载 ${(bytes / 1024 / 1024).toFixed(1)} MiB`
  if (bytes >= 1024) return `已下载 ${(bytes / 1024).toFixed(1)} KiB`
  return `已下载 ${bytes} B`
})

function errorText(reason: unknown, fallback: string) {
  return reason instanceof Error ? reason.message : fallback
}
function stopPolling() {
  polling = false
  if (pollTimer !== undefined) window.clearTimeout(pollTimer)
  pollTimer = undefined
}
async function runCheck(silent = false) {
  if (checking.value || busy.value) return
  checking.value = true
  error.value = ''
  try {
    snapshot.value = await checkUpdates()
    emit('snapshot', snapshot.value)
    if (!silent) ElMessage.success(snapshot.value.updateAvailable ? `发现新版本 ${formatVersion(snapshot.value.latestVersion)}` : '当前已是最新版本')
  } catch (reason) {
    error.value = errorText(reason, '检查更新失败。')
  } finally {
    checking.value = false
  }
}
async function initialize() {
  if (loading.value) return
  loading.value = true
  error.value = ''
  try {
    status.value = await getUpdateStatus()
    if (updateIsActive(status.value)) startPolling()
    else await runCheck(true)
  } catch (reason) {
    error.value = errorText(reason, '读取更新状态失败。')
  } finally {
    loading.value = false
  }
}
function startPolling() {
  if (polling) return
  applying.value = true
  polling = true
  pollStartedAt = Date.now()
  void poll()
}
async function poll() {
  if (!polling || pollInFlight) return
  pollInFlight = true
  try {
    const [nextStatus, nextHealth] = await Promise.allSettled([getUpdateStatus(), getHealthStatus()])
    if (!polling) return
    if (nextStatus.status === 'fulfilled') status.value = nextStatus.value
    const health = nextHealth.status === 'fulfilled' ? nextHealth.value : null
    if (status.value?.state === 'FAILED' || status.value?.state === 'ROLLED_BACK') {
      error.value = status.value.state === 'ROLLED_BACK'
        ? '新版本未通过健康检查，已恢复原版本。'
        : status.value.error?.message || '更新失败。'
      applying.value = false
      stopPolling()
      return
    }
    if (healthyTargetVersion(health, targetVersion.value)) {
      status.value = status.value ? { ...status.value, state: 'SUCCEEDED', status: 'SUCCEEDED' } : status.value
      stopPolling()
      pollTimer = window.setTimeout(() => window.location.reload(), 700)
      return
    }
    if (Date.now() - pollStartedAt > 10 * 60 * 1000) {
      error.value = '等待更新超过 10 分钟，请稍后重新打开更新窗口查看结果。'
      applying.value = false
      stopPolling()
      return
    }
  } finally {
    pollInFlight = false
  }
  if (polling) pollTimer = window.setTimeout(() => { void poll() }, 1200)
}
async function apply() {
  if (!snapshot.value?.latest || !canApply.value) return
  error.value = ''
  applying.value = true
  try {
    status.value = await applyUpdate(snapshot.value.latest.version)
    startPolling()
  } catch (reason) {
    applying.value = false
    error.value = errorText(reason, '更新请求未受理。')
  }
}
watch(visible, value => { if (value) void initialize() })
onBeforeUnmount(stopPolling)
</script>

<template>
  <ElDialog
    v-model="visible"
    title="系统更新"
    width="440px"
    :close-on-click-modal="false"
    :close-on-press-escape="!busy"
    :show-close="!busy"
    class="system-update-dialog"
  >
    <div class="update-summary">
      <div class="update-versions">
        <span>{{ formatVersion(displayCurrent) }}</span>
        <template v-if="snapshot?.updateAvailable">
          <span class="update-arrow">→</span>
          <strong>{{ formatVersion(snapshot.latestVersion) }}</strong>
        </template>
      </div>
      <p v-if="snapshot?.updateAvailable">保留现有数据与插件，更新后自动重启并刷新页面。</p>
      <p v-else>检查签名核心更新，完成后自动刷新状态。</p>
    </div>

    <div v-if="busy" class="update-progress" aria-live="polite">
      <div class="update-progress__label"><span>{{ stateText }}</span><span>{{ downloadedText }}</span></div>
      <ElProgress :percentage="progress" :show-text="false" :stroke-width="8" />
      <p v-if="status?.state === 'RESTARTING'">{{ notice }}</p>
    </div>
    <ElAlert v-if="error" :title="error" type="error" :closable="false" show-icon />
    <div v-else-if="!busy && !snapshot?.updateAvailable && !checking" class="update-current">{{ stateText }}</div>

    <template #footer>
      <ElButton v-if="!busy" @click="visible = false">关闭</ElButton>
      <ElButton v-if="!snapshot?.updateAvailable" :icon="Refresh" :loading="checking" :disabled="busy" @click="runCheck()">重新检查</ElButton>
      <ElButton v-else type="primary" :icon="Download" :loading="busy" :disabled="!canApply" @click="apply">{{ busy ? stateText : '一键更新' }}</ElButton>
    </template>
  </ElDialog>
</template>

<style scoped>
.update-summary { display: grid; gap: 12px; margin-bottom: 20px; }
.update-summary p, .update-progress p { margin: 0; color: var(--muted); font-size: 13px; line-height: 1.6; }
.update-versions { display: flex; align-items: center; gap: 12px; font-size: 20px; }
.update-versions strong { color: var(--primary); }
.update-arrow { color: var(--muted); }
.update-progress { display: grid; gap: 10px; margin-bottom: 16px; }
.update-progress__label { display: flex; justify-content: space-between; gap: 12px; color: var(--muted); font-size: 12px; }
.update-current { color: var(--muted); padding: 8px 0; }
@media (max-width: 520px) { :deep(.system-update-dialog) { width: 92vw; } }
</style>
