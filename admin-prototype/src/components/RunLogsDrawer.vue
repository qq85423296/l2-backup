<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import BaseDrawer from './BaseDrawer.vue'
import StatusTag from './StatusTag.vue'
import type { RunItem } from '../stores/workspace'
import { packageTargetText, resolveArtifactPackageTarget } from '../utils/package-target'
import { refreshWorkspace } from '../stores/live'
import { isRealMode } from '../config/runtime'
import { formatDateTime } from '../utils/format'
import { appPath } from '../utils/app-path.ts'

const visible = defineModel<boolean>({ default: false })
const props = defineProps<{ run: RunItem | null }>()
const target = computed(() => props.run ? packageTargetText(resolveArtifactPackageTarget(props.run)) : '路径未知')
const logList = ref<HTMLElement | null>(null)
const eventLabel = ref('实时更新')
let eventSource: EventSource | undefined
let refreshTimer: number | undefined
const terminal = computed(() => ['已完成', '成功', '失败', '已取消'].includes(props.run?.status || ''))
const progress = computed(() => {
  if (!props.run) return 0
  if (['已完成', '成功'].includes(props.run.status)) return 100
  const stage = props.run.stage
  if (/核验|提交/.test(stage)) return 90
  if (/上传/.test(stage)) return 70
  if (/打包|压缩|加密/.test(stage)) return 50
  if (/扫描|读取/.test(stage)) return 25
  return props.run.status === '排队中' ? 5 : 15
})
function stopEvents() {
  eventSource?.close()
  eventSource = undefined
  if (refreshTimer !== undefined) window.clearTimeout(refreshTimer)
  refreshTimer = undefined
}
watch([visible, () => props.run?.id, () => props.run?.status], ([open, runId]) => {
  stopEvents()
  if (!open || !runId || !isRealMode || terminal.value) return
  eventLabel.value = '实时更新'
  const source = new EventSource(appPath(`/api/v1/backup-runs/${encodeURIComponent(runId)}/events/stream`))
  eventSource = source
  source.onopen = () => { eventLabel.value = '实时更新' }
  source.addEventListener('run-event', () => {
    if (refreshTimer !== undefined) return
    refreshTimer = window.setTimeout(() => {
      refreshTimer = undefined
      void refreshWorkspace()
    }, 300)
  })
  source.onerror = () => { source.close(); eventLabel.value = '自动更新' }
}, { immediate: true })
watch(() => props.run?.logs.length, async () => {
  await nextTick()
  if (logList.value) logList.value.scrollTop = logList.value.scrollHeight
})
onBeforeUnmount(stopEvents)
</script>

<template>
  <BaseDrawer v-model="visible" :title="run?.id || '执行日志'" :subtitle="run?.taskName">
    <template v-if="run">
      <div class="run-detail-head"><StatusTag :status="run.status" :type="run.tone" /><span>{{ run.stage }}</span><span class="live-indicator"><i />{{ eventLabel }}</span></div>
      <ElProgress class="run-progress" :percentage="progress" :indeterminate="!terminal" :duration="2" :show-text="false" :status="run.status === '失败' ? 'exception' : progress === 100 ? 'success' : undefined" />
      <ElAlert :title="run.message" :type="run.tone === 'danger' ? 'error' : run.tone === 'success' ? 'success' : 'info'" :closable="false" show-icon />
      <section class="detail-section run-package-target">
        <h3>备份 ZIP 路径</h3>
        <code>{{ target }}</code>
      </section>
      <dl class="description-grid run-detail-grid">
        <div class="description-item"><dt>执行节点</dt><dd>{{ run.nodeName }}</dd></div>
        <div class="description-item"><dt>触发方式</dt><dd>{{ run.trigger }}</dd></div>
        <div class="description-item"><dt>开始时间</dt><dd>{{ formatDateTime(run.startedAt) }}</dd></div>
        <div class="description-item"><dt>持续时长</dt><dd>{{ run.duration }}</dd></div>
        <div class="description-item"><dt>处理数据</dt><dd>{{ run.size }} · {{ run.files }} 文件</dd></div>
        <div class="description-item"><dt>核验状态</dt><dd>{{ run.verification }}</dd></div>
      </dl>
      <section class="detail-section">
        <h3>阶段日志</h3>
        <ol ref="logList" class="run-log">
          <li v-for="(log, index) in run.logs" :key="`${index}-${log}`"><span>{{ String(index + 1).padStart(2, '0') }}</span><code>{{ log }}</code></li>
        </ol>
      </section>
    </template>
    <template #footer><ElButton @click="visible = false">关闭</ElButton></template>
  </BaseDrawer>
</template>

<style scoped>
.run-detail-head { display: flex; align-items: center; gap: 12px; margin-bottom: 16px; color: var(--muted); }
.run-detail-grid { margin: 20px 0; }
.live-indicator { display: inline-flex; align-items: center; gap: 5px; margin-left: auto; color: var(--success); font-size: 12px; white-space: nowrap; }
.live-indicator i { width: 6px; height: 6px; background: var(--success); border-radius: 50%; }
.run-progress { margin: -4px 0 16px; }
.run-package-target code { display: block; padding: 12px; font-family: var(--font-mono); font-size: 12px; line-height: 1.6; overflow-wrap: anywhere; background: var(--surface-subtle); border-radius: 6px; }
.run-log { display: flex; flex-direction: column; gap: 0; max-height: 280px; overflow-y: auto; margin: 0; padding: 0; list-style: none; }
.run-log li { display: grid; grid-template-columns: 28px minmax(0, 1fr); gap: 10px; padding: 10px 0; border-bottom: 1px solid var(--line); }
.run-log li > span { color: var(--muted); font-family: var(--font-mono); font-size: 12px; }
.run-log code { font-family: var(--font-mono); font-size: 12px; line-height: 1.6; overflow-wrap: anywhere; }
</style>
