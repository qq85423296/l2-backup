<script setup lang="ts">
import { computed } from 'vue'
import { statusLabel } from '../utils/status-label'

const props = withDefaults(defineProps<{
  status: string
  type?: 'success' | 'warning' | 'danger' | 'info' | 'neutral' | 'primary'
  dot?: boolean
}>(), { dot: true })

// 渲染前统一走中文映射；纯英文枚举形态一律显示“状态未知”，不得原样渲染英文。
const displayStatus = computed(() => statusLabel(props.status))

const resolvedType = computed(() => {
  if (props.type) return props.type
  if (/正常|在线|成功|已授权|已应用|强核验|健康|启用|完成|已通过|已接入|就绪|有效|完整/.test(displayStatus.value)) return 'success'
  if (/失败|异常|失效|拒绝|高危|阻断|已过期|未通过|不完整/.test(displayStatus.value)) return 'danger'
  if (/警告|即将|待|未知|弱核验|滞后|离线|降级|未验证|未授权|部分|暂停|不可用/.test(displayStatus.value)) return 'warning'
  if (/运行|执行|升级|灰度|同步|上传|处理中|排队/.test(displayStatus.value)) return 'primary'
  return 'neutral'
})
</script>

<template>
  <span class="status-tag" :class="`status-tag--${resolvedType}`">
    <span v-if="dot" class="status-tag__dot" aria-hidden="true" />{{ displayStatus }}
  </span>
</template>
