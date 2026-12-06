<script setup lang="ts">
import { computed } from 'vue'
import { AlarmClock, CircleCheck, Lock } from '@element-plus/icons-vue'
import StatusTag from './StatusTag.vue'
import type { ProviderOperation } from '../types/provider-operation'

const props = defineProps<{
  operation: ProviderOperation | null
  canWrite: boolean
  confirming: boolean
}>()

const emit = defineEmits<{ confirm: [] }>()
const title = computed(() => props.operation?.expired ? '过期云盘计划处理' : '云盘写入确认')
const phaseLabel = computed(() => props.operation?.phase === 'OBJECTS' ? '加密对象上传' : '备份描述符发布')
const sideEffectLabel = computed(() => {
  switch (props.operation?.sideEffectState) {
    case 'NOT_EXECUTED': return '尚未执行，可以在核对后确认'
    case 'EXECUTING': return '原操作执行中，只核查，不重发'
    case 'UNKNOWN': return '结果未知，只核查，不重发'
    case 'PARTIAL': return '部分成功，必须逐项核查'
    default: return '执行回报与远端结果分别核验'
  }
})
const actionLabel = computed(() => {
  if (props.operation?.expired) return '生成新计划'
  return props.operation?.phase === 'OBJECTS' ? '确认上传对象' : '确认发布描述符'
})
</script>

<template>
  <section v-if="operation" class="detail-section provider-operation" data-testid="provider-operation-card">
    <div class="provider-operation-heading">
      <div><h3>{{ title }}</h3><p>{{ phaseLabel }} · 第 {{ operation.eventSequence }} 个等待事件</p></div>
      <StatusTag :status="operation.waitState === 'WAITING_CONFIRMATION' ? '待人工确认' : '等待原操作核查'" :type="operation.waitState === 'WAITING_CONFIRMATION' ? 'warning' : 'info'" />
    </div>
    <ElAlert :title="operation.summary" :type="operation.expired ? 'warning' : 'info'" :closable="false" show-icon>
      <template #default>
        <p>{{ sideEffectLabel }}。确认只绑定当前冻结计划，不会自动批准下一阶段。</p>
      </template>
    </ElAlert>
    <dl class="description-grid provider-operation-grid">
      <div class="description-item"><dt>当前阶段</dt><dd>{{ phaseLabel }}</dd></div>
      <div class="description-item"><dt>计划到期</dt><dd>{{ operation.expiresAt || '由 CLI 计划校验' }}</dd></div>
      <div class="description-item"><dt>错误码</dt><dd>{{ operation.errorCode || '无' }}</dd></div>
      <div class="description-item"><dt>执行方式</dt><dd>{{ operation.expired ? '仅归档未执行旧计划并重新计划' : '同名拒绝，不覆盖、不改名' }}</dd></div>
    </dl>
    <div v-if="operation.steps.length" class="provider-operation-steps">
      <h4>脱敏步骤结果</h4>
      <ol>
        <li v-for="step in operation.steps" :key="step.index">
          <span>步骤 {{ step.index }}</span>
          <code>{{ step.name || phaseLabel }}</code>
          <StatusTag :status="step.status" :type="step.status === 'SUCCESS' ? 'success' : step.status === 'FAILED' ? 'danger' : 'info'" />
          <span v-if="step.errorCode" class="provider-step-error">{{ step.errorCode }}</span>
        </li>
      </ol>
      <p v-if="operation.stepsOmitted" class="form-note">另有 {{ operation.stepsOmitted }} 个步骤未展开；完整证据保留在 Agent。</p>
    </div>
    <p v-if="operation.counts" class="form-note">数量：{{ Object.entries(operation.counts).map(([key, value]) => `${key}=${value ?? '未知'}`).join('，') }}</p>
    <div class="provider-operation-action">
      <ElIcon v-if="operation.canConfirm && canWrite"><Lock /></ElIcon>
      <ElIcon v-else><CircleCheck /></ElIcon>
      <p v-if="!operation.canConfirm">后台只核查原 operationRef，不创建替代写计划。</p>
      <p v-else-if="!canWrite">当前角色为只读，需要 admin 或具有该节点授权的 operator 确认。</p>
      <p v-else>确认前请核对计划内容；计划引用和摘要由服务端再次比对。</p>
      <ElButton v-if="operation.canConfirm && canWrite" type="primary" :icon="AlarmClock" :loading="confirming" data-testid="provider-confirm-open" @click="emit('confirm')">{{ actionLabel }}</ElButton>
    </div>
  </section>
</template>

<style scoped>
.provider-operation { display: flex; flex-direction: column; gap: 14px; }
.provider-operation-heading { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; }
.provider-operation-heading h3 { margin: 0 0 4px; }
.provider-operation-heading p { margin: 0; color: var(--muted); font-size: 12px; }
.provider-operation-grid { margin: 0; }
.provider-operation-steps h4 { margin: 0 0 8px; font-size: 14px; }
.provider-operation-steps ol { display: flex; flex-direction: column; gap: 8px; margin: 0; padding: 0; list-style: none; }
.provider-operation-steps li { display: grid; grid-template-columns: 58px minmax(0, 1fr) auto; align-items: center; gap: 10px; padding: 8px 0; border-bottom: 1px solid var(--line); font-size: 12px; }
.provider-operation-steps li > span:first-child { color: var(--muted); }
.provider-operation-steps code { overflow-wrap: anywhere; }
.provider-step-error { grid-column: 2 / -1; color: var(--danger); font-family: var(--font-mono); }
.provider-operation-action { display: grid; grid-template-columns: auto minmax(0, 1fr) auto; align-items: center; gap: 10px; }
.provider-operation-action p { margin: 0; color: var(--ink-secondary); line-height: 1.6; }
@media (max-width: 767px) {
  .provider-operation-heading, .provider-operation-action { grid-template-columns: 1fr; display: grid; }
  .provider-operation-action .el-button { width: 100%; }
}
</style>
