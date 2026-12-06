<script setup lang="ts">
import { computed, useId } from 'vue'
import { Close } from '@element-plus/icons-vue'

const visible = defineModel<boolean>({ default: false })
const props = withDefaults(defineProps<{
  title: string
  subtitle?: string
  width?: string
}>(), { width: '560px' })
const titleId = `detail-drawer-title-${useId()}`
const drawerTitle = computed(() => props.title.trim() || '详情')
</script>

<template>
  <ElDialog
    v-model="visible"
    :width="width"
    :show-close="false"
    :close-on-click-modal="false"
    :aria-labelledby="titleId"
    :class="['detail-drawer', visible ? 'open' : '']"
    align-center
    append-to-body
  >
    <div class="detail-drawer__header">
      <div class="detail-drawer__heading">
        <h2 :id="titleId">{{ drawerTitle }}</h2>
        <p v-if="subtitle">{{ subtitle }}</p>
      </div>
      <ElButton text circle aria-label="关闭详情" @click="visible = false"><ElIcon><Close /></ElIcon></ElButton>
    </div>
    <div class="detail-drawer__body"><slot /></div>
    <div v-if="$slots.footer" class="detail-drawer__footer"><slot name="footer" /></div>
  </ElDialog>
</template>

<style scoped>
.detail-drawer { display: flex; flex-direction: column; max-width: calc(100vw - 32px); max-height: 86vh; margin: 0 auto; overflow: hidden; border-radius: 12px; }
.detail-drawer__header { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; padding: 20px 20px 14px 24px; border-bottom: 1px solid var(--line); }
.detail-drawer__heading { min-width: 0; }
.detail-drawer__heading h2 { margin: 0; color: var(--ink); font-size: 18px; font-weight: 650; line-height: 1.45; overflow-wrap: anywhere; }
.detail-drawer__heading p { margin: 6px 0 0; color: var(--muted); font-size: 13px; line-height: 1.5; overflow-wrap: anywhere; }
.detail-drawer__body { flex: 1 1 auto; min-height: 0; overflow-y: auto; padding: 20px 24px; overscroll-behavior: contain; }
.detail-drawer__footer { display: flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; padding: 12px 20px 12px 24px; background: var(--surface); border-top: 1px solid var(--line); }
@media (max-width: 767px) {
  .detail-drawer { max-width: calc(100vw - 24px); max-height: 92dvh; border-radius: 10px; }
  .detail-drawer__header { padding: 16px 16px 12px 18px; }
  .detail-drawer__body { padding: 16px 18px; }
  .detail-drawer__footer { padding: 12px 16px 12px 18px; }
}
</style>
