<script setup lang="ts">
import { Refresh, Search } from '@element-plus/icons-vue'

const search = defineModel<string>('search', { default: '' })
withDefaults(defineProps<{ placeholder?: string; refreshing?: boolean }>(), {
  placeholder: '搜索名称或标识',
  refreshing: false,
})
const emit = defineEmits<{ refresh: [] }>()
</script>

<template>
  <div class="table-toolbar">
    <div class="table-toolbar__filters">
      <ElInput v-model="search" :placeholder="placeholder" clearable class="table-toolbar__search" aria-label="搜索列表">
        <template #prefix><ElIcon><Search /></ElIcon></template>
      </ElInput>
      <slot name="filters" />
    </div>
    <div class="table-toolbar__actions">
      <slot name="actions" />
      <ElButton :icon="Refresh" :loading="refreshing" aria-label="刷新列表" @click="emit('refresh')">刷新</ElButton>
    </div>
    <div class="table-toolbar__scroll-hint">宽表格可左右滑动查看完整内容</div>
  </div>
</template>
