<script setup lang="ts">
defineProps<{
  title?: string
  subtitle?: string
  flush?: boolean
}>()
</script>

<template>
  <section class="panel-card">
    <header v-if="title || $slots.actions" class="panel-card__header">
      <div>
        <h2 v-if="title">{{ title }}</h2>
      </div>
      <div v-if="$slots.actions" class="panel-card__actions"><slot name="actions" /></div>
    </header>
    <div class="panel-card__body" :class="{ 'panel-card__body--flush': flush }">
      <slot />
    </div>
  </section>
</template>
