<script setup lang="ts">
import type { Component } from 'vue'

withDefaults(defineProps<{
  label: string
  value: string
  note: string
  icon?: Component
  tone?: 'default' | 'success' | 'warning' | 'danger' | 'info'
  trend?: string
}>(), { tone: 'default' })
</script>

<template>
  <div class="metric-card" :class="`metric-card--${tone}`">
    <div class="metric-card__top">
      <span class="metric-card__label">{{ label }}</span>
      <span v-if="icon" class="metric-card__icon"><ElIcon :size="18"><component :is="icon" /></ElIcon></span>
    </div>
    <div class="metric-card__value">{{ value }}</div>
    <div v-if="trend" class="metric-card__foot">
      <span class="metric-card__trend">{{ trend }}</span>
    </div>
  </div>
</template>
