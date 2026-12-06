<script setup lang="ts">
import { computed } from 'vue'

const props = withDefaults(defineProps<{
  data: number[]
  labels: string[]
  unit?: string
  color?: string
}>(), { unit: '', color: '#1f2de6' })

const width = 720
const height = 220
const left = 42
const right = 18
const top = 18
const bottom = 38
const plotWidth = width - left - right
const plotHeight = height - top - bottom

const maxValue = computed(() => Math.max(...props.data) * 1.18)
const points = computed(() => props.data.map((value, index) => ({
  x: left + (index * plotWidth) / Math.max(props.data.length - 1, 1),
  y: top + plotHeight - (value / maxValue.value) * plotHeight,
  value,
  label: props.labels[index],
})))
const linePath = computed(() => points.value.map((point, index) => `${index ? 'L' : 'M'} ${point.x} ${point.y}`).join(' '))
const areaPath = computed(() => `${linePath.value} L ${points.value.at(-1)?.x ?? left} ${top + plotHeight} L ${left} ${top + plotHeight} Z`)
const gridValues = computed(() => [0, 0.25, 0.5, 0.75, 1].map((ratio) => ({
  y: top + plotHeight * ratio,
  value: maxValue.value * (1 - ratio),
})))
</script>

<template>
  <div class="trend-chart" role="img" :aria-label="`趋势图，共 ${data.length} 个时间点，最新值 ${data.at(-1)}${unit}`">
    <svg :viewBox="`0 0 ${width} ${height}`" preserveAspectRatio="none" aria-hidden="true">
      <g v-for="grid in gridValues" :key="grid.y">
        <line :x1="left" :x2="width - right" :y1="grid.y" :y2="grid.y" class="trend-chart__grid" />
        <text :x="left - 8" :y="grid.y + 4" text-anchor="end" class="trend-chart__axis">{{ grid.value.toFixed(1) }}</text>
      </g>
      <path :d="areaPath" :fill="color" opacity="0.07" />
      <path :d="linePath" fill="none" :stroke="color" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round" />
      <g v-for="point in points" :key="point.label">
        <circle :cx="point.x" :cy="point.y" r="4" :fill="color" stroke="white" stroke-width="2">
          <title>{{ point.label }}：{{ point.value }}{{ unit }}</title>
        </circle>
        <text :x="point.x" :y="height - 12" text-anchor="middle" class="trend-chart__axis">{{ point.label }}</text>
      </g>
    </svg>
  </div>
</template>
