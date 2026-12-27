<script setup lang="ts">
import { computed } from 'vue'
import { ChevronDown, Globe, Layers3, Search, TriangleAlert } from 'lucide-vue-next'
import { activity, gameRouting } from './state'

const routing = computed(() => activity.value?.routing)
const units = computed(() => routing.value?.state === 'bound' ? routing.value.units ?? [] : [])
// Keep the exact unit available without making instance IDs dominate the card.
const preview = computed(() => units.value[0]?.replaceAll('\\x2d', '-').replace(/@[0-9a-f]{12,}\./i, '@….'))
const icon = computed(() => {
  if (!routing.value) return Globe
  return { bound: Layers3, waiting: Search, unsupported: TriangleAlert }[routing.value.state]
})
</script>

<template>
  <div v-if="gameRouting" class="routing-status" :class="routing?.state">
    <div class="routing-label"><component :is="icon" :size="15" aria-hidden="true" />{{ gameRouting }}</div>
    <details v-if="units.length > 1 || preview !== units[0] || preview?.length > 32"
      :key="activity?.id + '/' + routing?.revision">
      <summary aria-label="查看分组名称">
        <code>{{ preview }}</code><span>收起分组</span><ChevronDown :size="14" />
      </summary>
      <code v-for="(unit, i) in units" :key="i">{{ unit }}</code>
      <span v-if="routing && routing.groups > units.length">仅显示前 {{ units.length }} 个分组</span>
    </details>
    <code v-else-if="preview">{{ preview }}</code>
  </div>
</template>

<style scoped>
.routing-status { font-size: 13px; line-height: 1.55; min-width: 0; }
.routing-label { display: flex; align-items: center; gap: 6px; font-weight: 550; }
.routing-label svg { flex-shrink: 0; }
.bound .routing-label { color: var(--positive); }
.waiting .routing-label, .unsupported .routing-label { color: var(--warning); }
code { display: block; word-break: break-all; font-size: 12px; color: var(--muted); margin-top: 4px; }
details { margin-top: 4px; max-height: 144px; overflow-y: auto; }
summary { color: var(--muted); width: fit-content; max-width: 100%; padding-block: 2px; }
summary code { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; margin: 0; }
summary svg { flex-shrink: 0; }
details:not([open]) summary span, details[open] summary code { display: none; }
</style>
