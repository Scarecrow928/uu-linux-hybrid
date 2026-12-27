<script setup lang="ts">
import { computed, ref } from 'vue'
import { bytes, packetCount, useTraffic } from './traffic'
import type { Activity } from './api'

const props = defineProps<{ session: Activity }>()
const { snapshot, offline, binding, gameCount, totals } = useTraffic(() => props.session, 1000)
const packets = ref(false)
const hover = ref<number>()
function clock(ms: number) {
  return [ms / 3600000, ms / 60000 % 60, ms / 1000 % 60].map(n => String(Math.floor(n)).padStart(2,'0')).join(':')
}
const elapsed = computed(() => snapshot.value?.elapsed_ms ?? 0)
const series = computed(() => (snapshot.value?.history ?? []).map(s => ({
  ms: s.ms, down: packets.value ? s.rx : s.down, up: packets.value ? s.tx : s.up,
})))
const peak = computed(() => Math.max(1, ...series.value.map(s => Math.max(s.up, s.down))))
const x = (ms: number) => 600 - Math.max(0, elapsed.value - ms) / 500
function line(key: 'down' | 'up') {
  return computed(() => series.value.map((s,i,a) =>
    (i && s.ms - a[i-1].ms < 2000 ? 'L' : 'M') + x(s.ms) + ' ' + (96 - 90 * s[key] / peak.value)
  ).join(' '))
}
const download = line('down')
const upload = line('up')
const current = computed(() => {
  if (hover.value == null) {
    const last = series.value.at(-1)
    return !offline.value && last && elapsed.value - last.ms < 2200 ? last : undefined
  }
  const target = elapsed.value - (600 - hover.value) * 500
  return series.value.find(s => Math.abs(s.ms - target) <= 600)
})
function inspect(e: PointerEvent) {
  const rect = (e.currentTarget as SVGElement).getBoundingClientRect()
  hover.value = (e.clientX - rect.left) * 600 / rect.width
}
function rate(n?: number) {
  return n == null ? '—' : packets.value ? n + ' PPS' : bytes(n) + '/s'
}
</script>

<template>
  <section class="monitor" aria-label="会话流量">
    <header>
      <span>{{ snapshot ? clock(elapsed) : '等待采样' }}</span>
      <div><button v-for="(label,i) in ['网速','包速率']" :key="label" :aria-pressed="packets === !!i" @click="packets = !!i">{{ label }}</button></div>
    </header>
    <div class="rates"><b>↓ {{ rate(current?.down) }}</b><b>↑ {{ rate(current?.up) }}</b></div>
    <svg viewBox="0 0 600 100" preserveAspectRatio="none" role="img" aria-label="最近五分钟收发趋势"
      @pointermove="inspect" @pointerdown="inspect" @pointerleave="hover = undefined" @pointercancel="hover = undefined">
      <path d="M0 6H600 M0 51H600 M0 96H600" stroke="#ffffff35" />
      <path :d="download" stroke="#68f3de" /><path :d="upload" stroke="#ffcd89" />
      <path v-if="hover != null" :d="'M'+hover+' 0v100'" stroke="white" />
    </svg>
    <footer><span>−5 分钟</span><span>{{ hover != null ? current ? clock(current.ms) : '无采样' : offline ? '连接中断' : '现在' }}</span></footer>
    <footer><span>累计下载 {{ totals && snapshot?.history.length ? bytes(totals.down) : '—' }}</span>
      <span>累计上传 {{ totals && snapshot?.history.length ? bytes(totals.up) : '—' }}</span></footer>
  </section>
  <dl class="packet-summary" aria-label="流量统计">
    <div v-if="binding != null" class="game-count"><dt>游戏出站命中</dt><dd>{{ gameCount }}</dd></div>
    <div><dt>TUN 发包</dt><dd>{{ totals ? packetCount(totals.tx) : '—' }}</dd></div>
    <div><dt>TUN 回包</dt><dd>{{ totals ? packetCount(totals.rx) : '—' }}</dd></div>
  </dl>
</template>

<style scoped>
.monitor { min-width:0; font-size:13px; font-variant-numeric:tabular-nums; }
header,footer,.rates { display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:5px; }
header div { background:#16183866; border-radius:8px; padding:3px; }
button { border:none; border-radius:6px; padding:4px 10px; background:none; color:#deddfb; }
button[aria-pressed=true] { background:#ffffff30; color:white; }
.rates { margin:12px 0 6px; font-size:16px; color:#68f3de; }
b + b { color:#ffcd89; }
svg { width:100%; height:94px; touch-action:pan-y; cursor:crosshair; }
path { fill:none; vector-effect:non-scaling-stroke; }
path:nth-child(2),path:nth-child(3) { stroke-width:2; }
footer { color:#e3e5ff; }
svg + footer { font-size:11px; color:#c7c7ef; margin-bottom:10px; }
.packet-summary { grid-column: 1 / -1; display: flex; flex-wrap: wrap; gap: 14px 24px; margin: 0; padding-top: 20px; border-top: 1px solid #ffffff36; font-variant-numeric: tabular-nums; }
.packet-summary div { flex: 1 1 auto; }
dt { font-size: 13px; color: #d9e1ff; }
dd { margin: 4px 0 0; font-weight: 600; font-size: 16px; overflow-wrap: anywhere; }
@media(max-width: 535px) {
  .packet-summary .game-count { flex-basis: 100%; }
  dd { font-size: 14px; }
}
</style>
