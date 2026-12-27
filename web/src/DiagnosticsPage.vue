<script setup lang="ts">
import { bytes, packetCount, useTraffic } from './traffic'
import { computed, onUnmounted, ref, watch } from 'vue'
import { NButton, NInput } from 'naive-ui'
import { ChevronDown } from 'lucide-vue-next'
import { api, message } from './api'
import { account, activity, gameRouting, componentBusy, components, hostStatus, installed, service, sessionBusy } from './state'
import { duration, formatRecord, labels, time, type Check, type OperationRecord } from './diagnostics'
import EngineCompatibility from './EngineCompatibility.vue'
import ComponentValidationProgress from './ComponentValidationProgress.vue'
import OperationLog from './OperationLog.vue'

type Snapshot = { checks: Check[]; operations: OperationRecord[] }
const props = defineProps<{ revision: number }>()
const data = ref<Snapshot>({ checks: [], operations: [] })
const error = ref('')
const action = ref('')
const domain = ref('')
const offlineBusy = computed(() => data.value.operations.some(row => row.name === '离线自检' && row.outcome === 'running'))
const busy = computed(() => Boolean(action.value) || offlineBusy.value || service.value?.stopping)
const engineBusy = computed(() => busy.value || sessionBusy.value || componentBusy.value)
const groups = [
  ['environment', '系统环境'], ['storage', '数据目录'], ['catalog', '客户端组件'],
  ['credential', '账号与凭据'], ['host_authorization', 'hostd'], ['tun', 'TUN'],
  ['tun2proxy', 'Tun2Proxy'], ['route_bridge', '路由桥接'],
]
const login = computed(() => account.value?.restoring ? '恢复中' : account.value?.authenticated ? '已登录'
  : account.value ? '未登录' : '账号不可用')
const checks = computed(() => groups.map(([key, name]): Check => {
  let check = data.value.checks.find(item => item.key === key)
  if (key === 'credential') {
    const session = data.value.checks.find(item => item.key === 'account')
    if (session && (!check || (session.checked_at ?? 0) > (check.checked_at ?? 0))) check = session
  }
  const row = check ? { ...check, name } : { key, name, outcome: 'unchecked', detail: '', steps: [] }
  if (key === 'credential') row.detail = [login.value, row.detail].filter(Boolean).join(' · ')
  if (!installed.value && ['tun2proxy','route_bridge'].includes(key)) {
    return { key, name, outcome: 'skipped', detail: '请先启用客户端组件', steps: [] }
  }
  return row
}))
const current = computed(() => activity.value?.ready && !activity.value.stopping ? activity.value : null)
const { binding, gameSample, gameCount, totals, offline } = useTraffic(() => current.value, 3000)
const traffic = computed(() => {
  const t = totals.value
  const rows: { label: string; value: string }[] = []
  const count = (packets: number, size: number) => packetCount(packets) + ' · ' + bytes(size)
  if (binding.value != null) rows.push({ label: '游戏出站命中', value: gameCount.value })
  rows.push({ label: 'TUN 上传', value: t ? count(t.tx, t.up) : '—' },
    { label: 'TUN 下载', value: t ? count(t.rx, t.down) : '—' })
  return rows
})
const routing = computed(() => {
  const id = current.value?.steam_id
  return [gameRouting.value, id && 'Steam AppID ' + id].filter(Boolean).join(' · ')
})
const tools = [
  ['steam_direct','Steam 社区直连','diagnostics/steam-community'],
  ['steam_accelerated','Steam 社区加速链路','diagnostics/steam-accelerated'],
  ['route_check','当前会话域名检测','diagnostics/route-check'],
]
const tested = ref('')
watch(() => activity.value?.id, () => { tested.value = '' })
const feedback = ref('')
let timer: number
async function copy(text: string) {
  try {
    await navigator.clipboard.writeText(text)
    feedback.value = '已复制，已省略自由文本和个人信息'
  } catch { feedback.value = '无法访问剪贴板，请检查浏览器权限或使用 localhost' }
  clearTimeout(timer)
  timer = window.setTimeout(() => { feedback.value = '' }, 3000)
}
const buildInfo = ref<{version: string | null; commit: string | null; target: string}>()
void api<{ build: typeof buildInfo.value }>('settings').then(settings => { buildInfo.value = settings.build }).catch(() => {})
async function copyChecks() {
  const build = buildInfo.value
  const stats = current.value ? [routing.value, ...traffic.value.map(row => row.label + ' ' + row.value)] : []
  const engines = components.value?.engines
  const compatibility = engines ? [`路由引擎 ${engines.route.status}`, `进程引擎 ${engines.process.status}`] : []
  await copy(['uu-linux-hybrid', build?.version, build?.commit, build?.target,
    '组件 ' + (components.value?.build ?? '未启用'), ...compatibility, login.value, ...stats, ...checks.value.map(formatRecord)].filter(Boolean).join('\n'))
}
onUnmounted(() => clearTimeout(timer))
let request: AbortController | undefined
async function read() {
  request?.abort()
  const task = new AbortController()
  request = task
  try {
    const snapshot = await api<Snapshot>('diagnostics', undefined, { signal: task.signal })
    if (!task.signal.aborted) data.value = snapshot
  }
  catch (e) { if (!task.signal.aborted) error.value = message(e) }
  finally { if (request === task) request = undefined }
}
async function run(endpoint: string, body = {}) {
  if (busy.value) return
  action.value = endpoint
  tested.value = tools.find(tool => tool[2] === endpoint)?.[0] ?? ''
  error.value = ''
  const timeoutMs = endpoint === 'probe' ? 120_000 : endpoint.startsWith('probe/') ? 60_000 : undefined
  try { await api(endpoint, body, { timeoutMs }) } catch (e) { error.value = message(e) }
  finally { await read(); action.value = '' }
}
watch(() => props.revision, read, { immediate: true })
watch(offlineBusy, (running, _, onCleanup) => {
  if (!running) return
  const poll = window.setInterval(() => { if (!request) void read() }, 3000)
  onCleanup(() => window.clearInterval(poll))
})
onUnmounted(() => request?.abort())
</script>

<template>
  <div class="page-heading heading-actions">
    <div><h1>诊断</h1><p>流量接入 · {{ activity?.host_connected ? '宿主机已接入' : hostStatus }}</p></div>
    <div class="actions">
      <NButton @click="copyChecks">复制诊断信息</NButton>
      <NButton type="primary" :loading="action === 'probe' || offlineBusy" :disabled="engineBusy" @click="run('probe')">运行离线自检</NButton>
    </div>
  </div>
  <section v-if="current" class="panel traffic" aria-label="游戏流量诊断">
    <header><strong>{{ current.game }}</strong><span class="muted">{{ routing }}</span></header>
    <dl>
      <div v-for="row in traffic" :key="row.label"><dt>{{ row.label }}</dt><dd>{{ row.value }}</dd></div>
    </dl>
    <small v-if="offline" class="muted">暂时无法读取流量，正在重试。</small>
    <small v-else class="muted">
      <template v-if="binding != null">游戏命中按本次绑定累计<template v-if="gameSample">（采样于 {{ time.format(gameSample.sampled_at_ms) }}）</template>。</template>
      TUN 统计整个会话，每 3 秒刷新。
    </small>
  </section>
  <p v-if="feedback" class="copy-result panel" role="status">{{ feedback }}</p>
  <p v-if="error" class="notice error" role="alert">{{ error }}</p>
  <p v-if="sessionBusy || componentBusy" class="muted">请在加速或组件操作结束后运行离线自检。</p>
  <EngineCompatibility :disabled="busy" />
  <ComponentValidationProgress />
  <section class="panel checks" aria-label="检测项目">
    <details v-for="row in checks" :key="row.key">
      <summary class="diag-row">
        <strong>{{ row.name }}</strong><span class="pill" :class="row.outcome">{{ labels[row.outcome] }}</span>
        <span class="muted">{{ row.detail || (row.key === 'route_bridge' ? '单独检测本地 HTTP 和 UDP 收发' : '运行离线自检后查看结果') }}</span>
        <span class="elapsed">{{ duration(row.elapsed_ms) }}</span><ChevronDown :size="15" />
      </summary>
      <div class="diag-body">
        <time v-if="row.checked_at" class="muted">上次检查 {{ time.format(row.checked_at) }}</time>
        <ul v-if="row.steps.length" class="steps">
          <li v-for="(step,index) in row.steps" :key="index">
            <span :class="step.outcome">{{ labels[step.outcome] }}</span> · {{ step.name }} <small>{{ step.detail }}</small>
          </li>
        </ul>
        <NButton v-if="row.key === 'route_bridge'" size="small" :disabled="engineBusy || !installed"
          :loading="action === 'diagnostics/route-bridge'" @click="run('diagnostics/route-bridge')">检测路由桥接</NButton>
        <NButton v-else-if="row.key === 'tun2proxy'" size="small" :disabled="engineBusy || !installed"
          :loading="action === 'probe/tun2proxy'" @click="run('probe/tun2proxy')">检测路由引擎</NButton>
        <span v-else-if="!row.checked_at && !row.steps.length">尚无检测记录。</span>
      </div>
    </details>
  </section>
  <details class="panel tools">
    <summary><strong>网络测试</strong><ChevronDown :size="15" /></summary>
    <form v-for="[key,title,endpoint] in tools" :key="key"
      @submit.prevent="run(endpoint, key === 'route_check' ? { host:domain.trim() } : {})">
      <span>{{ title }}</span>
      <NInput v-if="key === 'route_check'" v-model:value="domain" placeholder="steamcommunity.com"
        :maxlength="253" :input-props="{ 'aria-label': '检测域名' }" />
      <NButton size="small" attr-type="submit" :loading="action === endpoint"
        :disabled="busy || (key === 'steam_direct' ? sessionBusy : !activity?.ready || activity.stopping || (key === 'route_check' && !domain.trim()))">
        {{ key === 'steam_direct' ? '检测直连' : key === 'route_check' ? '检测域名' : '检测当前会话' }}
      </NButton>
      <small v-if="tested === key && !action && !error">{{ data.checks.find(row => row.key === key)?.detail }}</small>
    </form>
  </details>
  <OperationLog :operations="data.operations" @refresh="read" @copy="copy" />
</template>

<style scoped>
.traffic { padding:16px 18px; margin-bottom:16px; }
.traffic header { display:flex; gap:6px 16px; flex-wrap:wrap; overflow-wrap:anywhere; }
.traffic dl { display:grid; grid-template-columns:repeat(auto-fit,minmax(min(190px,100%),1fr)); gap:12px; margin:16px 0; }
.traffic dt { color:var(--muted); font-size:13px; }
.traffic dd { font-variant-numeric:tabular-nums; font-weight:600; margin:4px 0 0; overflow-wrap:anywhere; }
.checks,.tools { padding:0 18px; }
.checks details + details,.tools form { border-top:1px solid var(--line); }
.diag-row { grid-template-columns:126px 70px 1fr 76px 16px; overflow-wrap:anywhere; }
.diag-body time { display:block; margin-bottom:8px; }
.tools { margin-top:16px; }
.tools summary { padding:14px 0; justify-content:space-between; }
.tools form { display:flex; flex-wrap:wrap; align-items:center; gap:10px; padding:12px 0; }
.tools form span { margin-right:auto; }
.tools .n-input { max-width:240px; }
.tools small { width:100%; overflow-wrap:anywhere; }
.copy-result { position:fixed; z-index:20; bottom:24px; left:50%; transform:translateX(-50%); padding:12px; }
@media(max-width:760px) {
  .heading-actions { flex-wrap:wrap; }
  .diag-row { grid-template-columns:1fr auto auto 16px; gap:6px; }
  .diag-row .muted { grid-row:2; grid-column:1 / -1; }
  .checks,.tools { padding:0 12px; }
}
</style>
