<script setup lang="ts">
import GameImage from './GameImage.vue'
import RoutingStatus from './RoutingStatus.vue'
import GroupRouting from './GroupRouting.vue'
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { NButton, NModal, NPagination, NSelect } from 'naive-ui'
import { ArrowLeft, CheckCircle2, ChevronRight, RefreshCw, Zap } from 'lucide-vue-next'
import { api, flight, gameQuery, message, modes, number, platformLabel } from './api'
import type { Activity, Game, Node, NodePage, Zone } from './api'
import { account, activity, activityLabel, canStopAcceleration, canLogIn, canQueryNodes, canRestoreAccount, canStartAcceleration, pendingGame, refresh, stopAcceleration } from './state'

const props = defineProps<{ id: string; back: string }>()
const emit = defineEmits<{ login: [] }>()
const game = ref<Game>()
const zones = ref<{ value: string; label: string }[]>([])
const zone = ref('')
const nodes = ref<NodePage>()
const loading = ref(false)
const error = ref('')
const gameError = ref('')
const feedback = ref('')
const detail = ref<Node>()
const detailText = ref('')
const canCopy = ref(false)
const starting = computed(() => pendingGame.value === props.id)
const activeHere = computed(() => activity.value?.gid === props.id)
const groupSession = computed(() => {
  const current = activity.value
  if (!activeHere.value || !current?.ready || !current.host_connected || current.stopping || !current.routing) return null
  const { state, source } = current.routing
  return state === 'waiting' || (state === 'bound' && source === 'manual') ? current : null
})
function isCurrent(node: Node) {
  const current = activity.value
  return activeHere.value && current?.ready && !current.stopping && !!node.id && node.id === current.node_id
}
const phase = computed(() => {
  if (starting.value) return { step: 1, label: '请求加速授权' }
  if (activeHere.value && canStopAcceleration.value && !activity.value?.ready) return { step: 2, label: '启动路由引擎与网络接入' }
  return null
})
const canStart = computed(() => nodes.value?.can_auto_select && canStartAcceleration.value && !loading.value)
const isAuthenticated = computed(() => account.value?.authenticated === true)
let generation = 0
let detailRequest = 0
onMounted(async () => {
  if (!props.id) { gameError.value = '没有找到这款游戏。'; return }
  try { game.value = await api<Game>(`catalog/${encodeURIComponent(props.id)}`) }
  catch (e) { gameError.value = message(e) }
})
onUnmounted(() => { generation++; detailRequest++ })

watch([game, canQueryNodes], ([selected, available]) => {
  generation++
  loading.value = false
  nodes.value = undefined
  zone.value = ''
  zones.value = []
  error.value = feedback.value = ''
  closeDetail()
  if (selected && available) void reload()
})

function setZones(groups: Zone[], preferred: string) {
  let automatic: string | undefined
  zones.value = groups.flatMap(group => group.servers.map(server => {
    if (!automatic && [group.name, server.name].some(label => label.trim() === '智能匹配')) automatic = server.sid
    const label = [group.name, server.name !== group.name && server.name !== '所有服务器' ? server.name : ''].filter(Boolean).join(' · ')
    return { value: server.sid, label: label || server.sid }
  }))
  zone.value = zones.value.some(s => s.value === preferred) ? preferred : automatic || zones.value[0]?.value || ''
}

// A page can outlive a login and the controller's eight cached game profiles.
async function reload(options: { selected?: string; manual?: boolean; page?: number } = {}) {
  const { selected = zone.value, manual, page } = options
  if (!game.value || !canQueryNodes.value || loading.value) return
  const current = generation
  loading.value = true
  if (!page) nodes.value = undefined
  error.value = feedback.value = ''
  try {
    await gameQuery(async () => {
      if (current !== generation) return
      if (!page) {
        if (!zones.value.length || manual) {
          const cached = await api<Zone[] | null>(flight(props.id, 'zones'))
          if (current !== generation) return
          const groups = cached === null || (manual && !cached.length) ? await api<Zone[]>(flight(props.id, 'zones'), {}) : cached
          if (current !== generation) return
          setZones(groups, selected)
        } else zone.value = selected
        if (!zone.value) { error.value = '网易当前没有返回可选区服。'; return }
        await api(flight(props.id, 'profile'), { sid: zone.value })
        if (current !== generation) return
      }
      const params = new URLSearchParams({ sid: zone.value, page: String(page ?? 1) })
      const result = await api<NodePage>(flight(props.id, `nodes?${params}`))
      if (current === generation) nodes.value = result
    })
  } catch (e) {
    if (current === generation) {
      nodes.value = undefined
      error.value = message(e)
    }
  } finally { if (current === generation) loading.value = false }
}
async function start(node?: Node) {
  const selected = nodes.value
  if (!canStart.value || !selected?.sid || selected.revision == null) return
  closeDetail()
  pendingGame.value = props.id
  feedback.value = ''
  error.value = ''
  try {
    const response = await api<Activity>(flight(props.id, 'start'), { sid: selected.sid, revision: selected.revision, node_index: node?.index })
    activity.value = response
    feedback.value = ''
  } catch (e) { feedback.value = message(e) }
  finally { pendingGame.value = ''; await refresh() }
}
async function stop() {
  feedback.value = ''
  try { await stopAcceleration() } catch (e) { feedback.value = message(e) }
}
function closeDetail() { detail.value = undefined; detailRequest++ }
async function openNode(node: Node) {
  const selected = nodes.value
  if (!selected?.sid || selected.revision == null) return
  detail.value = node
  detailText.value = '正在读取节点字段…'
  canCopy.value = false
  const request = ++detailRequest
  try {
    const params = new URLSearchParams({ sid: selected.sid, revision: String(selected.revision) })
    const fields = await api<unknown>(flight(props.id, `nodes/${node.index}?${params}`))
    if (detailRequest !== request) return
    detailText.value = JSON.stringify(fields, null, 2)
    canCopy.value = true
  } catch (e) { if (detailRequest === request) detailText.value = message(e) }
}
const copied = ref(false)
async function copyFields() {
  try { await navigator.clipboard.writeText(detailText.value); copied.value = true }
  catch { copied.value = false }
}
function loadLabel(node: Node) {
  return node.total && node.online != null ? `${Math.round(100 * node.online / node.total)}%` : '未知'
}
</script>

<template>
  <a :href="back" class="standalone-link back-link"><ArrowLeft :size="16" /> 返回游戏库</a>
  <div v-if="activeHere && (!game || !isAuthenticated)" class="notice session-notice">
    <span>{{ activity?.game }} · {{ activityLabel }}</span>
    <NButton :disabled="!canStopAcceleration" @click="stop">停止加速</NButton>
  </div>
  <p v-if="feedback && activeHere && (!game || !isAuthenticated)" class="notice error" role="alert">{{ feedback }}</p>
  <div v-if="gameError" class="notice error" role="alert">{{ gameError }}</div>
  <p v-else-if="!game" class="panel empty" role="status">正在读取游戏信息…</p>
  <template v-else>
    <header class="page-heading game-heading">
      <GameImage :id="game.id" kind="logo" />
      <div><h1>{{ game.name }}</h1><p>{{ [platformLabel(game.platform), game.free ? '免费支持' : '', game.subtitle !== game.name ? game.subtitle : ''].filter(Boolean).join(' · ') }}</p></div>
    </header>
    <div class="game-layout">
      <section class="panel game-actions">
        <h2>加速设置</h2>
        <template v-if="isAuthenticated">
          <label v-if="canQueryNodes" for="zone-select">区服</label>
          <NSelect v-if="canQueryNodes" id="zone-select" :value="zone || null" :options="zones" :loading="loading" :disabled="loading || Boolean(pendingGame)" placeholder="等待区服列表" @update:value="selected => reload({ selected })" />
          <NButton v-if="activeHere" type="error" secondary :disabled="!canStopAcceleration" @click="stop">{{ !canStopAcceleration ? '停止中' : '停止加速' }}</NButton>
          <NButton v-else type="primary" :loading="starting" :disabled="!canStart" @click="start()"><template #icon><Zap :size="16" /></template>自动加速</NButton>
          <NButton v-if="canQueryNodes" :disabled="loading || Boolean(pendingGame)" @click="reload({ manual: true })"><template #icon><RefreshCw :size="16" /></template>刷新节点</NButton>
          <div v-if="phase" class="acceleration-progress" role="status">
            <div class="progress-heading"><strong>{{ phase.step }}/3</strong> {{ phase.label }}</div>
            <div class="progress-segments" aria-hidden="true"><span v-for="step in 3" :key="step" :class="{ filled: step <= phase.step }"></span></div>
          </div>
          <div v-else-if="activeHere && activity?.ready && canStopAcceleration" class="session-detail" role="status">
            <strong :class="{ connected: activity.host_connected }">
              <CheckCircle2 v-if="activity.host_connected" :size="16" />{{ activity.host_connected ? '已加速' : '隔离会话已就绪' }}
            </strong>
            <span>{{ activity.node }}</span>
            <RoutingStatus />
            <small v-if="!activity.host_connected">宿主游戏和浏览器仍走原有网络。</small>
          </div>
          <p v-if="feedback || (activeHere && !canStopAcceleration)" class="action-status" role="status">{{ feedback || '正在停止并恢复网络…' }}</p>
        </template>
        <template v-else><p class="muted">{{ account?.restoring ? '正在恢复登录会话。' : '登录后查询节点并启动加速。' }}</p><NButton type="primary" :disabled="!canLogIn && !canRestoreAccount" @click="emit('login')">{{ canRestoreAccount ? '恢复会话' : '登录网易账号' }}</NButton></template>
        <GroupRouting v-if="groupSession?.routing"
          :key="`${groupSession.id}/${groupSession.routing.revision}/${groupSession.routing.state}/${groupSession.routing.source}`"
          :id="groupSession.id" :manual="groupSession.routing.state === 'bound'" />
      </section>
      <section class="panel node-panel">
        <header class="list-heading"><h2>候选节点</h2><span class="muted">{{ nodes ? `${number.format(nodes.total)} 个节点` : '' }}</span></header>
        <p v-if="error" class="notice error" role="alert">{{ error }}</p>
        <p v-else-if="loading && !nodes" class="empty" role="status">正在查询区服与节点…</p>
        <p v-else-if="!isAuthenticated" class="empty">登录后可查看区服和节点延迟。</p>
        <p v-else-if="!canQueryNodes" class="notice">当前组件没有可用于加速的引擎。<a href="#components">查看组件兼容性</a></p>
        <p v-else-if="nodes && !nodes.nodes.length" class="notice">{{ zones.length > 1 ? '当前区服暂无可用路由节点，可以试试其他区服。' : '这款游戏暂无可用路由节点。' }}</p>
        <div v-if="nodes?.nodes.length" class="node-list">
          <div class="node-row node-labels" aria-hidden="true"><span>节点</span><span>延迟</span><span>模式</span><span>负载</span><span></span></div>
          <button v-for="node in nodes.nodes" :key="node.index" type="button" class="node-row" :aria-current="isCurrent(node) ? 'true' : undefined" @click="copied = false; openNode(node)">
            <span class="node-name">
              <strong>{{ node.name || `节点 ${node.index + 1}` }}</strong>
              <small v-if="isCurrent(node)" class="current-node">{{ activity?.host_connected ? '加速中' : '隔离会话' }}</small>
              <small v-if="node.location && node.location !== node.name">{{ node.location }}</small>
            </span>
            <span class="node-delay">{{ node.rtt != null ? node.rtt + ' ms' : '未知' }}</span>
            <span class="node-mode">{{ modes[node.mode || ''] || node.mode || '未知' }}</span>
            <span class="node-load">{{ loadLabel(node) }}</span>
            <ChevronRight :size="16" />
          </button>
        </div>
        <div v-if="nodes && nodes.pages > 1" class="pagination"><NPagination :page="nodes.page" :page-count="nodes.pages" :page-slot="5" :disabled="loading" @update:page="page => reload({ page })" /></div>
      </section>
    </div>
    <NModal to=".shell" :show="Boolean(detail)" preset="card" class="node-modal" :title="detail?.name || '节点详情'" @update:show="!$event && closeDetail()">
      <pre class="node-json">{{ detailText }}</pre>
      <div class="actions">
        <NButton :disabled="!canCopy" @click="copyFields">{{ copied ? '已复制' : '复制 JSON' }}</NButton>
        <span v-if="detail && isCurrent(detail)" class="current-node">当前使用中</span>
        <NButton v-else-if="detail" type="primary" :disabled="!canStart" @click="start(detail)">使用此节点</NButton>
      </div>
    </NModal>
  </template>
</template>
