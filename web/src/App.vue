<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { darkTheme, NButton, NConfigProvider } from 'naive-ui'
import { Activity as ActivityIcon, ArrowRight, ChevronRight, Gamepad2, Gauge, Github, Layers3, Menu, Moon, Network, Settings2, Sun, Terminal, X } from 'lucide-vue-next'
import { accelerationPhase, canStopAcceleration, servicePhase, hostStatus, account, activity, activityLabel, components, componentBusy, installed, refresh, service, sessionBusy, stateError, stopAcceleration } from './state'
import { message } from './api'
import { repo } from './links'
import AccountMenu from './AccountMenu.vue'
import CatalogPage from './CatalogPage.vue'
import ComponentsPanel from './ComponentsPanel.vue'
import GamePage from './GamePage.vue'
import RoutingStatus from './RoutingStatus.vue'
import OverviewMonitor from './OverviewMonitor.vue'
import RecentGames from './RecentGames.vue'
import SettingsPage from './SettingsPage.vue'
import DiagnosticsPage from './DiagnosticsPage.vue'

const navigation = [
  ['overview', '概览', Gauge],
  ['games', '游戏库', Gamepad2],
  ['components', '客户端组件', Layers3],
  ['debug', '诊断', Terminal],
  ['settings', '设置', Settings2],
] as const
const route = ref(location.hash.slice(1) || 'overview')
const page = computed(() => route.value.split(/[/?]/)[0])
const gameId = computed(() => {
  if (page.value !== 'game') return ''
  try { return decodeURIComponent(route.value.split('/')[1]?.split('?')[0] || '') }
  catch { return '' }
})
const catalogHash = ref('#games')
const menu = ref(false)
const accountMenu = ref<InstanceType<typeof AccountMenu>>()
const error = ref('')
const stop = async () => {
  error.value = ''
  try { await stopAcceleration() } catch (e) { error.value = message(e) }
}
type Appearance = 'light' | 'dark' | 'system'
const storedTheme = localStorage.getItem('appearance')
const appearance = ref<Appearance>(storedTheme === 'light' || storedTheme === 'dark' ? storedTheme : 'system')
const media = matchMedia('(prefers-color-scheme: dark)')
const systemDark = ref(media.matches)
const dark = computed(() => appearance.value === 'dark' || (appearance.value === 'system' && systemDark.value))
const themeAction = computed(() => dark.value ? '切换浅色主题' : '切换深色主题')
function chooseTheme(theme: Appearance) {
  appearance.value = theme
  localStorage.setItem('appearance', theme)
}
function mediaChange(event: MediaQueryListEvent) { systemDark.value = event.matches }

const activeNav = computed(() => page.value === 'game' ? 'games' : page.value)
const pageLabel = computed(() => navigation.find(([key]) => key === activeNav.value)?.[1] ?? '概览')
function readRoute() {
  route.value = location.hash.slice(1) || 'overview'
  menu.value = false
  accountMenu.value?.close()
  error.value = ''
  window.scrollTo(0, 0)
}
const overview = computed(() => !['games', 'game', 'components', 'settings', 'debug'].includes(page.value))
const waitingForComponents = computed(() => !installed.value &&
  (['games', 'game'].includes(page.value) || (overview.value && !sessionBusy.value)))
const showSessionNotice = computed(() => activity.value && !overview.value &&
  !(page.value === 'game' && installed.value && activity.value.gid === gameId.value))
const themeOverrides = {
  common: {
    primaryColor: '#245bd3',
    primaryColorHover: '#3870ed',
    primaryColorPressed: '#1945ad',
    primaryColorSuppl: '#3870ed',
    borderRadius: '8px',
    fontFamily: 'Inter, "Noto Sans SC", "Microsoft YaHei", sans-serif',
  },
}
let stream: EventSource | undefined
let timer: number | undefined
let signalTimer: number | undefined
const revision = ref(0)
function refreshVisible() {
  if (!document.hidden) void refresh()
}
onMounted(() => {
  addEventListener('hashchange', readRoute)
  document.addEventListener('visibilitychange', refreshVisible)
  media.addEventListener('change', mediaChange)
  void refresh()
  stream = new EventSource('/api/events')
  stream.addEventListener('change', () => {
    clearTimeout(signalTimer)
    signalTimer = window.setTimeout(() => {
      revision.value += 1
      void refresh()
    }, 120)
  })
  stream.onopen = () => { void refresh() }
  stream.onerror = () => { void refresh() }
  timer = window.setInterval(() => {
    if (!document.hidden && (stateError.value || componentBusy.value || account.value?.restoring || activity.value || stream?.readyState !== 1)) void refresh()
  }, 1600)
})
onUnmounted(() => {
  removeEventListener('hashchange', readRoute)
  document.removeEventListener('visibilitychange', refreshVisible)
  media.removeEventListener('change', mediaChange)
  stream?.close()
  clearInterval(timer)
  clearTimeout(signalTimer)
})
</script>

<template>
  <NConfigProvider :theme="dark ? darkTheme : null" :theme-overrides="themeOverrides">
    <div class="shell" :class="{ dark }">
      <aside class="sidebar" :class="{ shown: menu }" aria-label="主导航">
        <a class="brand" href="#overview" @click="menu = false">
          <span class="brand-mark"><Network :size="21" /></span>
          <span><strong>UU Linux</strong><small>Hybrid</small></span>
        </a>
        <nav class="nav">
          <a v-for="[key,label,Icon] in navigation" :key="key"
            :href="key === 'games' ? catalogHash : '#' + key" :aria-current="activeNav === key ? 'page' : undefined"
            :class="{ unavailable: key === 'games' && !installed }" @click="menu = false">
            <component :is="Icon" :size="19" :stroke-width="1.8" />
            <span>{{ label }}</span>
          </a>
        </nav>
        <a class="side-footer" href="#settings" @click="menu = false">
          <span class="side-signal" :class="{ off: !service || stateError }"></span>
          <span><strong>本机控制服务</strong><small>{{ servicePhase === 'offline' ? '服务失联' : stateError ? '部分状态不可用' : service ? '运行中' : '连接中' }}</small></span>
        </a>
      </aside>
      <button v-if="menu" class="menu-scrim" aria-label="关闭导航" @click="menu = false"></button>
      <div class="workspace">
        <header class="topbar">
          <div class="top-left">
            <button class="icon-button mobile-toggle" :aria-label="menu ? '关闭导航' : '打开导航'" :aria-expanded="menu" @click="menu = !menu">
              <X v-if="menu" :size="21" /><Menu v-else :size="21" />
            </button>
            <span class="breadcrumb">{{ pageLabel }}</span>
          </div>
          <div class="top-actions">
            <a class="icon-button" :href="repo" target="_blank" rel="noopener noreferrer" aria-label="GitHub 项目仓库" title="GitHub 项目仓库">
              <Github :size="19" />
            </a>
            <button class="icon-button" :aria-label="themeAction" :title="themeAction" @click="chooseTheme(dark ? 'light' : 'dark')">
              <Sun v-if="dark" :size="19" /><Moon v-else :size="19" />
            </button>
            <AccountMenu ref="accountMenu" />
          </div>
        </header>
        <main class="main">
          <p v-if="service?.last_failure && accelerationPhase === 'idle' && (overview || (page === 'game' && gameId === service.last_failure.gid))" class="notice error" role="alert">
            {{ service.last_failure.game }} 加速失败 · {{ service.last_failure.detail }} <a href="#debug">查看诊断</a>
          </p>
          <p v-if="stateError" class="notice error" role="alert">{{ stateError }} <button class="text-button" @click="refresh">重试</button></p>
          <p v-if="service?.stopping" class="notice" role="status">控制服务正在停止。</p>
          <p v-if="!account?.authenticated && !account?.restoring && account?.notice" class="notice" role="status">{{ account.notice }}</p>

          <div v-if="showSessionNotice" class="notice session-notice">
            <span>{{ activity?.game }} · {{ activityLabel }}</span>
            <NButton size="small" :disabled="!canStopAcceleration" @click="stop">停止加速</NButton>
          </div>
          <p v-if="error && showSessionNotice" class="notice error" role="alert">{{ error }}</p>

          <ComponentsPanel v-if="page === 'components' || waitingForComponents" :status="components" />

          <CatalogPage v-else-if="page === 'games' && installed" :key="components?.active_id ?? undefined" :route="route" @catalog="catalogHash = $event" />
          <GamePage v-else-if="page === 'game' && installed" :key="gameId + '/' + components?.active_id" :id="gameId" :back="catalogHash" @login="accountMenu?.open()" />
          <DiagnosticsPage v-else-if="page === 'debug'" :revision="revision" />

          <SettingsPage v-else-if="page === 'settings'" :revision="revision" :appearance="appearance" @theme="chooseTheme" />

          <template v-else>
            <div class="page-heading"><h1>加速概览</h1></div>
            <section class="hero" aria-label="当前加速">
              <div class="hero-content">
                <span class="hero-state"><span class="state-dot" :class="{ live: activity?.ready && !activity?.stopping }"></span>{{ accelerationPhase === 'starting' ? (activity ? '2/3 启动路由引擎' : '1/3 请求加速授权') : activityLabel }}</span>
                <h2 v-if="activity && installed">
                  <a :href="'#game/' + encodeURIComponent(activity.gid)">{{ activity.game }} <ChevronRight :size="24" aria-hidden="true" /></a>
                </h2>
                <h2 v-else>{{ activity?.game || (accelerationPhase === 'starting' ? '准备加速' : '暂无加速会话') }}</h2>
                <p>{{ activity ? activity.node + ' · 路由模式' : (accelerationPhase === 'starting' ? '正在建立加速连接。' : '从游戏库选择游戏，由客户端匹配合适的路由节点。') }}</p>
                <RoutingStatus />
                <NButton v-if="activity" color="#ffced9" ghost :disabled="!canStopAcceleration" @click="stop">停止加速</NButton>
                <NButton v-else tag="a" :href="catalogHash" type="primary">浏览游戏 <ArrowRight :size="17" /></NButton>
              </div>
              <OverviewMonitor v-if="activity?.ready && !activity.stopping" :key="activity.id" :session="activity" />
              <div v-else class="hero-graphic" aria-hidden="true">
                <i></i><i></i><i></i><span><ActivityIcon :size="65" :stroke-width="1.2" /></span>
              </div>
            </section>
            <p v-if="error" class="notice error" role="alert">{{ error }}</p>
            <a v-if="service?.host_ingress === null" class="notice error" href="#debug">流量接入 · {{ hostStatus }}，查看诊断</a>
            <RecentGames v-if="installed" :key="components?.active_id || components?.build || undefined" :revision="revision" />
          </template>
        </main>
      </div>
    </div>
  </NConfigProvider>
</template>
