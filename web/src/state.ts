import { computed, ref, type Ref } from 'vue'
import { api, ApiError, message } from './api'
import type { AccountState, Activity, ComponentState, ServiceState } from './api'

export const components = ref<ComponentState>()
export const account = ref<AccountState | null>()
export const activity = ref<Activity | null>()
export const service = ref<ServiceState>()
const stateErrors = ref<Record<string, string>>({})
export const stateError = computed(() => Object.values(stateErrors.value).filter(Boolean).join('；'))
export const componentNotice = ref('')
export const stopping = ref(false)
export const updating = ref(false)
export const pendingGame = ref('')
const changingComponents = ref(false)
export const componentBusy = computed(() => changingComponents.value || updating.value || components.value?.updating ||
  Boolean(components.value?.task && components.value.task !== 'idle'))
const taskLabels = {
  idle: '', initializing: '正在恢复已启用组件', rechecking: '正在重新检测引擎', checking: '检查官方版本', downloading: '下载官方安装包', installing: '安装官方组件',
  validating: '校验官方组件', switching: '正在切换启用版本', cleaning: '正在清理本地版本',
}
export const componentTaskLabel = computed(() => components.value?.update_stage ||
  taskLabels[components.value?.task ?? 'idle'] || (changingComponents.value ? '正在处理组件' : '检查官方版本'))
export const sessionBusy = computed(() => Boolean(activity.value || pendingGame.value || stopping.value))
export const canUpdateComponents = computed(() => Boolean(servicePhase.value === 'online' && components.value?.managed &&
  !componentBusy.value && !service.value?.stopping))
export const canLogIn = computed(() => installed.value && servicePhase.value === 'online' &&
  !stateErrors.value['账号'] && service.value?.account_enabled === true && !service.value.stopping &&
  account.value?.authenticated === false && !account.value.restoring)
export const canRestoreAccount = computed(() => canLogIn.value && account.value?.can_retry_restore === true)
export const canQueryNodes = computed(() => installed.value && account.value?.authenticated === true && components.value?.acceleration_ready === true)
export const canStartAcceleration = computed(() => canQueryNodes.value && !changingComponents.value &&
  servicePhase.value === 'online' && !stateErrors.value['加速'] && !stateErrors.value['组件'] &&
  !['initializing', 'switching', 'cleaning', 'rechecking'].includes(components.value?.task ?? '') &&
  !pendingGame.value && !stopping.value && !activity.value?.stopping && !service.value?.stopping)
export const componentMutationReason = computed(() => {
  if (servicePhase.value !== 'online' || stateErrors.value['组件']) return '正在等待控制服务确认组件状态。'
  if (sessionBusy.value) return '加速会话结束后才能管理本地版本。'
  if (!components.value?.managed) return '当前服务以只读方式管理组件。'
  if (service.value?.stopping) return '控制服务正在停止。'
  if (componentBusy.value) return '组件操作正在进行。'
  if (activity.value === undefined || stateErrors.value['加速']) return '无法确认当前加速状态。'
  return ''
})
export const installed = computed(() => Boolean(components.value?.build && components.value.catalog_ready))
export const servicePhase = computed(() => stateErrors.value['控制服务'] ? 'offline' : service.value ? 'online' : 'connecting')
export const componentPhase = computed(() => installed.value ? 'ready' : components.value?.error ? 'broken' : 'missing')
export const accelerationPhase = computed(() => stopping.value || activity.value?.stopping ? 'stopping'
  : activity.value?.ready ? 'active' : activity.value || pendingGame.value ? 'starting' : 'idle')
export const canStopAcceleration = computed(() => Boolean(activity.value && accelerationPhase.value !== 'stopping'))
export const activityLabel = computed(() => ({
  stopping: '停止中', active: activity.value?.host_connected ? '加速中' : '隔离会话已就绪',
  starting: '启动中', idle: '空闲',
})[accelerationPhase.value])

export const hostStatus = computed(() => !service.value ? '接入状态未知'
  : service.value.host_disabled ? '宿主机接入已禁用'
    : service.value.host_ingress === null ? '接入权限异常'
      : service.value.host_ingress ? '宿主机接入待命' : '隔离模式')

function refreshState<T>(label: string, state: Ref<T>, query: () => Promise<T>) {
  let current: Promise<void> | undefined
  let queued: Promise<void> | undefined

  function start() {
    current = (async () => {
      try {
        state.value = await query()
        delete stateErrors.value[label]
      } catch (error) {
        stateErrors.value[label] = `${label}状态可能已过期（${message(error)}）`
      }
    })().finally(() => { current = undefined })
    return current
  }

  return function load() {
    if (queued) return queued
    if (!current) return start()
    queued = current.then(() => {
      queued = undefined
      return start()
    })
    return queued
  }
}

const refreshService = refreshState('控制服务', service, () => api<ServiceState>('service'))
const refreshComponents = refreshState('组件', components, () => api<ComponentState>('components'))
const refreshAccount = refreshState('账号', account, async () => {
  try { return await api<AccountState>('account/status') }
  catch (error) {
    if (error instanceof ApiError && error.status === 404) return null
    // A busy account can reuse a known snapshot. On first load we need a retry.
    if (error instanceof ApiError && error.status === 409 && account.value) return account.value
    throw error
  }
})
export const refreshActivity = refreshState('加速', activity, async () => {
  try { return await api<Activity | null>('acceleration') }
  catch (error) {
    if (error instanceof ApiError && error.status === 404) return null
    throw error
  }
})

export async function refresh() {
  await Promise.all([refreshService(), refreshComponents(), refreshAccount(), refreshActivity()])
}

async function restoreAfterFirstInstall(wasInstalled: boolean) {
  if (wasInstalled || !installed.value) return
  await refreshAccount()
  if (!account.value?.authenticated && canRestoreAccount.value) {
    try { await api('account/restore', {}) }
    catch { /* The account endpoint reports restore failures. */ }
    await refreshAccount()
  }
}

export async function updateComponents(mode: 'check' | 'repair' = 'check') {
  if (!canUpdateComponents.value) return
  updating.value = true
  const wasInstalled = installed.value
  componentNotice.value = ''
  try {
    const path = mode === 'repair' ? 'components/repair' : 'components'
    const result = await api<{ build: number; changed: boolean }>(path, {}, { timeoutMs: 480_000 })
    componentNotice.value = mode === 'repair' ? `已重新下载并启用构建 ${result.build}`
      : result.changed ? `已启用构建 ${result.build}` : `构建 ${result.build} 已是当前版本`
    await refresh()
    await restoreAfterFirstInstall(wasInstalled)
  } catch (error) {
    componentNotice.value = message(error)
  } finally {
    updating.value = false
    void refresh()
  }
}

export async function mutateComponents(action: () => Promise<{ ok: true }>) {
  if (componentMutationReason.value) throw new Error(componentMutationReason.value)
  componentNotice.value = ''
  changingComponents.value = true
  const wasInstalled = installed.value
  try {
    await action()
  } finally {
    await refreshComponents()
    changingComponents.value = false
  }
  await restoreAfterFirstInstall(wasInstalled)
}

export async function stopAcceleration() {
  if (!activity.value || !canStopAcceleration.value) return
  stopping.value = true
  const id = activity.value.id
  try {
    await api('acceleration/stop', { id }, { timeoutMs: 8_000 })
    if (activity.value?.id === id) activity.value = { ...activity.value, stopping: true }
  } finally {
    stopping.value = false
    void refreshActivity()
  }
}

// Keep instance IDs out of compact labels. The expanded view shows the original.
export function unitPreview(unit: string) {
  return unit.replaceAll('\\x2d', '-').replace(/@[0-9a-f]{12,}\./i, '@….')
}

export const gameRouting = computed(() => {
  const a = activity.value
  if (!a?.ready || !a.host_connected || a.stopping) return ''
  const routing = a.routing
  if (!routing) return a.web_only ? '网页加速' : '按域名分流'
  if (routing.state === 'waiting') return '等待自动匹配游戏'
  if (routing.state === 'unsupported') return '游戏分组不可用，仅按域名分流'
  const sources = { steam: 'Steam 自动匹配', process: '进程自动匹配', manual: '手动绑定' }
  const source = routing.source ? sources[routing.source] : '游戏分流已启用'
  return `${source} · ${routing.groups} 个分组`
})
