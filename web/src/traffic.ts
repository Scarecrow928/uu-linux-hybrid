import { computed, ref, shallowRef, watch } from 'vue'
import { api, number, type Activity, type SessionMetrics } from './api'

export function bytes(n: number) {
  const i = Math.min(4, Math.floor(Math.log(Math.max(1,n)) / Math.log(1024)))
  return (n / 1024 ** i).toFixed(i ? 1 : 0) + ' ' + ['B','KiB','MiB','GiB','TiB'][i]
}

export const packetCount = (n: number) => number.format(n) + ' 包'

export function useTraffic(session: () => Activity | null, interval: number) {
  const binding = computed(() => {
    const active = session()
    return active?.host_connected && active.routing?.state === 'bound' ? active.routing.revision : undefined
  })
  const snapshot = shallowRef<SessionMetrics>()
  const offline = ref(false)
  watch([() => session()?.id, binding], ([id], _, onCleanup) => {
    if (snapshot.value?.id !== id) snapshot.value = undefined
    offline.value = false
    if (id == null) return
    const lifetime = new AbortController()
    const signal = lifetime.signal
    let busy = false
    async function refresh() {
      if (busy || document.hidden) return
      busy = true
      try {
        const data = await api<SessionMetrics | null>('acceleration/metrics', undefined, { signal, timeoutMs: 3000 })
        if (signal.aborted) return
        offline.value = data?.id !== id
        if (data && !offline.value) snapshot.value = data
      } catch {
        if (!signal.aborted) offline.value = true
      } finally { busy = false }
    }
    void refresh()
    const timer = window.setInterval(refresh, interval)
    document.addEventListener('visibilitychange', refresh)
    onCleanup(() => {
      lifetime.abort()
      clearInterval(timer)
      document.removeEventListener('visibilitychange', refresh)
    })
  }, { immediate: true })
  const gameSample = computed(() => {
    const game = snapshot.value?.game
    return !offline.value && game && game.revision === binding.value ? game : null
  })
  const gameCount = computed(() => gameSample.value
    ? packetCount(gameSample.value.packets) + ' · ' + bytes(gameSample.value.bytes)
    : '暂无有效采样')
  const totals = computed(() => offline.value ? undefined : snapshot.value?.totals)
  return { snapshot, offline, binding, gameSample, gameCount, totals }
}
