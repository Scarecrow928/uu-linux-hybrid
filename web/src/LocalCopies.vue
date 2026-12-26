<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue'
import { NButton, NModal, NPopconfirm, NSelect } from 'naive-ui'
import { api, message, number, type ComponentState, type LocalComponent, type LocalComponents } from './api'
import { componentMutationReason, mutateComponents } from './state'

const props = defineProps<{ status: ComponentState }>()
const local = ref<LocalComponents>()
const loading = ref(false)
const localError = ref('')
const localNotice = ref('')
const copied = ref('')
const pendingRetention = ref<number>()
const retentionOptions = [1, 2, 3, 5, 10, 0].map(value => ({
  value, label: value === 0 ? '不限' : String(value),
}))
const items = computed(() => [...(local.value?.items ?? [])].sort((a, b) =>
  b.installed_at - a.installed_at || b.build - a.build))
const newestBuild = computed(() => Math.max(0, ...items.value.filter(item => item.valid).map(item => item.build)))
const canMutate = computed(() => !loading.value && !componentMutationReason.value && !localError.value)
const date = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'short' })

let localRequest: AbortController | undefined
async function loadLocal() {
  loading.value = true
  localRequest?.abort()
  const request = new AbortController()
  localRequest = request
  try {
    const result = await api<LocalComponents>('components/local', undefined, { signal: request.signal })
    if (request.signal.aborted) return
    local.value = result
    localError.value = ''
  } catch (error) {
    if (!request.signal.aborted) localError.value = message(error)
  } finally {
    if (!request.signal.aborted) loading.value = false
  }
}
watch(() => props.status.revision, () => {
  pendingRetention.value = undefined
  localNotice.value = ''
  void loadLocal()
}, { immediate: true })
onUnmounted(() => localRequest?.abort())

function versionPath(item: LocalComponent) {
  return `components/local/${encodeURIComponent(item.id)}`
}
async function change(action: () => Promise<{ ok: true }>, notice: string) {
  if (!canMutate.value) return
  localNotice.value = ''
  try {
    const previousRevision = props.status.revision
    await mutateComponents(action)
    if (previousRevision === props.status.revision) await loadLocal()
    localNotice.value = notice
  } catch (error) {
    await loadLocal()
    localNotice.value = message(error)
  }
}
function saveRetention(retention: number) {
  pendingRetention.value = undefined
  return change(() => api('components/retention', { retention }), '已更新保留版本数。')
}
function chooseRetention(retention: number) {
  const current = local.value?.retention
  if (!canMutate.value || retention === current || current === undefined) return
  if (retention && (!current || retention < current)) pendingRetention.value = retention
  else void saveRetention(retention)
}
async function copyPath(item: LocalComponent) {
  try {
    await navigator.clipboard.writeText(item.path)
    copied.value = item.id
  } catch {
    copied.value = ''
    localNotice.value = '复制路径失败，可选中文本手动复制。'
  }
}
</script>

<template>
  <section class="local-components" aria-label="本地版本">
    <div class="list-heading local-version-header">
      <h2>本地版本</h2>
      <div v-if="local" :key="status.revision" class="component-actions">
        <label for="component-retention">保留版本数</label>
        <NSelect id="component-retention" class="retention-select" :value="local.retention"
          :options="retentionOptions" :disabled="!canMutate" @update:value="chooseRetention" />
        <NPopconfirm positive-text="删除全部" negative-text="取消"
          @positive-click="change(() => api('components/local', undefined, { method: 'DELETE' }), '已删除全部本地版本。')">
          <template #trigger><NButton type="error" secondary :disabled="!canMutate || !items.length">删除全部</NButton></template>
          删除全部本地版本后，需要重新下载组件才能使用游戏库和加速。网易账号会保留。
        </NPopconfirm>
      </div>
    </div>
    <p class="muted">按安装时间从新到旧排列。同一构建多次安装各算一份。已启用的版本和最新下载的副本会保留。</p>
    <p v-if="componentMutationReason" class="muted" role="status">{{ componentMutationReason }}</p>
    <p v-if="localError" class="notice error" role="alert">
      {{ localError }} <button class="text-button" @click="loadLocal">重试</button>
    </p>
    <p v-else-if="!local" class="muted" role="status">正在读取本地版本…</p>
    <p v-else-if="!items.length" class="muted">暂无本地版本。</p>
    <p v-if="localNotice" class="action-status" role="status">{{ localNotice }}</p>
    <article v-for="item in items" :key="item.id" class="panel local-version">
      <div class="local-version-header">
        <h3>
          构建 {{ item.build }}
          <span v-if="item.active" class="pill">已启用</span>
          <span v-if="!item.valid" class="pill">文件异常</span>
        </h3>
        <div class="component-actions">
          <NButton size="small" @click="copyPath(item)">{{ copied === item.id ? '已复制' : '复制路径' }}</NButton>
          <NPopconfirm v-if="!item.active && item.valid" positive-text="启用" negative-text="取消"
            @positive-click="change(() => api(versionPath(item) + '/activate', {}, { timeoutMs: 300_000 }), `已启用构建 ${item.build}。`)">
            <template #trigger><NButton size="small" :disabled="!canMutate">启用</NButton></template>
            {{ item.build < newestBuild ? `构建 ${item.build} 是旧版本，可能无法连接官方服务。确认启用？` : `确认启用构建 ${item.build}？` }}
          </NPopconfirm>
          <NPopconfirm positive-text="删除" negative-text="取消"
            @positive-click="change(() => api(versionPath(item), undefined, { method: 'DELETE', timeoutMs: 480_000 }), `已删除构建 ${item.build}。`)">
            <template #trigger><NButton size="small" type="error" secondary :disabled="!canMutate">删除</NButton></template>
            {{ item.active ? '删除后优先启用最近安装且可加速的副本。若都无法加速，仍会尝试保留游戏目录。' : `确认删除构建 ${item.build}？` }}
          </NPopconfirm>
        </div>
      </div>
      <p class="muted">安装时间 {{ date.format(item.installed_at * 1000) }}<span v-if="item.files.length"> · {{ (item.files.reduce((sum, file) => sum + file.size, 0) / 1048576).toFixed(1) }} MiB</span></p>
      <p class="version-path"><code>{{ item.path }}</code></p>
      <details v-if="item.files.length">
        <summary>文件列表 ({{ item.files.length }})</summary>
        <ul class="component-files">
          <li v-for="file in item.files" :key="file.name"><code>{{ file.name }}</code><span>{{ number.format(file.size) }} 字节</span></li>
        </ul>
      </details>
    </article>
    <NModal :show="pendingRetention !== undefined" preset="card" title="减少保留版本数" class="retention-modal"
      @update:show="!$event && (pendingRetention = undefined)">
      <p>确认将保留版本数减少至 {{ pendingRetention }}？多余的本地版本可能会被清理。</p>
      <template #footer>
        <div class="component-actions">
          <NButton @click="pendingRetention = undefined">取消</NButton>
          <NButton type="primary" :disabled="!canMutate" @click="pendingRetention !== undefined && saveRetention(pendingRetention)">确认</NButton>
        </div>
      </template>
    </NModal>
  </section>
</template>
