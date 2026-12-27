<script setup lang="ts">
import { computed, onUnmounted, ref } from 'vue'
import { NButton, NInput } from 'naive-ui'
import { ChevronDown, RefreshCw } from 'lucide-vue-next'
import { api, ApiError, message } from './api'
import { refreshActivity, unitPreview } from './state'

type Member = { pid: number; name: string }
type ApplicationGroup = { id: number; unit: string; members: Member[] }
type Inspection = { revision: number; groups: ApplicationGroup[] }
type Lookup = 'suggest' | 'inspect'

const props = defineProps<{ id: number; manual: boolean }>()
const query = ref('')
const result = ref<Inspection>()
const selected = ref<number[]>([])
const busy = ref<Lookup | 'bind' | 'auto'>()
const error = ref('')
const maxSelected = 16
const queryBytes = computed(() => new TextEncoder().encode(query.value.trim()).length)
const single = computed(() => !query.value && result.value?.groups.length === 1)
const lifetime = new AbortController()
onUnmounted(() => lifetime.abort())

function clearSelection() {
  result.value = undefined
  selected.value = []
  error.value = ''
}

function toggle(event: Event) {
  if (!props.manual && !query.value && (event.target as HTMLDetailsElement).open) void lookup('suggest')
}

async function lookup(action: Lookup) {
  if (busy.value || (action === 'inspect' && (!queryBytes.value || queryBytes.value > 64))) return
  clearSelection()
  if (action === 'suggest') query.value = ''
  busy.value = action
  try {
    const body = action === 'suggest' ? { id: props.id, action } : { id: props.id, action, query: query.value.trim() }
    result.value = await api<Inspection>('acceleration/groups', body, { signal: lifetime.signal })
  } catch (e) {
    if (!lifetime.signal.aborted) error.value = e instanceof ApiError ? message(e) : '无法查找分组，请重试。'
  } finally {
    busy.value = undefined
  }
}

async function update(action: 'bind' | 'auto') {
  if (busy.value) return
  const ids = single.value && result.value ? [result.value.groups[0].id] : selected.value
  if (action === 'bind' && (!result.value || !ids.length)) return
  const binding = result.value && { revision: result.value.revision, group_ids: ids }
  clearSelection()
  busy.value = action
  try {
    await api('acceleration/groups', { id: props.id, action, ...(action === 'bind' ? binding : {}) })
  } catch (e) {
    error.value = e instanceof ApiError ? message(e) : '无法确认操作结果，请查看当前分流状态。'
  } finally {
    await refreshActivity()
    busy.value = undefined
  }
}
</script>

<template>
  <details class="group-routing" @toggle.self="toggle">
    <summary>{{ manual ? '管理手动绑定' : '绑定应用' }} <ChevronDown :size="15" /></summary>
    <NButton v-if="manual" size="small" :loading="busy === 'auto'" @click="update('auto')">恢复自动匹配</NButton>
    <template v-else>
      <div class="lookup-heading">
        <strong>{{ query ? '搜索分组' : '可能的应用' }}</strong>
        <NButton text type="primary" size="small" :disabled="!!busy" @click="lookup('suggest')">
          <template #icon><RefreshCw :size="14" /></template>{{ query ? '查看推荐' : '刷新推荐' }}
        </NButton>
      </div>
      <p v-if="busy === 'suggest'" class="muted" role="status">正在查找应用…</p>
      <p v-else-if="result && !result.groups.length" class="muted" role="status">
        {{ query ? '没有找到可绑定的应用分组。' : '暂无推荐。启动游戏后可刷新，或按进程名搜索。' }}
      </p>
      <template v-else-if="result?.groups.length">
        <fieldset aria-label="选择应用分组">
          <div v-for="group in result.groups" :key="group.id" class="group-option">
            <component :is="single ? 'div' : 'label'" class="group-title">
              <input v-if="!single" v-model="selected" type="checkbox" :value="group.id"
                :disabled="!!busy || (selected.length >= maxSelected && !selected.includes(group.id))" />
              <span>{{ group.members[0].name }}<span v-if="!single" class="pid"> · PID {{ group.members[0].pid }}</span>
                <small>{{ unitPreview(group.unit) }}</small>
              </span>
            </component>
            <details>
              <summary>{{ group.members.length }} 个进程 <ChevronDown :size="14" /></summary>
              <small v-if="unitPreview(group.unit) !== group.unit">{{ group.unit }}</small>
              <ul>
                <li v-for="member in group.members" :key="member.pid">
                  <span>{{ member.name }}</span> <span>{{ member.pid }}</span>
                </li>
              </ul>
            </details>
          </div>
        </fieldset>
        <p class="muted">整组分流，包含后续加入的进程。<template v-if="result.groups.length > maxSelected">最多选择 {{ maxSelected }} 组。</template></p>
        <NButton block type="primary" size="small" :disabled="!!busy || (!single && !selected.length)" @click="update('bind')">
          {{ single ? '绑定此组' : '确认绑定' }}
        </NButton>
      </template>
      <p v-if="busy === 'bind'" class="muted" role="status">正在绑定应用…</p>
      <form @submit.prevent="lookup('inspect')">
        <label for="process-query">进程名或 PID</label>
        <NInput v-model:value="query" placeholder="" :input-props="{ id: 'process-query' }"
          :disabled="!!busy" @update:value="clearSelection" />
        <small v-if="queryBytes > 64" class="muted">搜索内容不能超过 64 字节。</small>
        <NButton size="small" attr-type="submit" :loading="busy === 'inspect'" :disabled="!!busy || !queryBytes || queryBytes > 64">搜索分组</NButton>
      </form>
    </template>
    <p v-if="error" class="notice error" role="alert">{{ error }}</p>
  </details>
</template>

<style scoped>
.group-routing { min-width: 0; border-top: 1px solid var(--line); padding-top: 10px; }
summary, .lookup-heading { justify-content: space-between; }
details:not([open]) > summary svg { transform: none; }
.group-routing[open] > summary { margin-bottom: 10px; }
.lookup-heading { display: flex; align-items: center; font-size: 13px; }
form { display: grid; gap: 6px; margin-top: 12px; }
fieldset { min-width: 0; max-height: 300px; overflow: auto; padding: 0 10px; margin: 8px 0; border: 1px solid var(--line); border-radius: 8px; background: var(--canvas); }
p { font-size: 13px; margin: 8px 0; overflow-wrap: anywhere; }
.group-option { padding: 8px 0; overflow-wrap: anywhere; }
.group-option + .group-option { border-top: 1px solid var(--line); }
.group-title { display: flex; gap: 6px; align-items: center; color: var(--ink); font-size: 13px; font-weight: 600; }
label.group-title { cursor: pointer; }
.pid { white-space: nowrap; }
.group-option summary { padding: 5px 0; color: var(--muted); }
small { display: block; margin-top: 3px; font-weight: 400; color: var(--muted); }
ul { margin: 5px 0; padding: 0; }
li { display: flex; gap: 6px; justify-content: space-between; font-size: 12px; font-variant-numeric: tabular-nums; }
</style>
