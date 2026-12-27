<script setup lang="ts">
import { onUnmounted, ref } from 'vue'
import { NButton, NInput, NModal } from 'naive-ui'
import { api, ApiError, message } from './api'
import { refresh, service } from './state'

const emit = defineEmits<{ close: [] }>()
const wechat = ref(false)
const agreed = ref(false)
const agreement = ref<HTMLInputElement>()
const needsAgreement = ref(false)
const phone = ref('')
const code = ref('')
const attempt = ref('')
const pending = ref('')
const status = ref('')
const seconds = ref(0)
let cooldown: number | undefined
let expires = 0
function tick() {
  seconds.value = Math.max(0, Math.ceil((expires - Date.now()) / 1000))
  clearTimeout(cooldown)
  if (seconds.value) cooldown = window.setTimeout(tick, 1000)
}
function changePhone(value: string) {
  phone.value = value
  attempt.value = ''
  code.value = ''
}
async function send() {
  if (pending.value || seconds.value) return
  if (!agreed.value) {
    needsAgreement.value = true
    agreement.value?.focus()
    return
  }
  if (!/^1\d{10}$/.test(phone.value.trim())) { status.value = '请输入 11 位中国大陆手机号。'; return }
  pending.value = 'send'
  status.value = ''
  try {
    const result = await api<{ result: number; attempt?: string }>('account/sms/send', { phone: phone.value.trim() })
    if (!agreement.value) return
    expires = Date.now() + 60_000
    tick()
    attempt.value = result.result === 200 ? result.attempt || '' : ''
    status.value = attempt.value ? '已发送验证码，请查看手机短信。' : `网易发码结果 ${result.result}。`
  } catch (error) { status.value = message(error) }
  finally { pending.value = '' }
}
async function signIn() {
  if (!agreed.value || pending.value || !attempt.value || !/^\d{6}$/.test(code.value.trim())) return
  pending.value = 'login'
  status.value = ''
  try {
    const result = await api<{ authenticated: boolean; result: number }>('account/sms/verify', { code: code.value.trim(), attempt: attempt.value })
    if (result.authenticated) {
      await refresh()
      emit('close')
    } else status.value = `网易未接受验证码（${result.result}）。`
  } catch (error) {
    if (error instanceof ApiError && [410, 502].includes(error.status)) attempt.value = ''
    status.value = message(error)
  } finally {
    code.value = ''
    pending.value = ''
  }
}
onUnmounted(() => clearTimeout(cooldown))
</script>

<template>
  <NModal to=".shell" :show="true" preset="card" title="登录网易账号" class="login-card" @update:show="!$event && emit('close')">
    <div class="segment login-tabs" role="group" aria-label="登录方式">
      <button type="button" :aria-pressed="!wechat" @click="wechat = false">手机验证码</button>
      <button type="button" :aria-pressed="wechat" :disabled="Boolean(pending)" @click="wechat = true">微信扫码</button>
    </div>
    <p v-if="wechat" class="muted">暂不支持微信扫码登录。</p>
    <p v-else-if="service && !service.account_enabled">局域网模式下无法登录。请关闭局域网测试并将监听地址设为 127.0.0.1。</p>
    <template v-else>
      <form class="form-stack" @submit.prevent="signIn">
        <label for="login-phone">手机号</label>
        <NInput :value="phone" :input-props="{ id:'login-phone', autocomplete:'tel-national', inputmode:'tel' }" :maxlength="11" :disabled="Boolean(pending)" placeholder="11 位中国大陆手机号" @update:value="changePhone" />
        <label for="login-code">验证码</label>
        <div class="code-row">
          <NInput v-model:value="code" :input-props="{ id:'login-code', autocomplete:'one-time-code', inputmode:'numeric' }" :maxlength="6" :disabled="!attempt || Boolean(pending)" placeholder="6 位验证码" />
          <NButton :loading="pending === 'send'" :disabled="Boolean(pending) || seconds > 0" @click="send">{{ seconds ? seconds + ' 秒后重试' : '获取验证码' }}</NButton>
        </div>
        <div class="login-agreement" :class="{ invalid: needsAgreement }">
          <input ref="agreement" id="uu-agreement" :aria-invalid="needsAgreement" @change="needsAgreement = false" v-model="agreed" type="checkbox" :disabled="Boolean(pending)" aria-labelledby="agreement-label agreement-link" />
          <span><label id="agreement-label" for="uu-agreement">我已阅读并同意</label><a id="agreement-link" href="https://uu.163.com/license/20221221/38387_1058618.html" target="_blank" rel="noopener noreferrer">《网易 UU 加速器使用许可及服务协议》</a></span>
        </div>
        <span v-if="needsAgreement" class="agreement-error" role="alert">请先阅读并勾选服务协议。</span>
        <NButton type="primary" attr-type="submit" :loading="pending === 'login'" :disabled="!agreed || !attempt || !/^\d{6}$/.test(code)">登录</NButton>
      </form>
      <p v-if="status" class="action-status" role="status">{{ status }}</p>
    </template>
  </NModal>
</template>
