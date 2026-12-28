import { expect, test, type Page } from '@playwright/test'
import type { AccountState, Activity, ComponentState, LocalComponent, Routing } from '../src/api'

const game = { id: 'steam', name: 'Steam 商店', subtitle: 'Steam 社区与商店', platform: 'client', free: true }
const session: Activity = { steam_id: null, routing: null, id: 5, gid: 'steam', game: game.name, node: '华东 · 上海', node_id: 'east', web_only: false, ready: true, host_connected: true, stopping: false, component_build: 5263 }
const waiting: Routing = { state: 'waiting', source: null, groups: 0, revision: 1 }
const steamBound: Routing = { state: 'bound', source: 'steam', groups: 1, units: ['app-steam-app730-42.scope'], revision: 2 }
const signedOut = { authenticated: false, persisted: false, restoring: false, can_retry_restore: false, account_label: null, membership: null, notice: null }
const localVersion = (build: number, active: boolean): LocalComponent => ({
  id: `fixture-${build}`, build, active, valid: true,
  installed_at: 1_750_000_000,
  path: `/fixture/versions/${build}`,
  files: [
    { name: 'catalog.data', size: 128 },
    { name: 'fixture.dll', size: 2097152 },
  ],
})

type Fixture = {
  build: number | null
  account: AccountState
  active: typeof session | null
  items?: LocalComponent[]
  initializing?: boolean
  processOnly?: boolean
  emptyNodes?: boolean
  nodeMode?: string
}
async function fixture(page: Page, setup: Partial<Fixture> = {}, failedUpdates = 0) {
  const state: Fixture = { build: 5263, account: { ...signedOut }, active: null, ...setup }
  const actions: string[] = []
  let completeUpdate: () => void = () => {}
  const updateComplete = new Promise<void>(resolve => { completeUpdate = resolve })
  let inUpdate = false
  let revision = 0
  let retention = 2
  let items = state.items ?? (state.build ? [localVersion(state.build - 1, false), localVersion(state.build, true)] : [])
  let updateStep = 2
  const defaultEngines: NonNullable<ComponentState['engines']> = {
    route: { status: 'compatible', detail: '路由离线检查通过。' },
    process: { status: 'unsupported', detail: '进程引擎接口暂未支持。' },
  }
  let engines: NonNullable<ComponentState['engines']> = state.processOnly ? {
    route: { status: 'failed', detail: '隔离路由检测失败。' },
    process: { status: 'compatible', detail: '回环通过。' },
  } : defaultEngines
  const stages = [
    { task: 'checking', label: '检查官方版本' },
    { task: 'downloading', label: '下载官方安装包' },
    { task: 'installing', label: '安装并提取组件' },
    { task: 'validating', label: '校验并启用组件' },
  ]
  let zone = 'auto'
  let startGate: Promise<void> | undefined
  let approveStart: () => void = () => {}
  await page.context().route('**/api/**', async route => {
    const url = new URL(route.request().url())
    const path = url.pathname.slice(5)
    const method = route.request().method()
    const post = method === 'POST'
    if (method !== 'GET') actions.push(path)
    if (path.startsWith('components/local/') && method !== 'GET') {
      const id = path.split('/')[2]
      const item = items.find(item => item.id === id)
      expect(item).toBeDefined()
      if (post && path.endsWith('/recheck')) {
        expect(route.request().postDataJSON()).toEqual({})
        expect(item?.active).toBe(true)
        engines = { route: { status: 'compatible', detail: '路由离线检查通过。' },
          process: { status: 'failed', detail: '进程引擎冷态加载失败。' } }
      } else if (post) {
        state.build = item!.build
        engines = defaultEngines
        items = items.map(item => ({ ...item, active: item.id === id }))
      } else {
        items = items.filter(item => item.id !== id)
        if (item?.active) {
          const replacement = items.filter(item => item.valid).sort((a, b) => b.installed_at - a.installed_at)[0]
          state.build = replacement?.build ?? null
          if (replacement) replacement.active = true
        }
      }
      revision++
      return route.fulfill({ json: { ok: true } })
    }
    switch (path) {
      case 'recent': return route.fulfill({ json: [] })
      case 'cache': return route.fulfill({ json: { images: { count: 0, bytes: 0 }, wine_bytes: 0, writable: true } })
      case 'events': return route.fulfill({ status: 204 })
      case 'service': return route.fulfill({ json: { account_enabled: true, host_ingress: true, host_disabled: false, stopping: false } })
      case 'components/local':
        if (method === 'DELETE') {
          items = []
          state.build = null
          revision++
          return route.fulfill({ json: { ok: true } })
        }
        return route.fulfill({ json: { retention, items } })
      case 'components/retention':
        retention = route.request().postDataJSON().retention
        revision++
        return route.fulfill({ json: { ok: true } })
      case 'components/repair':
      case 'components':
        if (post) {
          if (failedUpdates > 0) {
            failedUpdates--
            return route.fulfill({ status: 502, body: '无法下载官方安装包。' })
          }
          inUpdate = true
          await updateComplete
          state.build = 5263
          if (!items.length) items = [localVersion(state.build, true)]
          revision++
          inUpdate = false
          return route.fulfill({ json: { build: state.build, changed: true } })
        }
        return route.fulfill({ json: {
          build: state.initializing ? null : state.build,
          acceleration_ready: !state.initializing && Boolean(state.build) && engines.route.status === 'compatible',
          catalog_ready: !state.initializing && Boolean(state.build),
          error: null,
          managed: true,
          revision: String(revision),
          active_id: state.initializing ? null : (items.find(item => item.active)?.id ?? null),
          task: state.initializing ? 'initializing' : inUpdate ? stages[updateStep - 1].task : 'idle',
          engines: state.initializing || !state.build ? null : engines,
          validation_step: state.initializing ? 2 : inUpdate && updateStep === 4 ? 3 : null,
          updating: inUpdate,
          update_stage: inUpdate ? stages[updateStep - 1].label : null,
          update_step: inUpdate ? updateStep : null,
        } })
      case 'account/status': return route.fulfill({ json: state.account })
      case 'account/sms/send': return route.fulfill({ json: { result: 200, attempt: 'fixture' } })
      case 'account/sms/verify':
        state.account = { ...signedOut, authenticated: true, persisted: true }
        return route.fulfill({ json: { result: 200, authenticated: true } })
      case 'account/restore':
        state.account = { ...signedOut, authenticated: true, persisted: true }
        return route.fulfill({ status: 204 })
      case 'account/logout':
        state.account = { ...signedOut }
        return route.fulfill({ status: 204 })
      case 'acceleration': return route.fulfill({ json: state.active })
      case 'acceleration/stop':
        expect(route.request().postDataJSON()).toEqual({ id: 5 })
        state.active = null
        return route.fulfill({ status: 204 })
      case 'catalog': return route.fulfill({ json: { games: [game], page: 1, pages: 1, total: 1 } })
      case 'catalog/steam': return route.fulfill({ json: game })
      case 'games/steam/zones': return route.fulfill({ json: [
        { name: '智能匹配', servers: [{ sid: 'auto', name: '智能匹配' }] },
        { name: '亚洲', servers: [{ sid: 'asia', name: '亚洲' }] },
      ] })
      case 'games/steam/profile':
        zone = route.request().postDataJSON().sid
        return route.fulfill({ status: 204 })
      case 'games/steam/nodes': return route.fulfill({ json: {
        nodes: state.emptyNodes ? [] : [{ index: 15, id: 'east', name: '华东 · 上海', location: '上海', mode: state.nodeMode ?? 'tun2proxy', rtt: 24, total: 100, online: 19 }],
        sid: zone, revision: 16, can_auto_select: !state.emptyNodes, total: state.emptyNodes ? 0 : 1, page: 1, pages: 1,
      } })
      case 'games/steam/nodes/15': return route.fulfill({ json: { type: 'tun2proxy', location: '上海' } })
      case 'games/steam/start':
        expect(route.request().postDataJSON()).toEqual({ sid: 'asia', revision: 16, node_index: 15 })
        if (startGate) await startGate
        state.active = { ...session, ready: !startGate, host_connected: !startGate }
        return route.fulfill({ json: state.active })
      case 'diagnostics': return route.fulfill({ json: { checks: [], operations: [] } })
      default: return route.fulfill({ status: 404, body: path })
    }
  })
  return {
    state, actions, completeUpdate,
    setUpdateStep: (step: number) => { updateStep = step },
    holdStart: () => { startGate = new Promise(resolve => { approveStart = resolve }) },
    approveStart: () => approveStart(),
  }
}

test('空卷安装后可以浏览游戏并在详情完成登录', async ({ page }) => {
  const backend = await fixture(page, { build: null, nodeMode: 'route' })
  await page.goto('/')
  await expect(page.getByRole('heading', { name: '准备客户端' })).toBeVisible()
  await expect(page.getByRole('button', { name: '登录', exact: true })).toBeDisabled()
  await page.getByRole('button', { name: '下载 / 更新客户端' }).click()
  backend.completeUpdate()
  await expect(page.getByRole('heading', { name: '加速概览' })).toBeVisible()
  await page.getByRole('link', { name: '浏览游戏' }).click()
  await page.getByRole('textbox', { name: '搜索游戏' }).fill('Steam')
  await expect.poll(() => new URL(page.url()).hash).toContain('q=Steam')
  await page.getByRole('link', { name: /Steam 商店/ }).click()
  await page.getByRole('button', { name: '登录网易账号' }).click()
  await page.getByLabel('手机号').fill('10000000000')
  await page.getByRole('button', { name: '获取验证码' }).click()
  await expect(page.getByText('请先阅读并勾选服务协议。')).toBeVisible()
  await expect(page.getByRole('checkbox', { name: /我已阅读并同意/ })).toBeFocused()
  expect(backend.actions).not.toContain('account/sms/send')
  await page.getByRole('checkbox', { name: /我已阅读并同意/ }).check()
  await page.getByRole('button', { name: '获取验证码' }).click()
  await page.getByLabel('验证码', { exact: true }).fill('000000')
  const agreement = page.getByRole('checkbox', { name: /我已阅读并同意/ })
  await agreement.uncheck()
  await expect(page.getByRole('dialog').getByRole('button', { name: '登录', exact: true })).toBeDisabled()
  await agreement.check()
  await page.getByRole('dialog').getByRole('button', { name: '登录', exact: true }).click()
  await expect(page.getByRole('button', { name: '自动加速' })).toBeEnabled()
  const selector = page.locator('#zone-select')
  await expect(selector).toContainText('智能匹配')
  await selector.click()
  await page.getByText('亚洲', { exact: true }).last().click()
  await page.getByRole('button', { name: /华东 · 上海/ }).click()
  await expect(page.getByRole('dialog')).toContainText('tun2proxy')
  backend.holdStart()
  await page.getByRole('button', { name: '使用此节点' }).click()
  await expect(page.getByText('请求加速授权', { exact: false })).toContainText('1/3')
  backend.approveStart()
  await expect(page.getByText('启动路由引擎与网络接入', { exact: false })).toContainText('2/3')
  backend.state.active = { ...session, host_connected: false }
  await expect(page.getByText('隔离会话已就绪')).toBeVisible()
  await expect(page.getByText('宿主游戏和浏览器仍走原有网络。')).toBeVisible()
  await expect(page.locator('.current-node')).toHaveText('隔离会话')
  backend.state.active = { ...session, steam_id: 730, routing: waiting }
  await expect(page.getByText('等待自动匹配游戏')).toBeVisible()
  backend.state.active = { ...session, steam_id: 730, routing: steamBound }
  await expect(page.getByText('app-steam-app730-42.scope')).toBeVisible()
  await expect(page.getByText('已加速', { exact: true })).toBeVisible()
  await expect(page.locator('.progress-segments')).toHaveCount(0)
  await expect(page.getByRole('button', { name: '停止加速' })).toBeEnabled()
  await page.getByRole('button', { name: '停止加速' }).click()
  await expect(page.getByRole('button', { name: '自动加速' })).toBeEnabled()
})

test('迁移提示可恢复，更新期间仍能从概览停止加速', async ({ page }) => {
  const backend = await fixture(page, {
    account: { ...signedOut, can_retry_restore: true, notice: '本地会话解密失败，请挂载原密钥。' },
    active: { ...session },
  })
  await page.goto('/')
  await page.getByRole('button', { name: '恢复会话', exact: true }).click()
  await expect(page.getByRole('status')).toContainText('原密钥')
  await page.getByRole('button', { name: '重试恢复' }).click()
  await page.getByRole('button', { name: '网易账号', exact: true }).click()
  await expect(page.getByText('登录已加密保存')).toBeVisible()
  await page.getByRole('link', { name: '客户端组件', exact: true }).click()
  await page.getByRole('button', { name: '下载 / 更新客户端' }).click()
  await page.getByRole('link', { name: '概览', exact: true }).click()
  await expect(page.getByText('加速中', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: '停止加速' }).click()
  await expect(page.getByRole('heading', { name: '暂无加速会话' })).toBeVisible()
  backend.completeUpdate()
  expect(backend.actions).toEqual(['account/restore', 'components', 'acceleration/stop'])
})

test('桌面浅色与手机深色页面可用', async ({ page }, info) => {
  await fixture(page, { account: { ...signedOut, authenticated: true, persisted: true }, active: { ...session } })
  await page.goto('/')
  await expect(page.getByRole('heading', { name: game.name })).toBeVisible()
  await page.screenshot({ path: info.outputPath('desktop.png'), fullPage: true })
  await page.setViewportSize({ width: 390, height: 844 })
  await page.getByRole('button', { name: '切换深色主题' }).click()
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390)
  await page.screenshot({ path: info.outputPath('mobile.png'), fullPage: true })
  await page.getByRole('button', { name: '打开导航' }).click()
  await page.getByRole('link', { name: '游戏库', exact: true }).click()
  await expect(page.getByRole('heading', { name: '游戏库' })).toBeVisible()
  await expect(page.getByRole('link', { name: /Steam 商店/ })).toBeVisible()
})

test('失败的首装可重试，过期会话返回登录入口', async ({ page }) => {
  const backend = await fixture(page, { build: null }, 1)
  await page.goto('/')
  const update = page.getByRole('button', { name: '下载 / 更新客户端' })
  await update.click()
  await expect(page.getByRole('status').filter({ hasText: '无法下载官方安装包' })).toBeVisible()
  await expect(update).toBeEnabled()
  await update.click()
  backend.completeUpdate()
  await expect(page.getByRole('heading', { name: '加速概览' })).toBeVisible()
  backend.state.account = { ...signedOut, notice: '网易未接受保存的会话。请使用短信登录。' }
  await page.reload()
  await expect(page.getByRole('status')).toContainText('请使用短信登录')
  await page.getByRole('button', { name: '登录', exact: true }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
})

test('组件和账号查询失败时，概览仍能发现并停止已运行的会话', async ({ page }) => {
  const backend = await fixture(page, { active: { ...session } })
  await page.route('**/api/components', route => route.fulfill({ status: 503 }))
  await page.route('**/api/account/status', route => route.fulfill({ status: 503 }))
  await page.goto('/')
  await expect(page.getByRole('alert')).toContainText('组件状态可能已过期')
  await expect(page.getByRole('alert')).toContainText('账号状态可能已过期')
  await expect(page.getByRole('heading', { name: game.name })).toBeVisible()
  await page.getByRole('button', { name: '停止加速' }).click()
  await expect.poll(() => backend.actions).toContain('acceleration/stop')
  await expect(page.getByRole('button', { name: '停止加速' })).toBeHidden()
})

test('宿主授权异常时概览显示异常并可打开调试页', async ({ page }) => {
  await fixture(page)
  await page.route('**/api/service', route => route.fulfill({
    json: { account_enabled: true, host_ingress: null, stopping: false },
  }))
  await page.goto('/')
  await page.getByRole('link', { name: /流量接入.*接入权限异常/ }).click()
  await expect(page).toHaveURL(/#debug$/)
})

test('首次账号状态未知时禁用登录，恢复后再开放', async ({ page }) => {
  await fixture(page)
  // Keep SSE open and idle, so only the failed status read triggers a retry.
  await page.addInitScript(() => {
    Object.defineProperty(window, 'EventSource', { value: class extends EventTarget {
      readyState = 1
      close() {}
    } })
  })
  let busy = true
  await page.route('**/api/account/status', route => busy
    ? route.fulfill({ status: 409, body: '正在处理上一项操作' })
    : route.fallback())
  await page.goto('/')
  await expect(page.getByRole('heading', { name: '暂无加速会话' })).toBeVisible()
  const login = page.getByRole('button', { name: '登录', exact: true })
  await expect(page.getByRole('alert')).toContainText('账号状态可能已过期')
  await expect(login).toBeDisabled()
  busy = false
  await expect(login).toBeEnabled()
})

test('普通查询超时后仍可重新读取状态', async ({ page }) => {
  await fixture(page)
  let recover: () => void = () => {}
  const recovered = new Promise<void>(resolve => { recover = resolve })
  let reads = 0
  await page.route('**/api/account/status', async route => {
    ++reads
    await recovered
    await route.fulfill({ json: { ...signedOut, authenticated: true, account_label: '本地测试账号' } }).catch(() => {})
  })
  await page.goto('/')
  await expect.poll(() => reads).toBe(1)
  await expect(page.getByRole('alert')).toContainText('账号状态可能已过期（读取超时）', { timeout: 10_000 })
  recover()
  await expect(page.getByRole('button', { name: '本地测试账号' })).toBeVisible()
})


test('重新下载需要确认，显示实际阶段并保留现有加速', async ({ page }) => {
  const backend = await fixture(page, { active: { ...session } })
  await page.goto('/#components')
  const repair = page.getByRole('button', { name: '重新下载并修复' })
  await repair.click()
  await page.getByRole('button', { name: '取消', exact: true }).click()
  expect(backend.actions).toEqual([])
  await repair.click()
  await page.getByRole('button', { name: '重新下载', exact: true }).click()
  await expect(page.getByRole('status').filter({ hasText: /2\/4.*下载官方安装包/s })).toBeVisible()
  await expect(repair).toBeDisabled()
  backend.setUpdateStep(4)
  await expect(page.getByRole('status').filter({ hasText: /4\/4.*校验并启用组件/s })).toBeVisible()
  backend.completeUpdate()
  await expect(page.getByRole('status').filter({ hasText: '已重新下载并启用构建 5263' })).toBeVisible()
  await page.getByRole('link', { name: '概览', exact: true }).click()
  await expect(page.getByRole('button', { name: '停止加速' })).toBeEnabled()
  expect(backend.actions).toEqual(['components/repair'])
})

test('首装完成时等待旧查询结束，再用新的状态恢复登录', async ({ page }) => {
  const backend = await fixture(page, { build: null, account: { ...signedOut, can_retry_restore: true } })
  let releaseOldRead: () => void = () => {}
  const oldRead = new Promise<void>(resolve => { releaseOldRead = resolve })
  let held = false
  await page.route('**/api/components', async route => {
    if (route.request().method() === 'GET' && backend.actions.includes('components') && !held) {
      held = true
      await oldRead
      return route.fulfill({ json: { build: null, catalog_ready: false, managed: true, revision: '0', task: 'downloading', updating: true } })
    }
    return route.fallback()
  })

  await page.goto('/#components')
  await expect(page.getByRole('button', { name: '恢复会话', exact: true })).toBeDisabled()
  await page.getByRole('button', { name: '下载 / 更新客户端' }).click()
  await expect.poll(() => held).toBe(true)
  const response = page.waitForResponse(res => res.url().endsWith('/api/components') && res.request().method() === 'POST')
  backend.completeUpdate()
  await response
  releaseOldRead()
  await expect(page.getByText('当前构建 5263')).toBeVisible()
  await expect(page.getByRole('heading', { name: '构建 5263 已启用' })).toBeVisible()
  await expect(page.getByRole('button', { name: '网易账号', exact: true })).toBeVisible()
  expect(backend.actions).toEqual(['components', 'account/restore'])
})

test('离线自检使用独立超时，页面显示后台任务仍在运行', async ({ page }) => {
  await fixture(page)
  await page.addInitScript(() => {
    const timeout = AbortSignal.timeout.bind(AbortSignal)
    Object.defineProperty(window, 'testTimeouts', { value: [] })
    AbortSignal.timeout = (ms) => {
      (window as unknown as { testTimeouts: number[] }).testTimeouts.push(ms)
      return timeout(ms)
    }
  })
  let running = false
  await page.route('**/api/diagnostics', route => route.fulfill({ json: {
    checks: [], operations: running ? [{ id: 1, timestamp: Date.now(), name: '离线自检', category: '自检', outcome: 'running', summary: '', steps: [] }] : [],
  } }))
  await page.route('**/api/probe', route => {
    running = true
    return route.fulfill({ status: 504, body: '仍在执行' })
  })
  await page.goto('/#debug')
  await expect(page.getByRole('button', { name: /进程引擎|LocalProxy/ })).toHaveCount(0)
  const probe = page.getByRole('button', { name: '运行离线自检' })
  await probe.click()
  await expect(page.getByRole('alert')).toContainText('仍在执行')
  await expect(probe).toBeDisabled()
  expect(await page.evaluate(() => (window as unknown as { testTimeouts: number[] }).testTimeouts)).toContain(120_000)
  running = false
  await expect(probe).toBeEnabled()
})

test('登录窗口说明扫码限制，只提供手机验证码', async ({ page }) => {
  const backend = await fixture(page)
  await page.goto('/')
  await page.getByRole('button', { name: '登录', exact: true }).click()
  const checkbox = page.locator('#uu-agreement')
  expect(await checkbox.evaluate(el => el.getBoundingClientRect().top > document.querySelector('#login-code')!.getBoundingClientRect().bottom)).toBe(true)
  await page.getByRole('dialog').screenshot({ path: 'test-results/login.png' })
  await page.setViewportSize({ width: 320, height: 740 })
  await page.getByRole('button', { name: '获取验证码' }).click()
  await expect(page.getByText('请先阅读并勾选服务协议。')).toBeVisible()
  expect(await page.getByRole('dialog').evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true)
  await page.getByRole('dialog').screenshot({ path: 'test-results/login-mobile.png' })
  await page.getByRole('button', { name: '微信扫码' }).click()
  await expect(page.getByText('暂不支持微信扫码登录。')).toBeVisible()
  await expect(page.getByLabel('手机号')).toHaveCount(0)
  await page.getByRole('button', { name: '手机验证码' }).click()
  await expect(page.getByRole('button', { name: '获取登录码' })).toHaveCount(0)
  await page.getByRole('button', { name: '获取验证码' }).click()
  await expect(page.getByText('请先阅读并勾选服务协议。')).toBeVisible()
  await expect(page.getByRole('checkbox', { name: /我已阅读并同意/ })).toBeFocused()
  expect(backend.actions).not.toContain('account/sms/send')
  expect(backend.actions).toEqual([])
})

test('加速期间仍可更新组件，停止后才可管理本地版本', async ({ page }) => {
  const backend = await fixture(page, { active: { ...session } })
  await page.goto('/#components')
  const update = page.getByRole('button', { name: '下载 / 更新客户端' })
  const removeAll = page.getByRole('button', { name: '删除全部', exact: true })
  await expect(update).toBeEnabled()
  await expect(removeAll).toBeDisabled()
  await expect(page.getByText('加速会话结束后才能管理本地版本。')).toBeVisible()
  await page.getByRole('button', { name: '停止加速' }).click()
  await expect(removeAll).toBeEnabled()
  expect(backend.actions).toEqual(['acceleration/stop'])
})

test('手机管理本地版本，另一窗口刷新组件清单', async ({ page, context }) => {
  const backend = await fixture(page, { account: { ...signedOut, authenticated: true, persisted: true } })
  const other = await context.newPage()
  let sendChange: () => void = () => {}
  const change = new Promise<void>(resolve => { sendChange = resolve })
  let subscribed = false
  await other.route('**/api/events', async route => {
    if (subscribed) return route.fulfill({ status: 204 })
    subscribed = true
    await change
    await route.fulfill({ contentType: 'text/event-stream', body: 'event: change\ndata: {}\n\n' })
  })
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/#components')
  await other.goto('/#components')
  await page.bringToFront()
  await expect(page.getByRole('heading', { name: '本地版本' })).toBeVisible()
  await expect(other.getByText('当前构建 5263')).toBeVisible()
  const rows = page.getByRole('region', { name: '本地版本' }).getByRole('article')
  for (const tab of [page, other]) {
    const tags = tab.locator('.local-version').first().locator('h3 .pill')
    await expect(tags).toHaveText(['已启用'])
    await expect(tab.getByRole('region', { name: '已启用组件的引擎兼容性' })).toContainText('暂不兼容')
  }
  const latest = rows.first()
  await expect(latest.getByRole('heading', { name: '构建 5263 已启用' })).toBeVisible()
  await expect(latest.getByText('/fixture/versions/5263', { exact: true })).toBeVisible()
  await expect(latest.getByText(/2\.0 MiB/)).toBeVisible()
  await latest.getByText('文件列表 (2)', { exact: true }).click()
  await expect(latest.getByRole('listitem')).toHaveText([
    /catalog\.data\s*128 字节/,
    /fixture\.dll\s*2,097,152 字节/,
  ])
  await page.getByRole('button', { name: '启用', exact: true }).click()
  await expect(page.getByText(/低于|较早|旧版本/)).toBeVisible()
  await page.getByRole('button', { name: '启用', exact: true }).last().click()
  await expect(page.getByText('当前构建 5262')).toBeVisible()
  await expect.poll(() => subscribed).toBe(true)
  sendChange()
  await expect(other.getByText('当前构建 5262')).toBeVisible()
  const activeVersion = (tab: Page) => tab.getByRole('heading', { name: '构建 5262 已启用' })
  await expect(activeVersion(other)).toBeVisible()
  await other.close()
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390)

  await page.locator('#component-retention').click()
  await page.getByText('1', { exact: true }).click()
  await expect(page.getByText(/多余的本地版本可能会被清理/)).toBeVisible()
  await page.getByRole('button', { name: '取消', exact: true }).click()
  expect(backend.actions).toEqual(['components/local/fixture-5262/activate'])
  await page.locator('#component-retention').click()
  await page.getByText('3', { exact: true }).click()
  await expect(page.getByText('已更新保留版本数。')).toBeVisible()

  await page.locator('article').filter({ has: activeVersion(page) }).getByRole('button', { name: '删除', exact: true }).click()
  await page.getByRole('button', { name: '删除', exact: true }).last().click()
  await expect(page.getByText('当前构建 5263')).toBeVisible()
  await page.getByRole('button', { name: '删除全部', exact: true }).click()
  await expect(page.getByText(/网易账号会保留/)).toBeVisible()
  await page.getByRole('button', { name: '删除全部', exact: true }).last().click()
  await expect(page.getByText('暂无本地版本。')).toBeVisible()
  await expect(page.getByRole('heading', { name: '准备客户端' })).toBeVisible()
  await page.getByRole('button', { name: '网易账号', exact: true }).click()
  await expect(page.getByRole('heading', { name: '网易账号' })).toBeVisible()
  await page.getByRole('button', { name: '退出本机登录' }).click()
  await page.getByRole('button', { name: '退出', exact: true }).click()
  await expect(page.getByRole('button', { name: '网易账号', exact: true })).toHaveCount(0)
  expect(backend.actions).toEqual([
    'components/local/fixture-5262/activate',
    'components/retention',
    'components/local/fixture-5262',
    'components/local',
    'account/logout',
  ])
})

test('仅为启用副本展示两种引擎结果并重新检测', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  const backend = await fixture(page, {
    build: null,
    items: [localVersion(5264, false), { ...localVersion(5262, false), valid: false }],
  })
  await page.goto('/#components')
  await expect(page.getByRole('button', { name: '重新检测' })).toHaveCount(0)
  await expect(page.getByText('文件异常')).toBeVisible()
  const activate = page.getByRole('button', { name: '启用', exact: true })
  await activate.click()
  await activate.last().click()
  const engines = page.getByRole('region', { name: '已启用组件的引擎兼容性' })
  await expect(engines).toContainText(/路由引擎\s*兼容/)
  await expect(engines).toContainText(/进程引擎\s*暂不兼容/)
  await expect(engines).toContainText('进程引擎接口暂未支持。')
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390)
  await page.goto('/#debug')
  await engines.getByRole('button', { name: '重新检测' }).click()
  await expect(engines).toContainText(/进程引擎\s*检测失败/)
  await expect(engines).toContainText('进程引擎冷态加载失败。')
  expect(backend.actions).toEqual(['components/local/fixture-5264/activate', 'components/local/fixture-5264/recheck'])
})

test('初始化时显示检测进度并阻止加速启动', async ({ page }) => {
  await fixture(page, { initializing: true, account: { ...signedOut, authenticated: true } })
  await page.goto('/#game/steam')
  await expect(page.getByRole('button', { name: '自动加速' })).toHaveCount(0)
  await expect(page.getByText('检测路由引擎', { exact: false })).toBeVisible()
  await expect(page.getByRole('button', { name: '下载 / 更新客户端' })).toBeDisabled()
  await page.goto('/#debug')
  await expect(page.getByRole('heading', { name: '诊断' })).toBeVisible()
})

test('只有进程引擎通过离线检测时不请求节点，仍可停止旧会话', async ({ page }) => {
  const backend = await fixture(page, { processOnly: true, active: session, account: { ...signedOut, authenticated: true } })
  await page.goto('/#game/steam')
  await expect(page.getByText('当前组件没有可用于加速的引擎。', { exact: false })).toBeVisible()
  await expect(page.getByRole('button', { name: '停止加速' })).toBeEnabled()
  await expect(page.getByRole('button', { name: '刷新节点' })).toHaveCount(0)
  expect(backend.actions).toEqual([])
})

test('区服无可用节点时提示切换区服', async ({ page }) => {
  await fixture(page, { emptyNodes: true, account: { ...signedOut, authenticated: true } })
  await page.goto('/#game/steam')
  await expect(page.getByText('当前区服暂无可用路由节点，可以试试其他区服。')).toBeVisible()
  await expect(page.getByRole('button', { name: '自动加速' })).toBeDisabled()
})

test('跨窗口退出时丢弃旧区服应答，不再请求节点', async ({ page }) => {
  const backend = await fixture(page, { account: { ...signedOut, authenticated: true } })
  let release!: () => void
  const delayed = new Promise<void>(resolve => { release = resolve })
  await page.route('**/api/games/steam/zones', async route => {
    await delayed
    await route.fulfill({ json: [{ name: '旧区服', servers: [{ sid: 'old', name: '旧区服' }] }] })
  })
  const request = page.waitForRequest('**/api/games/steam/zones')
  await page.goto('/#game/steam')
  await request
  backend.state.account = signedOut
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await expect(page.getByText('登录后可查看区服和节点延迟。')).toBeVisible()
  const response = page.waitForResponse('**/api/games/steam/zones')
  release()
  await (await response).finished()
  await page.unroute('**/api/games/steam/zones')
  backend.state.account = { ...signedOut, authenticated: true }
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await expect(page.locator('#zone-select')).toContainText('智能匹配')
  await expect(page.getByRole('button', { name: '自动加速' })).toBeEnabled()
  expect(backend.actions).toEqual(['games/steam/profile'])
})

test('刷新已被淘汰的区服缓存，单区服不提示切换', async ({ page }) => {
  const backend = await fixture(page, { emptyNodes: true, account: { ...signedOut, authenticated: true } })
  await page.goto('/#game/steam')
  await expect(page.getByText(/可以试试其他区服/)).toBeVisible()
  await page.route('**/api/games/steam/zones', route => route.request().method() === 'GET'
    ? route.fulfill({ contentType: 'application/json', body: 'null' })
    : route.fulfill({ json: [{ name: '新区服', servers: [{ sid: 'new', name: '新区服' }] }] }))
  await page.getByRole('button', { name: '刷新节点' }).click()
  await expect(page.locator('#zone-select')).toContainText('新区服')
  await expect(page.getByText('这款游戏暂无可用路由节点。')).toBeVisible()
  expect(backend.actions).toEqual(['games/steam/profile', 'games/steam/profile'])
})

test('设置页展示生效配置、复制路径与构建信息，手机可切换主题', async ({ page, context }) => {
  await fixture(page, { build: null })
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  const commit = '1234567890abcdef'.repeat(2) + '76543210'
  const path = '/home/user/' + 'long-directory-'.repeat(6) + '/components'
  await page.route('**/api/settings', route => route.fulfill({ json: {
    listen: '127.0.0.1:18888', management_auth: true, credential_backend: 'file', ingress: 'auto',
    components_dir: path, wine: '/usr/bin/wine', wineserver: '/usr/bin/wineserver',
    state_dir: '/tmp/state', cache_dir: '/tmp/cache', install_temp_dir: '/tmp/install',
    build: { version: '20261218.1', commit, timestamp: 1750000000, target: 'x86_64-unknown-linux-gnu' },
  } }))
  await page.goto('/')
  await page.getByRole('link', { name: '设置', exact: true }).click()
  await expect(page.getByText('127.0.0.1:18888')).toBeVisible()
  await expect(page.getByRole('link', { name: commit.slice(0, 8) })).toHaveAttribute('href', new RegExp(commit + '$'))
  await page.getByRole('button', { name: '复制客户端组件路径' }).click()
  const clipboard = () => page.evaluate(() => navigator.clipboard.readText())
  await expect.poll(clipboard).toBe(path)
  await page.getByRole('button', { name: '复制构建信息' }).click()
  await expect.poll(clipboard).toContain(commit)
  await expect(page.getByText('20261218.1')).toBeVisible()
  await expect.poll(clipboard).toContain('20261218.1')
  expect(await clipboard()).not.toContain(path)
  await page.screenshot({ path: 'test-results/settings-desktop.png', fullPage: true })
  await page.setViewportSize({ width: 360, height: 800 })
  await page.getByRole('button', { name: '深色', exact: true }).click()
  await page.reload()
  await expect(page.getByRole('button', { name: '深色', exact: true })).toHaveAttribute('aria-pressed', 'true')
  await expect(page.getByText(path)).toBeVisible()
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360)
  await page.screenshot({ path: 'test-results/settings-mobile.png', fullPage: true })
})

test('账号菜单保留页面，外链独立，桌面与手机均可关闭', async ({ page }) => {
  const name = '很长的昵称'.repeat(12)
  const backend = await fixture(page, { account: { ...signedOut, authenticated: true, account_label: name, membership: 'advanced' } })
  await page.goto('/')
  const github = page.getByRole('link', { name: 'GitHub 项目仓库' })
  await expect(github).toHaveAttribute('href', 'https://github.com/Scarecrow928/uu-linux-hybrid')
  const menu = page.getByRole('region', { name: '账号菜单' })
  const trigger = page.getByRole('button', { name, exact: true })
  await trigger.click()
  await expect(menu).toContainText('高级会员')
  await expect(menu).toContainText('登录未保存到本机')
  const official = menu.getByRole('link', { name: '网易 UU 官网' })
  await expect(official).toHaveAttribute('href', 'https://uu.163.com/')
  for (const link of [github, official]) {
    await expect(link).toHaveAttribute('target', '_blank')
    await expect(link).toHaveAttribute('rel', 'noopener noreferrer')
  }
  await page.screenshot({ path: 'test-results/account-desktop.png' })
  await page.keyboard.press('Escape')
  await expect(menu).toBeHidden()
  await trigger.click()
  await expect(menu).toBeVisible()
  await page.getByRole('heading', { name: '加速概览' }).click()
  await expect(menu).toBeHidden()
  await page.setViewportSize({ width: 320, height: 640 })
  await page.getByRole('button', { name: '切换深色主题' }).click()
  await trigger.click()
  await expect(menu).toBeVisible()
  await expect(trigger.getByText(name)).toBeHidden()
  await page.screenshot({ path: 'test-results/account-mobile.png' })
  expect(await menu.evaluate(el => el.getBoundingClientRect().left >= 0 && el.scrollWidth <= el.clientWidth)).toBe(true)
  await menu.getByRole('button', { name: '退出本机登录' }).click()
  await menu.getByRole('button', { name: '取消' }).click()
  await expect(menu.getByRole('button', { name: '退出本机登录' })).toBeVisible()
  expect(new URL(page.url()).hash).toBe('')
  expect(backend.actions).toEqual([])
})

test('恢复提示可转到手机号登录并保留当前页面', async ({ page }) => {
  const backend = await fixture(page, { account: { ...signedOut, can_retry_restore: true } })
  await page.goto('/#components')
  await page.getByRole('button', { name: '恢复会话', exact: true }).click()
  await page.getByRole('button', { name: '重新登录' }).click()
  await expect(page.getByLabel('手机号')).toBeVisible()
  await expect(page.getByRole('region', { name: '账号菜单' })).toBeHidden()
  expect(new URL(page.url()).hash).toBe('#components')
  expect(backend.actions).toEqual([])
})

test('最近加速保持封面比例，移除历史不会停止当前会话', async ({ page }) => {
  const backend = await fixture(page, { active: session, account: { ...signedOut, authenticated: true } })
  const items = [game, ...Array.from({ length: 7 }, (_, i) => ({ ...game, id: 'id' + i, name: '测试游戏' + i }))]
  await page.route('**/api/recent', route => route.fulfill({ json: items }))
  await page.route('**/api/recent/steam', route => {
    expect(route.request().method()).toBe('DELETE')
    items.shift()
    return route.fulfill({ status: 204 })
  })
  await page.setViewportSize({ width: 1500, height: 850 })
  await page.goto('/')
  const recent = page.getByRole('region', { name: '最近加速' })
  await expect(recent.getByRole('link', { name: /Steam 商店/ })).toContainText('加速中')
  await expect(recent.getByRole('listitem')).toHaveCount(8)
  const tiles = recent.locator('.art')
  expect(await tiles.evaluateAll(items => new Set(items.map(i => i.getBoundingClientRect().top)).size)).toBe(1)
  await page.setViewportSize({ width: 390, height: 844 })
  const box = await tiles.first().boundingBox()
  expect(box!.width / box!.height).toBeCloseTo(436 / 640, 2)
  expect(await tiles.evaluateAll(items => new Set(items.map(i => i.getBoundingClientRect().top)).size)).toBe(4)
  await recent.getByRole('button', { name: '从最近加速移除Steam 商店' }).click()
  await expect(recent.getByRole('listitem')).toHaveCount(7)
  await expect(page.getByRole('button', { name: '停止加速' })).toBeEnabled()
  expect(backend.actions).toEqual([])
  await recent.getByRole('link', { name: '测试游戏0' }).click()
  await expect(page).toHaveURL(/#game\/id0$/)
})

test('缓存清理独立确认，活动会话只能清理图片', async ({ page }) => {
  await fixture(page, { active: session })
  const cache = { images: { count: 5, bytes: 102400 }, wine_bytes: 1073741824, writable: true }
  await page.route('**/api/cache', route => route.fulfill({ json: cache }))
  await page.route('**/api/cache/images', route => {
    expect(route.request().method()).toBe('DELETE')
    cache.images = { count: 0, bytes: 0 }
    return route.fulfill({ status: 204 })
  })
  await page.goto('/#settings')
  await expect(page.getByText('5 张 · 100.0 KiB')).toBeVisible()
  await expect(page.getByRole('button', { name: '重置环境' })).toBeDisabled()
  await page.getByRole('button', { name: '清理缓存' }).click()
  await page.getByRole('button', { name: '清理', exact: true }).click()
  await expect(page.getByText('0 张 · 0 B')).toBeVisible()
  await expect(page.getByText('1.0 GiB')).toBeVisible()
  await expect(page.getByRole('button', { name: '停止加速' })).toBeEnabled()
})

test('诊断按页展开、筛选和脱敏复制，手机布局无横向溢出', async ({ page, context }) => {
  await fixture(page)
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  const privateText = 'test.invalid /home/private 192.0.2.1 token=secret'
  const step = { name: '网络引擎', outcome: 'failed', detail: privateText, elapsed_ms: 24, count: 3 }
  const operations = Array.from({ length: 45 }, (_, id) => ({
    id, name: '启动加速', category: '加速', timestamp: Date.now() - id * 1000,
    summary: '启动返回 30017 ' + privateText, outcome: id === 0 ? 'failed' : 'passed',
    elapsed_ms: 1700, steps: [step],
  }))
  await page.route('**/api/settings', route => route.fulfill({ json: {
    build: { commit: 'abcdef1', target: 'x86_64-linux' }, listen: privateText,
  } }))
  await page.route('**/api/diagnostics', route => route.fulfill({ json: {
    checks: [
      { key: 'environment', name: '系统环境', outcome: 'passed', detail: '10 项可用', elapsed_ms: 1, steps: [] },
      { key: 'host_authorization', name: 'hostd', outcome: 'failed', detail: 'Socket 权限不足', elapsed_ms: 2, steps: [step] },
    ], operations,
  } }))
  await page.goto('/#debug')
  const rows = page.locator('.event')
  await expect(rows).toHaveCount(20)
  await expect(rows.locator('li')).toHaveCount(0)
  await page.getByText('hostd', { exact: true }).click()
  await page.getByRole('button', { name: '复制诊断信息' }).click()
  const clipboard = () => page.evaluate(() => navigator.clipboard.readText())
  await expect.poll(clipboard).toContain('abcdef1')
  expect(await clipboard()).not.toMatch(/private|secret|test.invalid|192\.0/)
  await page.getByRole('button', { name: '复制日志（45）' }).click()
  await expect.poll(async () => (await clipboard()).split('启动加速').length - 1).toBe(45)
  await page.locator('.pagination').getByText('3', { exact: true }).click()
  await expect(rows).toHaveCount(5)
  await page.getByLabel('操作结果').click()
  await page.locator('.n-base-select-option').getByText('失败').click()
  await expect(rows).toHaveCount(1)
  await expect(page.getByRole('button', { name: '复制日志（1）' })).toBeEnabled()
  await rows.first().locator('button').click()
  await expect(rows.locator('li')).toContainText('×3')
  await page.evaluate(() => navigator.clipboard.writeText(''))
  await page.getByRole('button', { name: '复制此条' }).click()
  await expect.poll(clipboard).toContain('30017')
  expect(await clipboard()).not.toMatch(/private|secret|test.invalid|192\.0/)
  await page.getByText('网络测试', { exact: true }).click()
  for (const width of [1280, 375]) {
    await page.setViewportSize({ width, height: 840 })
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBe(width)
    await page.screenshot({ path: 'test-results/diagnostics-' + width + '.png', fullPage: true })
  }
})

test('活动会话禁用引擎自检和直连对照，保留会话检测', async ({ page }) => {
  await fixture(page, { active: session, account: { ...signedOut, authenticated:true } })
  await page.goto('/#debug')
  await expect(page.getByRole('button', { name: '运行离线自检' })).toBeDisabled()
  await page.getByText('网络测试', { exact: true }).click()
  await expect(page.getByRole('button', { name: '检测直连' })).toBeDisabled()
  await expect(page.getByRole('button', { name: '检测当前会话' })).toBeEnabled()
})

test('游戏流量诊断区分零值和过期数据，只复制本次会话的统计', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  const bound = { ...session, steam_id: 730, routing: steamBound }
  const backend = await fixture(page, { active: bound, account: { ...signedOut, authenticated: true } })
  let sample: { revision: number; packets: number; bytes: number; sampled_at_ms: number } | null =
    { revision: steamBound.revision, packets: 0, bytes: 0, sampled_at_ms: Date.now() }
  let id = session.id
  await page.route('**/api/acceleration/metrics', route => route.fulfill({ json: {
    id, game: sample, totals: { down: 4096, up: 1024, tx: 5, rx: 10 }, history: [],
  } }))
  await page.goto('/#debug')
  const panel = page.getByLabel('游戏流量诊断')
  await expect(panel).toContainText('0 包 · 0 B')
  await expect(panel).toContainText('10 包 · 4.0 KiB')
  sample = { revision: steamBound.revision, packets: 3, bytes: 87, sampled_at_ms: Date.now() }
  await expect(panel).toContainText('3 包 · 87 B')
  await page.getByRole('button', { name: '复制诊断信息' }).click()
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toContain('游戏出站命中 3 包 · 87 B')
  for (const width of [1320, 375]) {
    await page.setViewportSize({ width, height: 840 })
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width)
    await panel.screenshot({ path: 'test-results/traffic-' + width + '.png' })
  }
  backend.state.active = { ...bound, routing: { state: 'bound', source: 'manual', groups: 2, revision: 3 } }
  await expect(panel).toContainText('手动绑定 · 2 个分组')
  await expect(panel).not.toContainText('3 包 · 87 B')
  sample = null
  await expect(panel).toContainText('暂无有效采样')
  id++
  await expect(panel).toContainText('暂时无法读取')
  await expect(panel).not.toContainText('4.0 KiB')
  backend.state.active = session
  await expect(panel).not.toContainText('游戏出站命中')
  backend.state.active = null
  await expect(panel).toHaveCount(0)
})

test('会话监控显示历史，切换包速率并在停止后释放', async ({ page }) => {
  await fixture(page, { active: { ...session, web_only: true }, account: { ...signedOut, authenticated: true } })
  const history = Array.from({ length: 300 }, (_, i) => ({
    ms: (i + 1) * 1000, up: 2000 + Math.sin(i / 8) * 900, down: 6000 + Math.sin(i / 12) * 2200, tx: 12, rx: 45,
  }))
  let id = session.id + 1
  await page.route('**/api/acceleration/metrics', route => route.fulfill({ json: {
    id, elapsed_ms: 300000, totals: { down: 1048576, up: 524288, tx: 11302, rx: 25130 }, history,
  } }))
  await page.goto('/')
  const monitor = page.getByLabel('会话流量')
  await expect(monitor).toContainText('连接中断')
  await expect(monitor).not.toContainText('1.0 MiB')
  id = session.id
  await expect(monitor).toContainText('00:05:00')
  await page.reload()
  await expect(monitor).toContainText('1.0 MiB')
  for (const width of [1320, 375]) {
    await page.setViewportSize({ width, height: 840 })
    if (width === 375) await page.getByRole('button', { name: '切换深色主题' }).click()
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBe(width)
    await page.locator('.hero').screenshot({ path: 'test-results/metrics-' + width + '.png' })
  }
  await monitor.getByText('包速率').click()
  await expect(monitor).toContainText('45 PPS')
  await monitor.locator('svg').hover()
  await expect(monitor).toContainText('00:02:30')
  await page.locator('.hero').getByText('停止加速').click()
  await expect(monitor).toHaveCount(0)
})

test('引擎异步失败后，详情与概览显示原因并可进入诊断', async ({ page }) => {
  const backend = await fixture(page, { account: { ...signedOut, authenticated: true } })
  let failed = false
  await page.route('**/api/service', route => route.fulfill({ json: {
    account_enabled: true, host_ingress: true, stopping: false,
    last_failure: failed ? { id: 5, gid: game.id, game: game.name, detail: '路由引擎加载失败（126）' } : null,
  } }))
  await page.route('**/api/games/steam/start', route => {
    backend.state.active = { ...session, ready: false }
    return route.fulfill({ json: backend.state.active })
  })
  await page.goto('/#game/steam')
  await page.getByRole('button', { name: '自动加速' }).click()
  await expect(page.getByText('2/3')).toBeVisible()
  backend.state.active = null
  failed = true
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await expect(page.getByRole('alert')).toContainText('126')
  await page.goto('/#overview')
  await expect(page.getByRole('alert')).toContainText('126')
  await page.getByRole('link', { name: '查看诊断' }).click()
  await expect(page).toHaveURL(/#debug$/)
})

test('展开才查找应用，刷新后可直接确认单个推荐', async ({ page }) => {
  const active = { ...session, routing: waiting }
  const backend = await fixture(page, { active, account: { ...signedOut, authenticated: true } })
  const unit = 'app-minecraft\\x2dlauncher@3c508d78a74843f9a7e905fd0d298e23.service'
  const group = { id: 7, unit, members: [{ pid: 51, name: 'minecraft-launcher' }, { pid: 73, name: 'java' }] }
  let requests = 0
  await page.route('**/api/acceleration/groups', route => {
    const body = route.request().postDataJSON()
    if (body.action === 'suggest') {
      expect(body).toEqual({ id: session.id, action: 'suggest' })
      requests++
      const groups = requests === 1 ? [] : requests === 2 ? [group, { ...group, id: 8, unit: 'app-other.service' }] : [group]
      return route.fulfill({ json: { revision: requests, groups } })
    }
    expect(body).toEqual({ action: 'bind', id: session.id, group_ids: [7], revision: 3 })
    backend.state.active = { ...active, routing: { state: 'bound', source: 'manual', groups: 1, revision: 2, units: [unit] } }
    return route.fulfill({ json: {} })
  })
  await page.goto('/#game/steam')
  const entry = page.getByText('绑定应用', { exact: true })
  await expect(entry).toBeVisible()
  expect(requests).toBe(0)
  await entry.click()
  await expect(page.getByText(/暂无推荐/)).toBeVisible()
  const refresh = page.getByRole('button', { name: '刷新推荐' })
  await refresh.click()
  await expect(page.getByRole('checkbox')).toHaveCount(2)
  await expect(page.getByRole('button', { name: '确认绑定' })).toBeDisabled()
  await page.getByRole('checkbox').last().check()
  await refresh.click()
  const bind = page.getByRole('button', { name: '绑定此组' })
  await expect(bind).toBeVisible()
  await expect(page.getByRole('checkbox')).toHaveCount(0)
  await expect(page.getByText('app-minecraft-launcher@….service')).toBeVisible()
  await page.getByText('2 个进程').click()
  await expect(page.getByText(unit)).toBeVisible()
  await page.getByText('2 个进程').click()
  for (const width of [1280, 375]) {
    await page.setViewportSize({ width, height: 820 })
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width)
    await page.locator('.game-actions').screenshot({ path: 'test-results/suggestion-' + width + '.png', animations: 'disabled' })
  }
  expect(requests).toBe(3)
  await bind.click()
  await expect(page.getByText('手动绑定 · 1 个分组')).toBeVisible()
})

test('从游戏详情手动绑定应用并恢复自动匹配', async ({ page }) => {
  const backend = await fixture(page, { active: { ...session, routing: waiting }, account: { ...signedOut, authenticated: true } })
  let rejectBinding = true
  await page.route('**/api/acceleration/groups', route => {
    const body = route.request().postDataJSON()
    expect(body.id).toBe(backend.state.active?.id)
    if (body.action === 'suggest') return route.fulfill({ json: { revision: 80, groups: [] } })
    if (body.action === 'inspect') {
      expect(['game', '51']).toContain(body.query)
      const groups = [
        { id: 1, unit: 'app-minecraft\\x2dlauncher@3c508d78a74843f9a7e905fd0d298e23.service',
          members: [{ pid: 51, name: 'game' }, { pid: 73, name: 'java' }, { pid: 92, name: 'launcher' }] },
        { id: 2, unit: 'app-helper.scope', members: [{ pid: 52, name: 'game-helper' }] },
      ]
      return route.fulfill({ json: { revision: 81, groups: body.query === '51' ? groups.slice(0, 1) : groups } })
    }
    if (body.action === 'bind') {
      expect(body).toEqual({ id: session.id, action: 'bind', revision: 81, group_ids: rejectBinding ? [1] : [1, 2] })
      if (rejectBinding) return route.fulfill({ status: 409, body: '搜索结果已过期，请重新搜索分组。' })
      backend.state.active = { ...session, routing: { state: 'bound', source: 'manual', groups: 2, revision: 2 } }
    } else {
      expect(body).toEqual({ id: session.id, action: 'auto' })
      backend.state.active = { ...session, routing: { ...waiting, revision: 3 } }
    }
    return route.fulfill({ json: {} })
  })

  await page.setViewportSize({ width: 375, height: 840 })
  await page.goto('/#game/steam')
  const entry = page.getByText('绑定应用', { exact: true })
  const input = page.getByRole('textbox', { name: '进程名或 PID' })
  const search = page.getByRole('button', { name: '搜索分组' })
  const bind = page.getByRole('button', { name: '确认绑定' })
  await expect(entry).toBeVisible()
  await expect(input).toBeHidden()
  await entry.click()
  await input.fill('游'.repeat(22))
  await expect(search).toBeDisabled()
  for (const query of ['51', 'game']) {
    await input.fill(query)
    await search.click()
    await expect(page.getByRole('checkbox')).toHaveCount(query === '51' ? 1 : 2)
    await expect(page.getByText('java', { exact: true })).toBeHidden()
    await page.getByText('3 个进程', { exact: true }).click()
    await expect(page.getByText('java', { exact: true })).toBeVisible()
    await expect(page.getByText('app-minecraft-launcher@….service')).toBeVisible()
    await expect(bind).toBeDisabled()
    await page.getByRole('checkbox', { name: /PID 51/ }).check()
    if (query === 'game') await page.getByRole('checkbox', { name: /PID 52/ }).check()
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375)
    await bind.click()
    if (rejectBinding) {
      await expect(page.getByRole('alert')).toContainText('搜索结果已过期')
      await expect(bind).toHaveCount(0)
      rejectBinding = false
    }
  }
  await expect(page.getByText('手动绑定 · 2 个分组')).toBeVisible()
  await page.getByText('管理手动绑定').click()
  await page.getByRole('button', { name: '恢复自动匹配' }).click()
  await expect(entry).toBeVisible()
  await entry.click()
  await input.fill('game')
  await search.click()
  await page.getByRole('checkbox', { name: /PID 51/ }).check()
  backend.state.active = { ...session, id: session.id + 1, routing: waiting }
  await expect(bind).toHaveCount(0)
  await entry.click()
  await input.fill('game')
  await search.click()
  await page.getByRole('checkbox', { name: /PID 51/ }).check()
  backend.state.active = { ...session, id: session.id + 1, routing: steamBound }
  await expect(entry).toHaveCount(0)
  await expect(bind).toHaveCount(0)
})

test('概览和详情共享分组名称，刷新后按节点 ID 标记当前线路', async ({ page }) => {
  const units = ['app-minecraft\\x2dlauncher@546cf239b1c24b669408cea4150e451a.service', 'app-game@2.service']
  const routing: Routing = { state: 'bound', source: 'manual', units, groups: 2, revision: 6 }
  const active = { ...session, routing, game: 'Minecraft Java 版' }
  const backend = await fixture(page, { account: { ...signedOut, authenticated: true }, active })
  await page.route('**/api/catalog/steam', route => route.fulfill({ json: { ...game, name: active.game, subtitle: '' } }))
  await page.route('**/api/games/steam/nodes/4', route => route.fulfill({ json: { type: 'tun2proxy', location: '上海' } }))
  await page.route('**/api/acceleration/metrics', route => route.fulfill({ json: {
    id: session.id, elapsed_ms: 24000, totals: { tx: 1234, rx: 5467, up: 2048, down: 4096 },
    history: [{ ms: 24000, down: 40, up: 30, tx: 2, rx: 3 }],
    game: { packets: 27, bytes: 1024, revision: 6, sampled_at_ms: Date.now() },
  } }))
  await page.goto('/')
  const summary = page.getByLabel('流量统计')
  await expect(summary).toContainText('27 包 · 1.0 KiB')
  await expect(summary).toContainText('1,234 包')
  await expect(summary).toContainText('5,467 包')
  await expect(page.getByText('app-minecraft-launcher@….service')).toBeVisible()
  await expect(page.getByText(units[1])).not.toBeVisible()
  await page.getByLabel('查看分组名称').click()
  await expect(page.getByText(units[0])).toBeVisible()
  await expect(page.getByText(units[1])).toBeVisible()
  await page.locator('.hero').screenshot({ path: 'test-results/bound.png' })
  await page.setViewportSize({ width: 375, height: 840 })
  await page.getByLabel('查看分组名称').click()
  await page.locator('.hero').screenshot({ path: 'test-results/bound-mobile.png' })
  backend.state.active = { ...active, routing: { ...routing, revision: 7 } }
  await expect(summary).toContainText('暂无有效采样')
  await expect(summary).not.toContainText('27 包')
  await page.locator('.hero').getByRole('link', { name: active.game }).click()
  await expect(page.getByText('app-minecraft-launcher@….service')).toBeVisible()
  const selected = page.locator('.node-row[aria-current=true]')
  await expect(selected).toContainText('加速中')
  await page.route('**/api/games/steam/nodes?*', route => route.fulfill({ json: {
    nodes: [{ index: 15, id: 'another', name: session.node, mode: 'tun2proxy', rtt: 24, online: 12, total: 100 },
      { index: 4, id: 'east', name: '华东 · 上海电信', rtt: 30, mode: 'tun2proxy', online: 35, total: 100 }],
    sid: 'auto', revision: 17, can_auto_select: true, total: 2, page: 1, pages: 1,
  } }))
  await page.getByRole('button', { name: '刷新节点' }).click()
  await expect(selected).toHaveCount(1)
  await expect(selected).toContainText('华东 · 上海电信')
  for (const width of [1320, 910, 375, 320]) {
    await page.setViewportSize({ width, height: 900 })
    if (width === 375) await page.getByRole('button', { name: '切换深色主题' }).click()
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width)
    expect(await page.locator('.node-list').evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true)
    await page.screenshot({ path: 'test-results/detail-' + width + '.png', fullPage: true, animations: 'disabled' })
  }
  await selected.click()
  await expect(page.getByRole('dialog')).toContainText('当前使用中')
  await expect(page.getByRole('button', { name: '使用此节点' })).toHaveCount(0)
})

test('网页加速不展示分组，等待、降级与停止时清除旧的命中信息', async ({ page }) => {
  const backend = await fixture(page, { account: { ...signedOut, authenticated: true }, active: { ...session, web_only: true } })
  await page.goto('/')
  const hero = page.locator('.hero')
  await expect(hero).toContainText('网页加速')
  await expect(hero).not.toContainText('分组')
  await expect(hero).not.toContainText('游戏出站命中')
  await hero.getByRole('link', { name: session.game }).click()
  await expect(page.getByText('网页加速')).toBeVisible()
  await expect(page.locator('.progress-segments')).toHaveCount(0)
  await expect(page.getByText('绑定应用', { exact: true })).toHaveCount(0)
  backend.state.active = { ...session, routing: steamBound }
  await expect(page.getByText('app-steam-app730-42.scope')).toBeVisible()
  backend.state.active = { ...session, routing: waiting }
  await expect(page.getByText('等待自动匹配游戏')).toBeVisible()
  await expect(page.getByText('app-steam-app730-42.scope')).toHaveCount(0)
  backend.state.active = { ...session, routing: { ...waiting, state: 'unsupported' } }
  await expect(page.getByText('游戏分组不可用，仅按域名分流')).toBeVisible()
  backend.state.active = { ...session, routing: steamBound, stopping: true }
  await expect(page.getByText('正在停止并恢复网络…')).toBeVisible()
  await expect(page.locator('.routing-status')).toHaveCount(0)
})
