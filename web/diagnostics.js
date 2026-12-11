import { $, api, element } from "./ui.js";

const checks = [
  ["environment", "本机环境与组件"],
  ["catalog", "本地游戏目录"],
  ["account", "登录会话"],
  ["credential", "本地加密会话"],
  ["tun", "隔离 TUN"],
  ["host_authorization", "宿主机透明接入授权"],
  ["tun2proxy", "路由引擎 · Tun2Proxy", "probe/tun2proxy", "检测此引擎"],
  ["localproxy", "进程引擎 · LocalProxy", "probe/localproxy", "检测此引擎"],
  ["acceleration", "加速控制"],
  ["route_bridge", "隔离路由桥接", "diagnostics/route-bridge", "检测路由桥接"],
  ["steam_direct", "Steam 社区直连", "diagnostics/steam-community", "检测直连"],
  ["steam_accelerated", "Steam 社区加速链路", "diagnostics/steam-accelerated", "检测当前会话"],
  ["route_check", "当前会话域名检测"],
];
const states = {
  passed: "通过",
  failed: "失败",
  skipped: "已跳过",
  running: "运行中",
  unchecked: "未检测",
};

let records = [];
let snapshot = [];
let request = 0;
let action;
let targetDomain = "";

const timeFormat = new Intl.DateTimeFormat("zh-CN", { dateStyle: "short", timeStyle: "medium", hour12: false });

function time(timestamp) {
  const date = new Date(timestamp);
  const node = element("time", timeFormat.format(date));
  node.dateTime = date.toISOString();
  return node;
}

function duration(ms) {
  return ms >= 1000 ? `${(ms / 1000).toFixed(1)} 秒` : `${ms} ms`;
}

function status(outcome = "unchecked") {
  return element("span", states[outcome], `diagnostic-status ${outcome}`);
}

function stepsList(steps) {
  const list = element("ul", undefined, "diagnostic-steps");
  for (const step of steps) {
    const row = element("li");
    row.append(status(step.outcome), element("strong", step.name));
    if (step.detail) row.append(element("span", step.detail, "muted"));
    if (step.elapsed_ms != null) {
      const elapsed = `+${duration(step.elapsed_ms)}`;
      const timing = step.count > 1 ? `${step.count} 次 · ${elapsed} 至 +${duration(step.last_elapsed_ms)}` : elapsed;
      row.append(element("span", timing, "diagnostic-meta"));
    }
    list.append(row);
  }
  return list;
}

function showChecks() {
  const panel = $("#diagnostic-checks");
  const opened = new Set(Array.from(panel.querySelectorAll("details[open]"), item => item.dataset.key));
  const focusedAction = panel.contains(document.activeElement) && document.activeElement.dataset.action;
  panel.replaceChildren(...checks.map(([key, label, endpoint, buttonText]) => {
    const check = snapshot.find(check => check.key === key);
    const card = element("section", undefined, "diagnostic-check");
    const heading = element("div", undefined, "diagnostic-check-heading");
    heading.append(element("h3", label), status(check?.outcome));
    card.append(heading);
    if (check) {
      card.append(element("p", check.detail));
      const meta = element("p", undefined, "diagnostic-meta");
      meta.append(time(check.checked_at), ` · ${duration(check.elapsed_ms)}`);
      card.append(meta);
    } else if (key === "acceleration") {
      card.append(element("p", "本次服务启动后尚无加速控制记录。在游戏详情点击「自动加速」后，这里会显示路由会话状态。", "muted"));
    } else if (key === "steam_direct") {
      card.append(element("p", "手动检测会访问 steamcommunity.com。", "muted"));
    }
    if (key === "steam_accelerated" && check?.outcome === "skipped") {
      const details = element("details");
      details.dataset.key = key;
      details.open = opened.has(key);
      details.append(
        element("summary", "命令行联测"),
        element("code", "cargo run --offline -- --check-steam-route"),
      );
      card.append(details);
    }
    if (check?.steps.length) {
      const details = element("details");
      details.dataset.key = key;
      details.open = opened.has(key);
      details.append(element("summary", "查看检测步骤"), stepsList(check.steps));
      card.append(details);
    }
    if (key === "route_check") {
      const form = element("form", undefined, "button-group diagnostic-filters");
      const field = element("input");
      field.type = "text";
      field.setAttribute("aria-label", "要检测的域名");
      field.placeholder = "输入域名";
      field.maxLength = 253;
      field.required = true;
      field.value = targetDomain;
      field.disabled = Boolean(action);
      field.addEventListener("input", () => { targetDomain = field.value; });
      const submit = element("button", "检测域名", "button button-quiet");
      submit.disabled = Boolean(action);
      form.append(field, submit);
      form.addEventListener("submit", event => {
        event.preventDefault();
        runCheck("diagnostics/route-check", label, { host: targetDomain });
      });
      card.append(form);
    }
    if (endpoint) {
      const button = element("button", action === endpoint ? "检测中…" : buttonText, "button button-quiet");
      button.type = "button";
      button.dataset.action = endpoint;
      button.disabled = Boolean(action);
      button.addEventListener("click", () => runCheck(endpoint, label));
      card.append(button);
    }
    return card;
  }));
  if (focusedAction && !action) {
    Array.from(panel.querySelectorAll("button")).find(button => button.dataset.action === focusedAction)?.focus({ preventScroll: true });
  }
  $("#probe").disabled = Boolean(action);
  $("#probe").textContent = action === "probe" ? "离线自检中…" : "运行离线自检";
}

function showEvents() {
  const list = $("#event-list");
  const filter = $("#log-filter").value;
  const category = $("#log-category").value;
  const opened = new Set(Array.from(list.querySelectorAll("details[open]"), item => item.dataset.id));
  const rows = records.filter(record =>
    (!category || record.category === category) &&
    (!filter || record.outcome === filter || record.steps.some(step => step.outcome === filter))
  ).map(record => {
    const row = element("li");
    const recordDetails = element("details");
    recordDetails.dataset.id = record.id;
    recordDetails.open = opened.has(recordDetails.dataset.id);
    const summary = element("summary");
    const main = element("span", undefined, "diagnostic-event-main");
    main.append(status(record.outcome), element("strong", record.name));
    const meta = element("span", undefined, "diagnostic-meta");
    meta.append(time(record.timestamp), ` · ${record.source}`);
    if (record.elapsed_ms != null) meta.append(` · ${duration(record.elapsed_ms)}`);
    summary.append(main, meta, element("span", record.summary, "diagnostic-event-description"));
    recordDetails.append(summary);
    const details = element("div", undefined, "diagnostic-event-steps");
    details.append(element("p", `操作 #${record.id} · ${record.category}`, "diagnostic-meta"));
    if (record.steps.length) details.append(stepsList(record.steps));
    recordDetails.append(details);
    row.append(recordDetails);
    return row;
  });
  list.replaceChildren(...(rows.length ? rows : [element("li", "没有匹配的操作记录。", "muted")]));
}

export async function loadDiagnostics() {
  const current = ++request;
  try {
    const result = await api("diagnostics");
    if (current !== request) return;
    $("#diagnostic-error").textContent = "";
    records = result.operations;
    snapshot = result.checks;
    const categories = $("#log-category");
    const selected = categories.value;
    categories.replaceChildren(new Option("全部操作", ""), ...[...new Set(records.map(record => record.category))]
      .sort((a, b) => a.localeCompare(b, "zh-CN")).map(category => new Option(category, category)));
    if ([...categories.options].some(option => option.value === selected)) categories.value = selected;
    showChecks();
    showEvents();
  } catch (error) {
    if (current === request) $("#diagnostic-error").textContent = error.message;
  }
}

async function runCheck(endpoint, label, body) {
  if (action) return;
  action = endpoint;
  const feedback = $("#diagnostic-progress");
  feedback.textContent = `正在检测${label ? ` ${label}` : ""}…`;
  showChecks();
  const timer = setInterval(loadDiagnostics, 2500);
  try {
    await api(endpoint, "POST", body);
    feedback.textContent = "";
  } catch (error) {
    feedback.textContent = error.message;
  } finally {
    clearInterval(timer);
    action = null;
    showChecks();
    await loadDiagnostics();
  }
}

$("#refresh-logs").addEventListener("click", loadDiagnostics);
$("#log-filter").addEventListener("change", showEvents);
$("#log-category").addEventListener("change", showEvents);
$("#probe").addEventListener("click", () => runCheck("probe", "本机配置与网络引擎"));
