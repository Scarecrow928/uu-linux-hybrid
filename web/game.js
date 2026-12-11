import { accountStatus, openLogin } from "./account.js";
import { platformLabel } from "./catalog.js";
import { refreshActivity, setActivityGame } from "./session.js";
import { $, api, element, formatNumber, setPagination } from "./ui.js";

const nodeDialog = $("#node-dialog");
const zoneSelect = $("#game-zone");
const refreshButton = $("#refresh-nodes");
const autoButton = $("#auto-accelerate");
const modes = { proxy: "进程模式", socks5: "进程模式", tun2proxy: "路由模式" };

let currentGame;
let initialRefreshStarted = false;
let refreshingGame;
let refreshQueue = Promise.resolve();
let nodePage = 1;
let nodeSelection;
let startingGame;
let gameRequest = 0;
let nodeRequest = 0;
let nodeDetailRequest = 0;
let focusedNode;

export function closeGame() {
  currentGame = null;
  setActivityGame(null);
  gameRequest += 1;
}

$("#detail-login").addEventListener("click", openLogin);

export async function showGame(id) {
  const request = ++gameRequest;
  $("#detail-title").textContent = "游戏详情";
  $("#detail-subtitle").hidden = true;
  $("#detail-tags").hidden = true;
  $("#detail-content").hidden = true;
  $("#detail-error").textContent = "";
  currentGame = null;
  setActivityGame(id);
  initialRefreshStarted = false;
  nodeSelection = null;
  autoButton.disabled = true;
  $("#start-status").hidden = true;
  nodeRequest += 1;
  zoneSelect.replaceChildren();
  $("#zone-controls").hidden = true;
  renderNodes(null);
  try {
    const game = await api(`catalog/${encodeURIComponent(id)}`);
    if (request !== gameRequest) return;
    currentGame = game;
    $("#detail-title").textContent = game.name;
    $("#detail-subtitle").textContent = game.subtitle;
    $("#detail-subtitle").hidden = !game.subtitle || game.subtitle === game.name;
    $("#detail-platform").textContent = platformLabel(game.platform);
    $("#detail-free").hidden = !game.free;
    $("#detail-tags").hidden = false;
    $("#detail-content").hidden = false;
    updateGameAccess();
  } catch (error) {
    if (request === gameRequest) $("#detail-error").textContent = error.message;
  }
}

function gameApi(game, path) {
  return `games/${encodeURIComponent(game.id)}/${path}`;
}

export function updateGameAccess() {
  const game = currentGame;
  if (!game) return;
  const signedIn = accountStatus?.authenticated;
  const waiting = !accountStatus || accountStatus.restoring;
  $("#detail-membership").hidden = game.free || accountStatus?.membership !== "inactive";
  $("#detail-login").hidden = Boolean(signedIn || waiting);
  refreshButton.disabled = !signedIn || refreshingGame === game;
  if (waiting) {
    $("#node-status").textContent = "正在读取账号会话…";
  } else if (!signedIn) {
    $("#zone-controls").hidden = true;
    autoButton.disabled = true;
    renderNodes(null);
    $("#node-status").textContent = "登录后可查询候选节点。";
  } else if (!initialRefreshStarted) {
    initialRefreshStarted = true;
    refreshNodes(game);
  }
}

function renderZones(groups) {
  let automatic;
  const options = groups.flatMap(({ name, servers }) => servers.map(server => {
    const serverLabel = server.name !== name && server.name !== "所有服务器" ? server.name : "";
    const label = [name, serverLabel].filter(Boolean).join(" · ");
    if (automatic === undefined && [name, server.name].some(value => value?.trim() === "智能匹配")) {
      automatic = server.sid;
    }
    return new Option(label || server.sid, server.sid);
  }));
  zoneSelect.replaceChildren(...options);
  if (automatic !== undefined) zoneSelect.value = automatic;
  $("#zone-controls").hidden = options.length === 0;
}

function refreshNodes(game, manual = false) {
  if (refreshingGame === game || !accountStatus?.authenticated) return;
  refreshingGame = game;
  refreshButton.disabled = true;
  zoneSelect.disabled = true;
  nodeRequest += 1;
  nodeSelection = null;
  autoButton.disabled = true;
  $("#start-status").hidden = true;
  renderNodes(null);
  $("#node-status").textContent = "正在刷新候选节点…";

  const isCurrent = () => currentGame === game && accountStatus?.authenticated;
  // Finish an in-flight query before starting another on the shared control connection.
  refreshQueue = refreshQueue.then(async () => {
    if (!isCurrent()) return;
    if (!zoneSelect.options.length) {
      const cached = await api(gameApi(game, "zones"));
      if (!isCurrent()) return;
      const zones = cached === null || (manual && cached.length === 0)
        ? await api(gameApi(game, "zones"), "POST")
        : cached;
      if (!isCurrent()) return;
      renderZones(zones);
    }
    const sid = zoneSelect.value;
    if (!sid) {
      $("#node-status").textContent = "网易当前没有返回可选区服。";
      return;
    }
    await api(gameApi(game, "profile"), "POST", { sid });
    if (isCurrent()) await loadNodes(game, 1, sid);
  }).catch(error => {
    if (isCurrent()) $("#node-status").textContent = error.message;
  }).finally(() => {
    if (refreshingGame === game) refreshingGame = null;
    if (isCurrent()) {
      refreshButton.disabled = false;
      zoneSelect.disabled = false;
    }
  });
}

function renderNodes(result, game) {
  const rows = result?.nodes ?? [];
  $("#node-table").hidden = !rows.length;
  $("#node-meta").textContent = rows.length ? `${formatNumber.format(result.total)} 个 · 延迟优先` : "";
  $("#node-list").replaceChildren(...rows.map(node => {
    const item = element("li");
    const row = element("button", undefined, "node-row");
    row.type = "button";
    const name = element("span", node.name || `节点 ${node.index + 1}`);
    if (node.location && node.location !== node.name) name.append(element("small", node.location));
    const delay = node.rtt == null ? "未知" : `${node.rtt} ms`;
    const load = node.total && node.online != null ? `${Math.round(100 * node.online / node.total)}%` : "未知";
    row.append(name, element("span", delay), element("span", modes[node.mode] || node.mode || "未知"), element("span", load));
    row.addEventListener("click", () => showNode(game, node, result));
    item.append(row);
    return item;
  }));
  $("#node-pages").querySelector("span").textContent = result ? `${result.page} / ${result.pages}` : "";
  setPagination($("#node-pages"), result?.page ?? 1, result?.pages ?? 1);
}

async function loadNodes(game, page, sid) {
  const request = ++nodeRequest;
  const params = new URLSearchParams({ page });
  if (sid) params.set("sid", sid);
  try {
    const result = await api(gameApi(game, `nodes?${params}`));
    if (currentGame !== game || request !== nodeRequest) return;
    if (result.sid !== nodeSelection?.sid || result.revision !== nodeSelection?.revision) {
      nodeSelection = result.sid ? { sid: result.sid, revision: result.revision, canAutoSelect: result.can_auto_select } : null;
    }
    autoButton.disabled = !result.can_auto_select || startingGame === game;
    nodePage = result.page;
    renderNodes(result, game);
    $("#node-status").textContent = !result.nodes.length
      ? "当前区服没有候选节点。"
      : result.can_auto_select ? "" : "当前区服没有可启动的路由节点。";
  } catch (error) {
    if (currentGame === game && request === nodeRequest) $("#node-status").textContent = error.message;
  }
}

zoneSelect.addEventListener("change", () => {
  if (currentGame && zoneSelect.value) refreshNodes(currentGame);
});

refreshButton.addEventListener("click", () => {
  if (currentGame) refreshNodes(currentGame, true);
});

$("#node-pages").addEventListener("click", (event) => {
  const step = Number(event.target.dataset.pageStep);
  const game = currentGame;
  if (game && step && nodeSelection) loadNodes(game, nodePage + step, nodeSelection.sid);
});

autoButton.addEventListener("click", () => startRoute());

async function startRoute(nodeIndex) {
  const game = currentGame;
  const selection = nodeSelection;
  if (!game || !selection || autoButton.disabled) return;
  startingGame = game;
  autoButton.disabled = true;
  const feedback = $("#start-status");
  feedback.hidden = false;
  feedback.textContent = "正在向网易请求加速授权…";
  try {
    const { sid, revision } = selection;
    const check = api(gameApi(game, "start"), "POST", { sid, revision, node_index: nodeIndex });
    window.setTimeout(refreshActivity, 80);
    const result = await check;
    if (currentGame !== game || selection !== nodeSelection) return;
    feedback.textContent = result.ready
      ? `${result.node} · ${result.host_connected ? "加速中" : "隔离路由会话已就绪"}，可在调试页检查连通性。`
      : `${result.node} · 路由会话正在启动。概览和调试页会显示结果。`;
  } catch (error) {
    if (currentGame === game && selection === nodeSelection) feedback.textContent = error.message;
  } finally {
    if (startingGame === game) startingGame = null;
    if (currentGame === game) autoButton.disabled = !accountStatus?.authenticated || !nodeSelection?.canAutoSelect;
    refreshActivity();
  }
}

$("#start-node").addEventListener("click", () => {
  if (!focusedNode || focusedNode.game !== currentGame
      || focusedNode.sid !== nodeSelection?.sid || focusedNode.revision !== nodeSelection?.revision) return;
  nodeDialog.close();
  startRoute(focusedNode.index);
});

async function showNode(game, node, { sid, revision }) {
  focusedNode = { game, sid, revision, index: node.index };
  $("#start-node").hidden = node.mode !== "tun2proxy" || !nodeSelection?.canAutoSelect;
  $("#node-title").textContent = node.name || `节点 ${node.index + 1}`;
  $("#node-json").textContent = "正在读取本机节点数据…";
  $("#copy-node").disabled = true;
  $("#copy-status").textContent = "";
  nodeDialog.showModal();
  const request = ++nodeDetailRequest;
  try {
    const query = new URLSearchParams({ sid, revision });
    const fields = await api(gameApi(game, `nodes/${node.index}?${query}`));
    if (!nodeDialog.open || request !== nodeDetailRequest) return;
    $("#node-json").textContent = JSON.stringify(fields, null, 2);
    $("#copy-node").disabled = false;
  } catch (error) {
    if (nodeDialog.open && request === nodeDetailRequest) $("#node-json").textContent = error.message;
  }
}

$("#copy-node").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("#node-json").textContent);
    $("#copy-status").textContent = "已复制。";
  } catch {
    $("#copy-status").textContent = "可以在字段区选中文字后复制。";
  }
});
