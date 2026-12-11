import { accountStatus } from "./account.js";
import { $, api, element } from "./ui.js";

const overviewStop = $("#overview-stop");
const gameStop = $("#game-stop");
const title = $("#acceleration-title");
const phase = $("#acceleration-state");
let activity;
let gameId;
let stopping;
let request = 0;

function render() {
  const stoppingNow = activity?.stopping || (activity && stopping === activity.id);
  overviewStop.disabled = !activity || stoppingNow;
  gameStop.disabled = overviewStop.disabled || activity?.gid !== gameId;
  phase.textContent = activity ? (stoppingNow ? "停止中" : activity.ready ? (activity.host_connected ? "加速中" : "隔离会话已就绪") : "启动中") : "空闲";
  if (activity) {
    title.textContent = activity.node ? `${activity.game} · ${activity.node}` : activity.game;
  } else if (!title.querySelector("em")) {
    title.replaceChildren("当前没有正在", element("em", "加速"), "的游戏");
  }
}

export function setActivityGame(id) {
  gameId = id;
  $("#game-stop-status").textContent = "";
  render();
}

export async function refreshActivity() {
  if (!accountStatus?.authenticated && !activity) return;
  const current = ++request;
  try {
    const result = await api("acceleration");
    if (current !== request) return;
    activity = result;
    render();
  } catch (error) {
    if (current === request && error.status === 404) {
      activity = null;
      render();
    }
  }
}

async function stop(status, fromGame) {
  const id = activity?.id;
  if (id == null || (fromGame && activity.gid !== gameId)) return;
  stopping = id;
  status.textContent = "";
  render();
  try {
    await api("acceleration/stop", "POST", { id });
    if (activity?.id === id) activity.stopping = true;
  } catch (error) {
    status.textContent = error.message;
  } finally {
    stopping = null;
    render();
    refreshActivity();
  }
}

overviewStop.addEventListener("click", () => stop($("#overview-stop-status"), false));
gameStop.addEventListener("click", () => stop($("#game-stop-status"), true));
setInterval(() => {
  if (!document.hidden && (!$("#overview").hidden || !$("#game").hidden)) refreshActivity();
}, 650);
