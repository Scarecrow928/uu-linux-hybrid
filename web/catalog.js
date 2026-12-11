import { $, api, element, formatNumber, setPagination } from "./ui.js";

const gameSearch = $("#game-search");
const platformSelect = $("#game-platform");
const gameFree = $("#game-free");
const platforms = {
  "": "全部平台",
  client: "PC",
  ps4: "PlayStation",
  ps_portal: "PS Portal",
  switch: "Nintendo Switch",
  xbox: "Xbox",
  steam_deck: "Steam Deck",
  oculus: "Oculus",
  simulator: "模拟器",
  platform: "对战平台",
};
export let catalogRoute = "#games";
let currentPage = 1;
let searchDelay;
let catalogRequest;

export function platformLabel(platform) {
  return platforms[platform] || platform;
}

export function showCatalog(params) {
  gameSearch.value = params.get("q") || "";
  platformSelect.value = params.get("platform") || "";
  gameFree.checked = params.get("free") === "true";
  showCatalogPage(Math.max(1, Number.parseInt(params.get("page"), 10) || 1));
}

export function closeCatalog() {
  clearTimeout(searchDelay);
  catalogRequest?.abort();
}

function catalogHash(page) {
  const params = new URLSearchParams();
  if (gameSearch.value.trim()) params.set("q", gameSearch.value.trim());
  if (platformSelect.value) params.set("platform", platformSelect.value);
  if (gameFree.checked) params.set("free", "true");
  if (page > 1) params.set("page", page);
  return params.size ? `#games?${params}` : "#games";
}

function showCatalogPage(page) {
  catalogRoute = catalogHash(page);
  history.replaceState(null, "", catalogRoute);
  $('[data-nav="games"]').href = catalogRoute;
  loadCatalog(page);
}

function gameCard(game) {
  const row = element("li");
  const card = element("a", undefined, "game-card");
  card.href = `#game/${encodeURIComponent(game.id)}`;
  const tags = element("div", undefined, "card-top");
  tags.append(element("span", platformLabel(game.platform), "tag"));
  if (game.free) tags.append(element("span", "免费", "tag free"));
  const info = element("div");
  info.append(element("strong", game.name));
  if (game.subtitle && game.subtitle !== game.name) info.append(element("small", game.subtitle));
  card.append(tags, info);
  row.append(card);
  return row;
}

async function loadCatalog(page) {
  catalogRequest?.abort();
  catalogRequest = new AbortController();
  const signal = catalogRequest.signal;
  const params = new URLSearchParams(catalogHash(page).split("?")[1]);
  const status = $("#game-status");
  status.textContent = "正在查询本机目录…";
  try {
    const result = await api(`catalog?${params}`, "GET", undefined, signal);
    if (signal.aborted) return;
    currentPage = result.page;
    $("#game-list").replaceChildren(...result.games.map(gameCard));
    status.textContent = result.total ? `共 ${formatNumber.format(result.total)} 条结果` : "没有匹配的游戏。试试别名或调整平台筛选。";
    $("#game-number").max = result.pages;
    $("#game-number").value = result.page;
    $("#game-page-total").textContent = `/ ${result.pages}`;
    setPagination($("#game-pages"), result.page, result.pages);
  } catch (error) {
    if (signal.aborted) return;
    $("#game-list").replaceChildren();
    $("#game-pages").hidden = true;
    status.textContent = error.message;
  }
}

for (const [value, label] of Object.entries(platforms)) platformSelect.add(new Option(label, value));
gameSearch.addEventListener("input", (event) => {
  if (event.isComposing) return;
  clearTimeout(searchDelay);
  searchDelay = setTimeout(() => showCatalogPage(1), 170);
});
gameSearch.addEventListener("compositionend", () => {
  clearTimeout(searchDelay);
  showCatalogPage(1);
});
$("#game-form").addEventListener("submit", (event) => {
  event.preventDefault();
  clearTimeout(searchDelay);
  showCatalogPage(1);
});
for (const input of [platformSelect, gameFree]) input.addEventListener("change", () => {
  clearTimeout(searchDelay);
  showCatalogPage(1);
});
$("#game-pages").addEventListener("click", (event) => {
  const step = Number(event.target.dataset.pageStep);
  if (step) {
    showCatalogPage(currentPage + step);
    $("#games-title").scrollIntoView({ block: "nearest" });
  }
});
$("#game-jump").addEventListener("submit", (event) => {
  event.preventDefault();
  showCatalogPage(Number($("#game-number").value) || 1);
});
