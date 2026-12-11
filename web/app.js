import { initializeAccount } from "./account.js";
import { catalogRoute, closeCatalog, showCatalog } from "./catalog.js";
import { loadDiagnostics } from "./diagnostics.js";
import { closeGame, showGame, updateGameAccess } from "./game.js";
import { refreshActivity } from "./session.js";
import { $ } from "./ui.js";

const pageSections = document.querySelectorAll("[data-page]");

for (const button of document.querySelectorAll("[data-close]")) {
  button.addEventListener("click", () => document.getElementById(button.dataset.close).close());
}

function navigate() {
  const [path, query] = location.hash.slice(1).split("?");
  const [page, gameId] = path.split("/");
  const active = Array.from(pageSections).some(section => section.dataset.page === page) ? page : "overview";

  if (active !== "games") closeCatalog();
  if (active !== "game") closeGame();
  for (const section of pageSections) section.hidden = section.dataset.page !== active;
  for (const link of document.querySelectorAll("[data-nav]")) {
    if (link.dataset.nav === (active === "game" ? "games" : active)) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }

  if (active === "games") {
    showCatalog(new URLSearchParams(query));
  } else if (active === "game") {
    $("#back-games").href = catalogRoute;
    showGame(gameId || "");
  } else if (active === "debug") {
    loadDiagnostics();
  }
  if (active === "overview" || active === "game") refreshActivity();
  window.scrollTo(0, 0);
}

window.addEventListener("hashchange", navigate);
navigate();
initializeAccount(() => {
  updateGameAccess();
  refreshActivity();
});
