// JB-DNS app shell: token gate, sidebar, hash router, theme + language.

import "./styles.css";
import { api, clearToken, getToken, health, setToken } from "./api";
import { getLang, initLang, setLang, t } from "./i18n";
import { el, toast } from "./ui";
import { renderDashboard } from "./pages/dashboard";
import { renderResolvers } from "./pages/resolvers";
import { renderQuery } from "./pages/query";
import { renderShield } from "./pages/shield";
import { renderTools } from "./pages/tools";
import { renderNetwork } from "./pages/network";
import { renderProfiles } from "./pages/profiles";
import { renderAutomation } from "./pages/automation";
import { renderAi } from "./pages/ai";
import { renderLicense } from "./pages/license";
import { renderDev } from "./pages/dev";
import { renderSettings } from "./pages/settings";

type PageFn = (view: HTMLElement) => void | Promise<void>;

const PAGES: Record<string, { fn: PageFn; titleKey: string; group: string }> = {
  dashboard: { fn: renderDashboard, titleKey: "nav.dashboard", group: "observe" },
  resolvers: { fn: renderResolvers, titleKey: "nav.resolvers", group: "observe" },
  query: { fn: renderQuery, titleKey: "nav.query", group: "observe" },
  shield: { fn: renderShield, titleKey: "nav.shield", group: "observe" },
  tools: { fn: renderTools, titleKey: "nav.tools", group: "operate" },
  network: { fn: renderNetwork, titleKey: "nav.network", group: "operate" },
  profiles: { fn: renderProfiles, titleKey: "nav.profiles", group: "operate" },
  automation: { fn: renderAutomation, titleKey: "nav.automation", group: "operate" },
  ai: { fn: renderAi, titleKey: "nav.ai", group: "platform" },
  license: { fn: renderLicense, titleKey: "nav.license", group: "platform" },
  dev: { fn: renderDev, titleKey: "nav.dev", group: "platform" },
  settings: { fn: renderSettings, titleKey: "nav.settings", group: "platform" },
};

const GROUPS: { key: string; labelKey: string }[] = [
  { key: "observe", labelKey: "nav.observe" },
  { key: "operate", labelKey: "nav.operate" },
  { key: "platform", labelKey: "nav.platform" },
];

const ICONS: Record<string, string> = {
  dashboard: "◉",
  resolvers: "⇄",
  query: "⌕",
  shield: "⛨",
  tools: "⚒",
  network: "🌐",
  profiles: "❏",
  automation: "⚡",
  ai: "✦",
  license: "⚿",
  dev: "‹›",
  settings: "⚙",
};

function currentPage(): string {
  const hash = location.hash.replace(/^#\/?/, "");
  return PAGES[hash] ? hash : "dashboard";
}

function applyTheme(theme: "dark" | "light"): void {
  document.documentElement.dataset.theme = theme;
  localStorage.setItem("jb_theme", theme);
}

function bootTheme(): void {
  const saved = (localStorage.getItem("jb_theme") as "dark" | "light") || "dark";
  applyTheme(saved);
}

/* ---------------- token gate ---------------- */

function renderGate(root: HTMLElement): void {
  const card = el("div", { class: "card" });
  card.append(el("div", { class: "brand" }, el("span", { class: "logo" }, "JB"), el("span", {}, t("gate.title"))));
  card.append(el("p", { class: "muted" }, t("gate.sub")));
  const input = el("input", { type: "password", placeholder: t("gate.token"), autocomplete: "off" });
  input.style.direction = "ltr";
  card.append(el("label", { class: "field" }, el("span", {}, t("gate.token")), input));
  const err = el("div", { class: "badge bad" });
  err.style.display = "none";
  card.append(err);
  const btn = el("button", { class: "primary" }, t("gate.connect"));
  btn.style.width = "100%";
  btn.style.marginTop = "8px";
  card.append(btn);
  const tryConnect = async () => {
    btn.disabled = true;
    btn.innerHTML = `<span class="spin"></span>`;
    setToken(input.value.trim());
    try {
      await api("/status");
      boot();
    } catch (e: any) {
      clearToken();
      err.style.display = "inline-block";
      err.textContent = e?.status === 401 ? t("gate.err") : (e?.message ?? String(e));
      btn.disabled = false;
      btn.textContent = t("gate.connect");
    }
  };
  btn.addEventListener("click", tryConnect);
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") void tryConnect();
  });
  const gate = el("div", { class: "gate" }, card);
  root.append(gate);
  input.focus();
}

/* ---------------- shell ---------------- */

function renderShell(root: HTMLElement): void {
  const app = el("div");
  app.id = "app";

  // sidebar
  const side = el("aside", { class: "sidebar" });
  side.append(
    el(
      "div",
      { class: "brand" },
      el("span", { class: "logo" }, "JB"),
      el("span", {}, t("app.name")),
    ),
  );
  const nav = el("nav", { class: "nav" });
  for (const g of GROUPS) {
    nav.append(el("div", { class: "nav-group" }, t(g.labelKey)));
    for (const [id, page] of Object.entries(PAGES)) {
      if (page.group !== g.key) continue;
      const a = el(
        "a",
        { href: `#/${id}`, "data-page": id },
        el("span", { class: "ico" }, ICONS[id] ?? "•"),
        el("span", {}, t(page.titleKey)),
      );
      nav.append(a);
    }
  }
  side.append(nav);

  // top-right quick controls
  const quick = el("div", { class: "actions" });
  quick.style.marginTop = "18px";
  const themeBtn = el("button", { class: "ghost" }, getLang() === "fa" ? "☀" : "☾");
  themeBtn.title = t("act.theme");
  themeBtn.addEventListener("click", () => {
    const cur = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    applyTheme(cur);
    themeBtn.textContent = cur === "light" ? "☾" : "☀";
    void render();
  });
  const langBtn = el("button", { class: "ghost" }, getLang() === "en" ? "فارسی" : "English");
  langBtn.title = t("act.lang");
  langBtn.addEventListener("click", () => {
    setLang(getLang() === "en" ? "fa" : "en");
    boot();
  });
  const outBtn = el("button", { class: "ghost" }, t("act.logout"));
  outBtn.addEventListener("click", () => {
    clearToken();
    location.reload();
  });
  quick.append(themeBtn, langBtn, outBtn);
  side.append(quick);

  // main
  const main = el("main", { class: "main" });
  const top = el("div", { class: "topbar" });
  const title = el("h1", {}, "");
  const sub = el("div", { class: "sub" }, t("app.tag"));
  const head = el("div", {}, title, sub);
  const topActions = el("div", { class: "actions" });
  top.append(head, topActions);
  const view = el("div", { id: "view" });
  main.append(top, view);
  app.append(side, main);
  root.append(app);

  let renderGen = 0;
  async function render(): Promise<void> {
    const gen = ++renderGen;
    const id = currentPage();
    const page = PAGES[id];
    title.textContent = t(page.titleKey);
    // active nav
    for (const a of nav.querySelectorAll("a")) {
      a.classList.toggle("active", a.getAttribute("data-page") === id);
    }
    // header refresh button (pages can also add their own)
    topActions.replaceChildren();
    const refresh = el("button", {}, t("act.refresh"));
    refresh.addEventListener("click", () => void render());
    topActions.append(refresh);
    // a FRESH container per render: if a newer render starts while this one
    // awaits, our writes land in a detached node and cannot clobber it.
    const fresh = el("div");
    view.replaceChildren(fresh);
    fresh.append(el("div", { class: "muted" }, t("common.loading")));
    try {
      fresh.replaceChildren();
      await page.fn(fresh);
    } catch (e: any) {
      if (gen !== renderGen) return; // superseded — drop silently
      fresh.replaceChildren();
      const box = el("div", { class: "card" });
      box.append(el("h3", {}, t("common.error")));
      box.append(el("div", {}, String(e?.message ?? e)));
      if (e?.status === 401) {
        box.append(el("p", { class: "muted" }, t("gate.sub")));
      }
      fresh.append(box);
      if (e?.status === 401) {
        toast(t("gate.err"), "err");
        clearToken();
        setTimeout(() => location.reload(), 1200);
      }
    }
    // if a newer render started during our await, discard late output
    if (gen !== renderGen && fresh.parentElement === view) {
      view.replaceChildren();
    }
  }

  window.addEventListener("hashchange", () => void render());
  void render();
}

/* ---------------- boot ---------------- */

/** In the Tauri desktop shell, fetch the token from the host process. */
async function tryTauriToken(): Promise<boolean> {
  const w = window as any;
  const invoke = w.__TAURI__?.core?.invoke ?? w.__TAURI__?.invoke;
  if (typeof invoke !== "function") return false;
  try {
    const tok = await invoke("get_token");
    if (typeof tok === "string" && tok.length > 0) {
      setToken(tok);
      return true;
    }
  } catch {
    /* not in tauri / command unavailable */
  }
  return false;
}

async function boot(): Promise<void> {
  initLang();
  bootTheme();
  const root = document.getElementById("app")!;
  root.replaceChildren();
  if (!getToken()) {
    if (await tryTauriToken()) {
      // token injected by the desktop shell — fall through to validation
    } else {
    const up = await health();
    if (!up) {
      const card = el("div", { class: "card" });
      card.append(el("h3", {}, "JB-DNS"));
      card.append(
        el(
          "p",
          {},
          "Local API unreachable. Start it with: cargo run -p jb-local-api",
        ),
      );
      const retry = el("button", { class: "primary" }, "Retry");
      retry.addEventListener("click", () => void boot());
      card.append(retry);
      root.append(el("div", { class: "gate" }, card));
      return;
    }
    renderGate(root);
    return;
    }
  }
  // validate stored token quickly
  try {
    await api("/status");
  } catch (e: any) {
    if (e?.status === 401) {
      clearToken();
      renderGate(root);
      return;
    }
    // network error: show shell anyway with error pages
  }
  renderShell(root);
}

void boot();
