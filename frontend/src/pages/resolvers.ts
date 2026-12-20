// Resolvers page: directory, health, mode, pin, probe.

import { api } from "../api";
import { t } from "../i18n";
import { el, fmt, toast } from "../ui";

interface ResInfo {
  id: string;
  provider: string;
  name: string;
  description?: string;
  ipv4?: string[];
  ipv6?: string[];
  doh?: string[];
  dot?: { address: string; server_name: string }[];
  protocols: string[];
  dnssec: boolean;
  validation_status: string;
  last_verified?: string;
}

interface Snap {
  id: string;
  latency_ewma_ms: number;
  success_rate: number;
  consecutive_failures: number;
  available: boolean;
  samples: number;
  last_success_ago_ms?: number | null;
  last_error?: string | null;
}

export async function renderResolvers(view: HTMLElement): Promise<void> {
  const data = await api<{
    resolvers: ResInfo[];
    mode: string;
    pinned: string | null;
    stats: Record<string, number>;
    health?: Snap[];
  }>("/resolvers");

  // mode switcher
  const bar = el("div", { class: "row" });
  bar.append(el("span", { class: "muted" }, `${t("res.mode")}:`));
  const group = el("div", { class: "pill-group" });
  const modes: [string, string][] = [
    ["manual", t("res.manual")],
    ["adaptive", t("res.adaptive")],
    ["racing", t("res.racing")],
  ];
  for (const [id, label] of modes) {
    const b = el("button", { class: data.mode.toLowerCase() === id ? "active" : "" }, label);
    b.addEventListener("click", async () => {
      try {
        await api("/resolvers/mode", { method: "POST", body: { mode: id } });
        toast(t("toast.saved"), "ok");
        view.replaceChildren();
        await renderResolvers(view);
      } catch (e: any) {
        toast(e.message, "err");
      }
    });
    group.append(b);
  }
  bar.append(group);

  const probeBtn = el("button", { class: "primary" }, t("res.probe"));
  const probeState = el("span", {});
  probeBtn.addEventListener("click", async () => {
    probeBtn.disabled = true;
    probeState.innerHTML = `<span class="spin"></span>`;
    try {
      await api("/resolvers/probe", { method: "POST", body: {} });
      toast("✓ probe complete", "ok");
      view.replaceChildren();
      await renderResolvers(view);
      return;
    } catch (e: any) {
      toast(e.message, "err");
    } finally {
      probeBtn.disabled = false;
      probeState.replaceChildren();
    }
  });
  bar.append(probeBtn, probeState);
  view.append(bar);

  const healthMap = new Map<string, Snap>();
  for (const h of data.health ?? []) healthMap.set(h.id, h);

  const grid = el("div", { class: "grid cols-2" });
  grid.style.marginTop = "14px";

  for (const r of data.resolvers) {
    const card = el("div", { class: "card" });
    const head = el("div", { class: "row" });
    head.append(el("strong", {}, r.name || r.id));
    head.append(
      el(
        "span",
        { class: `badge ${r.validation_status === "verified" ? "ok" : "warn"}` },
        r.validation_status === "verified" ? t("res.verified") : t("res.unverified"),
      ),
    );
    if (r.dnssec) head.append(el("span", { class: "badge info" }, "DNSSEC"));
    if (data.pinned === r.id) head.append(el("span", { class: "badge info" }, `📌 ${t("res.pinned")}`));
    card.append(head);
    if (r.description) card.append(el("div", { class: "hint" }, r.description));

    const kv = (k: string, v: string) => {
      const row = el("div", { class: "kv" });
      row.append(el("span", { class: "k" }, k), el("span", { class: "v mono" }, v));
      return row;
    };
    card.append(kv("id", r.id));
    card.append(kv("protocols", r.protocols.join(", ")));
    if (r.ipv4?.length) card.append(kv("ipv4", r.ipv4.join(", ")));
    if (r.doh?.length) card.append(kv("doh", r.doh.join(" ")));
    if (r.dot?.length) card.append(kv("dot", r.dot.map((d) => d.address).join(", ")));
    if (r.last_verified) card.append(kv(t("res.lastProbe"), r.last_verified));

    const h = healthMap.get(r.id);
    if (h) {
      const rate = Math.round(h.success_rate * 100);
      const cls = !h.available ? "bad" : h.samples === 0 ? "info" : h.consecutive_failures > 0 ? "warn" : "ok";
      const hb = el(
        "div",
        { class: `badge ${cls}` },
        `${t("res.health")}: ${rate}% · ewma ${fmt(h.latency_ewma_ms)} ms · n=${h.samples}` +
          (h.consecutive_failures ? ` · fail×${h.consecutive_failures}` : "") +
          (h.last_error ? ` · ${h.last_error}` : ""),
      );
      hb.style.marginTop = "8px";
      card.append(hb);
    }

    const actions = el("div", { class: "row" });
    actions.style.marginTop = "10px";
    const pinBtn = el(
      "button",
      { class: data.pinned === r.id ? "danger" : "" },
      data.pinned === r.id ? t("res.unpin") : t("res.pin"),
    );
    pinBtn.addEventListener("click", async () => {
      try {
        await api("/resolvers/pin", {
          method: "POST",
          body: { id: data.pinned === r.id ? null : r.id },
        });
        toast(t("toast.saved"), "ok");
        view.replaceChildren();
        await renderResolvers(view);
      } catch (e: any) {
        toast(e.message, "err");
      }
    });
    actions.append(pinBtn);
    card.append(actions);
    grid.append(card);
  }
  view.append(grid);

  const st = data.stats;
  const footer = el("div", { class: "card" });
  footer.style.marginTop = "14px";
  footer.append(
    el(
      "div",
      {},
      `total ${st.total_queries ?? 0} · ok ${st.successful_queries ?? 0} · fail ${st.failed_queries ?? 0} · racing ${st.racing_wins ?? 0} · failovers ${st.failovers ?? 0}`,
    ),
  );
  view.append(footer);
}
