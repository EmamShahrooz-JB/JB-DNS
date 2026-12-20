// Dashboard: real status + observatory metrics + live event feed.

import { api } from "../api";
import { t } from "../i18n";
import { el, fmt, timeAgo } from "../ui";

interface StatusResp {
  resolver: {
    mode: string;
    resolvers: number;
    stats: Record<string, number>;
  };
  cache: Record<string, number>;
  shield: Record<string, any>;
  license: { state: string; configured: boolean };
  ai: { state: string; reason?: string };
  network_manager: string;
  queries_total: number;
  data_dir: string;
}

export async function renderDashboard(view: HTMLElement): Promise<void> {
  const [status, logs] = await Promise.all([
    api<StatusResp>("/status"),
    api<any>("/logs?limit=50").catch(() => ({ events: [] })),
  ]);

  const stats = status.resolver.stats;
  const total = stats.total_queries ?? 0;
  const ok = stats.successful_queries ?? 0;
  const failed = stats.failed_queries ?? 0;
  const avg = total > 0 ? (stats.total_latency_ms ?? 0) / total : 0;

  const c = status.cache;
  const hits = c.hits ?? 0;
  const misses = c.misses ?? 0;
  const ratio = hits + misses > 0 ? (100 * hits) / (hits + misses) : 0;

  const shield = status.shield ?? {};
  const blocked = shield.blocked_total ?? 0;

  const grid = el("div", { class: "grid cols-4" });

  const card = (title: string, big: string, hint: string, badge?: { text: string; cls: string }) => {
    const cd = el("div", { class: "card" });
    cd.append(el("h3", {}, title));
    const row = el("div", { class: "row" });
    row.append(el("div", { class: "big" }, big));
    if (badge) row.append(el("span", { class: `badge ${badge.cls}` }, badge.text));
    cd.append(row);
    cd.append(el("div", { class: "hint" }, hint));
    return cd;
  };

  grid.append(
    card(
      t("dash.resolver"),
      fmt(total),
      `${t("dash.mode")}: ${status.resolver.mode} · ${status.resolver.resolvers} · ${t("dash.avgLatency")} ${fmt(avg)} ms`,
      { text: `${ok} ok / ${failed} fail`, cls: failed === 0 ? "ok" : failed > ok ? "bad" : "warn" },
    ),
    card(
      t("dash.cache"),
      `${fmt(c.entries ?? 0)}`,
      `${t("dash.hitRatio")}: ${fmt(ratio)}% · ${hits} / ${misses} · evict ${c.evictions ?? 0} · neg ${c.negative_hits ?? 0}`,
      { text: ratio >= 60 ? "warm" : hits + misses === 0 ? "idle" : "cold", cls: ratio >= 60 ? "ok" : "info" },
    ),
    card(
      t("dash.shield"),
      fmt(blocked),
      `lists ${shield.lists ?? 0} · domains ${shield.domains ?? 0} · allow ${shield.allow_entries ?? 0} · deny ${shield.deny_entries ?? 0}`,
      { text: shield.enabled ? "on" : "off", cls: shield.enabled ? "ok" : "warn" },
    ),
    card(
      t("dash.system"),
      status.network_manager,
      `${t("set.dataDir")}: ${status.data_dir} · ${t("top.queries")}: ${status.queries_total}`,
      {
        text: status.license.configured ? `license ${status.license.state}` : "dev mode",
        cls: status.license.configured ? "ok" : "info",
      },
    ),
  );
  view.append(grid);

  // detail row: subsystem truth + events
  const row = el("div", { class: "grid cols-2" });
  row.style.marginTop = "14px";

  const detail = el("div", { class: "card" });
  detail.append(el("h3", {}, t("dash.resolver")));
  const kv = (k: string, v: string) => {
    const r = el("div", { class: "kv" });
    r.append(el("span", { class: "k" }, k), el("span", { class: "v mono" }, v));
    return r;
  };
  detail.append(
    kv(t("dash.mode"), status.resolver.mode),
    kv("total", String(total)),
    kv("successful", String(ok)),
    kv("failed", String(failed)),
    kv("racing wins", String(stats.racing_wins ?? 0)),
    kv("failovers", String(stats.failovers ?? 0)),
    kv("avg latency", `${fmt(avg)} ms`),
    kv("ai", `${status.ai.state}${status.ai.reason ? " — " + status.ai.reason : ""}`),
    kv("license", status.license.state),
  );
  row.append(detail);

  const events = el("div", { class: "card" });
  events.append(el("h3", {}, t("dash.events")));
  const feed = el("div", { class: "feed" });
  const list: any[] = logs?.events ?? [];
  if (list.length === 0) {
    feed.append(el("div", { class: "muted" }, t("dash.noEvents")));
  } else {
    for (const ev of list.slice(0, 40)) {
      const item = el("div", { class: "ev" });
      item.append(
        el("div", {}, `[${ev.kind ?? "event"}] ${ev.message ?? JSON.stringify(ev)}`),
        el("div", { class: "t" }, timeAgo(ev.ts ?? "")),
      );
      feed.append(item);
    }
  }
  events.append(feed);
  row.append(events);
  view.append(row);
}
