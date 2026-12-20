// Developer Mode: API info, token, live logs, copyable examples.

import { api, getToken } from "../api";
import { t } from "../i18n";
import { el, toast } from "../ui";

export async function renderDev(view: HTMLElement): Promise<void> {
  const logs = await api<any>("/logs?limit=200").catch(() => ({ queries: [], events: [] }));

  const card = el("div", { class: "card" });
  card.append(el("h3", {}, t("dev.api")));
  const tok = getToken();
  const shown = tok.length > 10 ? `${tok.slice(0, 6)}…${tok.slice(-4)}` : "—";
  const kv = (k: string, v: string) => {
    const r = el("div", { class: "kv" });
    r.append(el("span", { class: "k" }, k), el("span", { class: "v mono" }, v));
    return r;
  };
  card.append(
    kv("base", `${location.origin}/api/v1`),
    kv(t("dev.token"), shown),
    kv("auth", "Authorization: Bearer <token>"),
    kv("rate limit", "api.rate_limit_per_min (fixed 60s window)"),
  );

  const copy = el("button", {}, `${t("dev.token")} ⧉`);
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(tok);
      toast("copied", "ok");
    } catch {
      toast("clipboard unavailable", "err");
    }
  });
  card.append(copy);

  const examples = el("pre", { class: "code" });
  examples.textContent = `# status
curl -H "Authorization: Bearer $TOKEN" ${location.origin}/api/v1/status

# resolve through the smart engine
curl -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \\
  -d '{"name":"example.com","type":"A"}' ${location.origin}/api/v1/resolve

# run a tool
curl -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \\
  -d '{"params":{"name":"example.com"}}' ${location.origin}/api/v1/tools/dns_lookup/run

# shield decision test
curl -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \\
  -d '{"domain":"ads.example"}' ${location.origin}/api/v1/shield/test`;
  card.append(el("h3", {}, t("dev.examples")), examples);
  view.append(card);

  // query log
  const qc = el("div", { class: "card" });
  qc.style.marginTop = "14px";
  qc.append(el("h3", {}, "Query log (recent)"));
  const queries: any[] = logs.queries ?? [];
  if (queries.length === 0) {
    qc.append(el("div", { class: "muted" }, t("q.empty")));
  } else {
    const table = el("table");
    table.append(el("tr", {},
      el("th", {}, "time"), el("th", {}, "name"), el("th", {}, "ok"),
      el("th", {}, "ms"), el("th", {}, "server"),
    ));
    for (const q of queries.slice(0, 60)) {
      table.append(el("tr", {},
        el("td", { class: "mono" }, String(q.ts ?? "")),
        el("td", { class: "mono" }, String(q.name ?? "")),
        el("td", {}, q.success ? "✓" : "✗"),
        el("td", {}, String(q.latency_ms ?? "")),
        el("td", { class: "mono" }, String(q.server ?? q.resolver ?? "")),
      ));
    }
    qc.append(table);
  }
  view.append(qc);

  // security/app events
  const ec = el("div", { class: "card" });
  ec.style.marginTop = "14px";
  ec.append(el("h3", {}, t("dev.logs")));
  const events: any[] = logs.events ?? [];
  if (events.length === 0) {
    ec.append(el("div", { class: "muted" }, t("dash.noEvents")));
  } else {
    const pre = el("pre", { class: "code" });
    pre.textContent = events
      .map((e) => `${e.ts} [${e.kind}] ${e.message}`)
      .join("\n");
    ec.append(pre);
  }
  view.append(ec);
}
