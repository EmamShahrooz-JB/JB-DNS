// Query Inspector: raw query + smart-engine resolve, with real answers.

import { api } from "../api";
import { t } from "../i18n";
import { el, fmt, toast } from "../ui";

const TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA", "DNSKEY"];

export async function renderQuery(view: HTMLElement): Promise<void> {
  const card = el("div", { class: "card" });
  card.append(el("h3", {}, t("q.title")));

  const name = el("input", { placeholder: "example.com" });
  name.style.direction = "ltr";
  const type = el("select", {});
  for (const ty of TYPES) type.append(el("option", { value: ty }, ty));
  const server = el("input", { placeholder: "1.1.1.1:53 / https://… (optional)" });
  server.style.direction = "ltr";

  const row = el("div", { class: "row" });
  row.append(
    el("label", { class: "field grow" }, el("span", {}, t("q.name")), name),
    el("label", { class: "field" }, el("span", {}, t("q.type")), type),
  );
  card.append(row);
  card.append(el("label", { class: "field" }, el("span", {}, t("q.server")), server));

  const btns = el("div", { class: "row" });
  const rawBtn = el("button", {}, t("q.raw"));
  const engBtn = el("button", { class: "primary" }, t("q.throughEngine"));
  btns.append(rawBtn, engBtn);
  card.append(btns);
  view.append(card);

  const outCard = el("div", { class: "card" });
  outCard.style.marginTop = "14px";
  outCard.append(el("h3", {}, t("q.result")));
  const out = el("div", {});
  out.append(el("div", { class: "muted" }, t("q.empty")));
  outCard.append(out);
  view.append(outCard);

  const run = async (mode: "raw" | "engine") => {
    const n = name.value.trim();
    if (!n) {
      toast("name required", "err");
      return;
    }
    rawBtn.disabled = engBtn.disabled = true;
    out.replaceChildren(el("span", { class: "spin" }));
    try {
      const body: any = { name: n, type: type.value };
      if (server.value.trim()) body.server = server.value.trim();
      const res =
        mode === "raw"
          ? await api<any>("/query", { method: "POST", body })
          : await api<any>("/resolve", { method: "POST", body: { name: n, rtype: type.value, type: type.value } });
      out.replaceChildren(renderResult(res));
    } catch (e: any) {
      out.replaceChildren(
        el("div", { class: "badge bad" }, `${t("common.error")}: ${e.message}`),
      );
    } finally {
      rawBtn.disabled = engBtn.disabled = false;
    }
  };
  rawBtn.addEventListener("click", () => void run("raw"));
  engBtn.addEventListener("click", () => void run("engine"));
  name.addEventListener("keydown", (e) => {
    if (e.key === "Enter") void run("engine");
  });
}

function renderResult(res: any): HTMLElement {
  const wrap = el("div", {});
  const meta = el("div", { class: "row" });
  meta.append(
    el("span", { class: `badge ${res.rcode === "NOERROR" ? "ok" : "bad"}` }, `rcode: ${res.rcode ?? "?"}`),
    el("span", { class: "badge info" }, `${res.protocol ?? "?"}`),
    el("span", { class: "badge info" }, `${fmt(res.latency_ms ?? res.latency ?? "?")} ms`),
  );
  if (res.resolver_name) meta.append(el("span", { class: "badge info" }, res.resolver_name));
  if (res.resolver_id) meta.append(el("span", { class: "badge info" }, res.resolver_id));
  if (res.raced !== undefined) meta.append(el("span", { class: "badge info" }, res.raced ? "raced" : "direct"));
  if (res.server) meta.append(el("span", { class: "badge" }, res.server));
  wrap.append(meta);

  const records = res.records ?? res.answers ?? [];
  if (records.length === 0) {
    wrap.append(el("div", { class: "muted" }, "no records"));
  } else {
    const table = el("table");
    table.append(
      el(
        "tr",
        {},
        el("th", {}, "name"),
        el("th", {}, "type"),
        el("th", {}, "data"),
        el("th", {}, "ttl"),
      ),
    );
    for (const r of records) {
      const data =
        r.data_text ??
        (typeof r.data === "object" && r.data ? (r.data.address ?? r.data.target ?? r.data.txt ?? JSON.stringify(r.data)) : r.data) ??
        r.address ??
        "";
      table.append(
        el(
          "tr",
          {},
          el("td", { class: "mono" }, String(r.name ?? "")),
          el("td", {}, String(r.type ?? r.rtype ?? "")),
          el("td", { class: "mono" }, String(data)),
          el("td", {}, String(r.ttl ?? "")),
        ),
      );
    }
    wrap.append(table);
  }
  const pre = el("pre", { class: "code" }, JSON.stringify(res, null, 2));
  pre.style.marginTop = "10px";
  wrap.append(pre);
  return wrap;
}
