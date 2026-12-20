// JB Shield: settings, events, allow/deny, blocklists, domain test.

import { api } from "../api";
import { t } from "../i18n";
import { el, toast } from "../ui";

interface ShieldSettings {
  enabled: boolean;
  block_malware: boolean;
  block_phishing: boolean;
  block_trackers: boolean;
  block_ads: boolean;
  family_profile: string;
  rebinding_protection: boolean;
  dnssec_validation: boolean;
  sinkhole_mode: string;
  sinkhole_ip: string;
}

export async function renderShield(view: HTMLElement): Promise<void> {
  const [settings, stats, events] = await Promise.all([
    api<ShieldSettings>("/shield/settings"),
    api<any>("/shield/stats"),
    api<any>("/shield/events?limit=100").catch(() => ({ events: [] })),
  ]);

  const grid = el("div", { class: "grid cols-2" });

  // ---- settings card ----
  const sc = el("div", { class: "card" });
  sc.append(el("h3", {}, t("sh.title")));
  const draft: ShieldSettings = { ...settings };

  const toggles: [keyof ShieldSettings, string][] = [
    ["enabled", t("sh.enabled")],
    ["block_malware", t("sh.malware")],
    ["block_phishing", t("sh.phishing")],
    ["block_trackers", t("sh.trackers")],
    ["block_ads", t("sh.ads")],
    ["rebinding_protection", t("sh.rebinding")],
    ["dnssec_validation", t("sh.dnssec")],
  ];
  for (const [key, label] of toggles) {
    const lab = el("label", { class: "switch" });
    const input = el("input") as HTMLInputElement;
    input.type = "checkbox";
    input.checked = Boolean(draft[key]);
    input.addEventListener("change", () => {
      (draft as any)[key] = input.checked;
    });
    lab.append(input, el("span", { class: "track" }), el("span", {}, label));
    lab.style.display = "flex";
    lab.style.margin = "7px 0";
    sc.append(lab);
  }

  const fam = el("select", {});
  for (const v of ["", "strict", "moderate", "custom"]) {
    fam.append(el("option", { value: v }, v === "" ? t("sh.familyOff") : v));
  }
  fam.value = draft.family_profile || "";
  fam.addEventListener("change", () => (draft.family_profile = fam.value));
  sc.append(el("label", { class: "field" }, el("span", {}, t("sh.family")), fam));

  const sink = el("select", {});
  sink.append(el("option", { value: "nxdomain" }, "nxdomain"));
  sink.append(el("option", { value: "sinkhole-ip" }, "sinkhole ip"));
  sink.value = draft.sinkhole_mode;
  sink.addEventListener("change", () => (draft.sinkhole_mode = sink.value));
  const sinkIp = el("input", { placeholder: "0.0.0.0" });
  sinkIp.value = draft.sinkhole_ip;
  sinkIp.style.direction = "ltr";
  sinkIp.addEventListener("input", () => (draft.sinkhole_ip = sinkIp.value));
  const sinkRow = el("div", { class: "row" });
  sinkRow.append(
    el("label", { class: "field grow" }, el("span", {}, "sinkhole"), sink),
    el("label", { class: "field grow" }, el("span", {}, "ip"), sinkIp),
  );
  sc.append(sinkRow);

  const save = el("button", { class: "primary" }, t("act.save"));
  save.addEventListener("click", async () => {
    try {
      await api("/shield/settings", { method: "PUT", body: { settings: draft } });
      toast(t("toast.saved"), "ok");
    } catch (e: any) {
      toast(e.message, "err");
    }
  });
  sc.append(save);

  // ---- stats card ----
  const stc = el("div", { class: "card" });
  stc.append(el("h3", {}, t("dash.shield")));
  const kv = (k: string, v: string) => {
    const r = el("div", { class: "kv" });
    r.append(el("span", { class: "k" }, k), el("span", { class: "v" }, v));
    return r;
  };
  stc.append(
    kv(t("sh.enabled"), stats.enabled ? t("common.yes") : t("common.no")),
    kv(t("dash.blocked"), String(stats.blocked_total ?? 0)),
    kv("rebinding", String(stats.rebinding_blocked ?? 0)),
    kv(t("sh.lists"), `${stats.lists ?? 0} / ${stats.domains ?? 0} domains`),
    kv(t("sh.allowlist"), String(stats.allow_entries ?? 0)),
    kv(t("sh.denylist"), String(stats.deny_entries ?? 0)),
    kv("profile", stats.profile || t("common.none")),
  );

  // allow / deny controls
  const allowInput = el("input", { placeholder: "example.com" });
  allowInput.style.direction = "ltr";
  const allowBtn = el("button", {}, `+ ${t("sh.allowlist")}`);
  allowBtn.addEventListener("click", async () => {
    try {
      await api("/shield/allow", { method: "POST", body: { domain: allowInput.value.trim() } });
      toast(t("toast.saved"), "ok");
      allowInput.value = "";
      view.replaceChildren();
      await renderShield(view);
    } catch (e: any) {
      toast(e.message, "err");
    }
  });
  const denyInput = el("input", { placeholder: "ads.example" });
  denyInput.style.direction = "ltr";
  const denyBtn = el("button", { class: "danger" }, `+ ${t("sh.denylist")}`);
  denyBtn.addEventListener("click", async () => {
    try {
      await api("/shield/deny", { method: "POST", body: { domain: denyInput.value.trim() } });
      toast(t("toast.saved"), "ok");
      denyInput.value = "";
      view.replaceChildren();
      await renderShield(view);
    } catch (e: any) {
      toast(e.message, "err");
    }
  });
  stc.append(el("hr", { class: "hr" }));
  stc.append(
    el("div", { class: "row" },
      el("span", { class: "muted" }, t("sh.allowlist")),
      allowInput, allowBtn,
    ),
    el("div", { class: "row" },
      el("span", { class: "muted" }, t("sh.denylist")),
      denyInput, denyBtn,
    ),
  );

  grid.append(sc, stc);
  view.append(grid);

  // ---- blocklists + test ----
  const row2 = el("div", { class: "grid cols-2" });
  row2.style.marginTop = "14px";

  const lc = el("div", { class: "card" });
  lc.append(el("h3", {}, t("sh.lists")));
  const lname = el("input", { placeholder: t("sh.listName") });
  const lsrc = el("input", { placeholder: t("sh.listUrl") });
  lsrc.style.direction = "ltr";
  const lcat = el("select", {});
  for (const c of ["malware", "phishing", "trackers", "ads", "custom"]) {
    lcat.append(el("option", { value: c }, c));
  }
  lc.append(
    el("label", { class: "field" }, el("span", {}, t("sh.listName")), lname),
    el("label", { class: "field" }, el("span", {}, t("sh.listUrl")), lsrc),
    el("label", { class: "field" }, el("span", {}, "category"), lcat),
  );
  const loadBtn = el("button", { class: "primary" }, t("sh.load"));
  loadBtn.addEventListener("click", async () => {
    loadBtn.disabled = true;
    try {
      const body: any = { name: lname.value.trim() || "custom", category: lcat.value };
      const src = lsrc.value.trim();
      if (/^https?:\/\//.test(src)) body.url = src;
      else body.content = src; // treat as inline content (line per domain)
      const res = await api<any>("/shield/lists", { method: "POST", body });
      toast(`✓ ${JSON.stringify(res)}`, "ok");
      view.replaceChildren();
      await renderShield(view);
    } catch (e: any) {
      toast(e.message, "err");
      loadBtn.disabled = false;
    }
  });
  lc.append(loadBtn);

  const tc = el("div", { class: "card" });
  tc.append(el("h3", {}, t("sh.testTitle")));
  const tinput = el("input", { placeholder: t("sh.testDomain") });
  tinput.style.direction = "ltr";
  tc.append(el("label", { class: "field" }, el("span", {}, t("sh.testDomain")), tinput));
  const tout = el("div", {});
  tc.append(tout);
  const testBtn = el("button", { class: "primary" }, t("act.test"));
  testBtn.addEventListener("click", async () => {
    tout.replaceChildren(el("span", { class: "spin" }));
    try {
      const d = await api<any>("/shield/test", {
        method: "POST",
        body: { name: tinput.value.trim() },
      });
      const blocked = Boolean(d.blocked);
      tout.replaceChildren(
        el(
          "div",
          { class: `badge ${blocked ? "bad" : "ok"}` },
          blocked ? t("sh.blockedRes") : t("sh.allowed"),
        ),
        el("div", { class: "hint" }, `reason: ${d.reason ?? "—"} · category: ${d.category ?? "—"} · list: ${d.list_id ?? "—"}`),
      );
    } catch (e: any) {
      tout.replaceChildren(el("div", { class: "badge bad" }, e.message));
    }
  });
  tc.append(testBtn);
  row2.append(lc, tc);
  view.append(row2);

  // ---- events ----
  const ec = el("div", { class: "card" });
  ec.style.marginTop = "14px";
  ec.append(el("h3", {}, t("sh.events")));
  const feed = el("div", { class: "feed" });
  const list: any[] = events.events ?? events ?? [];
  if (!Array.isArray(list) || list.length === 0) {
    feed.append(el("div", { class: "muted" }, t("sh.noEvents")));
  } else {
    const table = el("table");
    table.append(el("tr", {}, el("th", {}, "time"), el("th", {}, "kind"), el("th", {}, "subject"), el("th", {}, "detail")));
    for (const ev of list.slice(0, 60)) {
      table.append(
        el(
          "tr",
          {},
          el("td", { class: "mono" }, String(ev.ts ?? "")),
          el("td", {}, String(ev.kind ?? "")),
          el("td", { class: "mono" }, String(ev.subject ?? "")),
          el("td", {}, String(ev.detail ?? "")),
        ),
      );
    }
    feed.append(table);
  }
  ec.append(feed);
  view.append(ec);
}
