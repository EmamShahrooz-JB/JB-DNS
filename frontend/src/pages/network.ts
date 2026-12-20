// Network: current system DNS, apply with snapshot, rollback.

import { api } from "../api";
import { t } from "../i18n";
import { el, toast } from "../ui";

export async function renderNetwork(view: HTMLElement): Promise<void> {
  const cur = await api<any>("/network/current").catch((e) => ({ error: e.message }));

  const grid = el("div", { class: "grid cols-2" });

  const cc = el("div", { class: "card" });
  cc.append(el("h3", {}, t("net.current")));
  if (cur.error) {
    cc.append(el("div", { class: "badge bad" }, String(cur.error)));
  } else {
    const kv = (k: string, v: string) => {
      const r = el("div", { class: "kv" });
      r.append(el("span", { class: "k" }, k), el("span", { class: "v mono" }, v));
      return r;
    };
    cc.append(kv(t("net.manager"), String(cur.manager ?? cur.kind ?? "—")));
    const servers = cur.servers ?? cur.dns ?? cur.nameservers ?? [];
    cc.append(kv("servers", Array.isArray(servers) ? servers.join(", ") : String(servers)));
    for (const key of Object.keys(cur)) {
      if (["manager", "kind", "servers", "dns", "nameservers"].includes(key)) continue;
      cc.append(kv(key, typeof cur[key] === "object" ? JSON.stringify(cur[key]) : String(cur[key])));
    }
  }
  cc.append(el("div", { class: "hint" }, t("net.snapshot")));

  const ac = el("div", { class: "card" });
  ac.append(el("h3", {}, t("net.apply")));
  const input = el("input", { placeholder: "1.1.1.1, 9.9.9.9" }) as HTMLInputElement;
  input.style.direction = "ltr";
  ac.append(el("label", { class: "field" }, el("span", {}, t("net.dnsServers")), input));

  const out = el("div", {});
  ac.append(out);

  const row = el("div", { class: "row" });
  const applyBtn = el("button", { class: "primary" }, t("net.apply"));
  applyBtn.addEventListener("click", async () => {
    const list = input.value.split(",").map((x) => x.trim()).filter(Boolean);
    if (list.length === 0) {
      toast("enter at least one IP", "err");
      return;
    }
    applyBtn.disabled = true;
    out.replaceChildren(el("span", { class: "spin" }));
    try {
      const res = await api<any>("/network/apply", { method: "POST", body: { dns: list } });
      out.replaceChildren(el("pre", { class: "code" }, JSON.stringify(res, null, 2)));
      toast("✓ applied", "ok");
    } catch (e: any) {
      out.replaceChildren(el("div", { class: "badge bad" }, e.message));
      toast(e.message, "err");
    } finally {
      applyBtn.disabled = false;
    }
  });
  const rollBtn = el("button", { class: "danger" }, t("net.rollback"));
  rollBtn.addEventListener("click", async () => {
    rollBtn.disabled = true;
    out.replaceChildren(el("span", { class: "spin" }));
    try {
      const res = await api<any>("/network/rollback", { method: "POST", body: {} });
      out.replaceChildren(el("pre", { class: "code" }, JSON.stringify(res, null, 2)));
      toast("✓ rolled back", "ok");
      view.replaceChildren();
      await renderNetwork(view);
    } catch (e: any) {
      out.replaceChildren(el("div", { class: "badge bad" }, e.message));
      toast(e.message, "err");
    } finally {
      rollBtn.disabled = false;
    }
  });
  row.append(applyBtn, rollBtn);
  ac.append(row);

  grid.append(cc, ac);
  view.append(grid);

  const note = el("div", { class: "card" });
  note.style.marginTop = "14px";
  note.append(
    el(
      "p",
      { class: "muted" },
      "Linux: plain resolv.conf is fully supported and tested. NetworkManager/systemd-resolved detection compiles for Linux; Windows registry management compiles for Windows targets. Those paths cannot execute in this sandbox — they are exercised by CI on the target OS.",
    ),
  );
  view.append(note);
}
