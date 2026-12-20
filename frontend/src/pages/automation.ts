// Automation: rules CRUD, enable/disable, manual run, permissions.

import { api } from "../api";
import { t } from "../i18n";
import { el, confirmModal, toast } from "../ui";

interface Rule {
  id: string;
  name: string;
  trigger: any;
  action: any;
  enabled: boolean;
  last_fired?: number | null;
}

const TRIGGERS = ["interval", "daily", "network_change", "manual"];
const ACTIONS = ["flush_cache", "set_resolver_mode", "apply_profile", "notify", "run_tool"];
const PERM_KEYS = ["network_change", "shield_change", "cache_control", "notify"];

export async function renderAutomation(view: HTMLElement): Promise<void> {
  const [data, perms] = await Promise.all([
    api<{ rules: Rule[] }>("/automation/rules"),
    api<Record<string, boolean>>("/automation/permissions"),
  ]);

  // ---- permissions card ----
  const pc = el("div", { class: "card" });
  pc.append(el("h3", {}, t("auto.perms")));
  const permDraft = { ...perms };
  const permRow = el("div", { class: "row" });
  for (const k of PERM_KEYS) {
    const lab = el("label", { class: "switch" });
    const input = el("input") as HTMLInputElement;
    input.type = "checkbox";
    input.checked = Boolean(perms[k]);
    input.addEventListener("change", () => (permDraft[k] = input.checked));
    lab.append(input, el("span", { class: "track" }), el("span", {}, k));
    lab.style.marginInlineEnd = "14px";
    permRow.append(lab);
  }
  pc.append(permRow);
  const savePerms = el("button", { class: "primary" }, t("act.save"));
  savePerms.style.marginTop = "10px";
  savePerms.addEventListener("click", async () => {
    try {
      await api("/automation/permissions", { method: "PUT", body: { permissions: permDraft } });
      toast(t("toast.saved"), "ok");
    } catch (e: any) {
      toast(e.message, "err");
    }
  });
  pc.append(savePerms);

  // ---- new rule ----
  const nc = el("div", { class: "card" });
  nc.append(el("h3", {}, t("auto.newRule")));
  const nameI = el("input", { placeholder: "name" }) as HTMLInputElement;
  const trigI = el("select", {}) as HTMLSelectElement;
  for (const x of TRIGGERS) trigI.append(el("option", { value: x }, x));
  const trigExtra = el("input", { placeholder: "secs=3600 | hour=8,minute=30 | profile-name | mode | message" }) as HTMLInputElement;
  const actI = el("select", {}) as HTMLSelectElement;
  for (const x of ACTIONS) actI.append(el("option", { value: x }, x));
  const actExtra = el("input", { placeholder: "profile-id / message / tool-id / mode" }) as HTMLInputElement;
  nc.append(
    el("label", { class: "field" }, el("span", {}, t("pr.name")), nameI),
    el("div", { class: "row" },
      el("label", { class: "field grow" }, el("span", {}, t("auto.trigger")), trigI),
      el("label", { class: "field grow" }, el("span", {}, "trigger param"), trigExtra),
    ),
    el("div", { class: "row" },
      el("label", { class: "field grow" }, el("span", {}, t("auto.action")), actI),
      el("label", { class: "field grow" }, el("span", {}, "action param"), actExtra),
    ),
  );
  const createBtn = el("button", { class: "primary" }, t("act.create"));
  createBtn.addEventListener("click", async () => {
    try {
      const trigger = buildTrigger(trigI.value, trigExtra.value);
      const action = buildAction(actI.value, actExtra.value);
      const created = await api<any>("/automation/rules", {
        method: "POST",
        body: {
          id: "",
          name: nameI.value.trim() || "rule",
          trigger,
          action,
          enabled: true,
        },
      });
      toast(`✓ ${created.id}`, "ok");
      view.replaceChildren();
      await renderAutomation(view);
    } catch (e: any) {
      toast(e.message, "err");
    }
  });
  nc.append(createBtn);

  const top = el("div", { class: "grid cols-2" });
  top.append(pc, nc);
  view.append(top);

  // ---- rules list ----
  const rc = el("div", { class: "card" });
  rc.style.marginTop = "14px";
  rc.append(el("h3", {}, t("auto.rules")));
  if (data.rules.length === 0) {
    rc.append(el("div", { class: "muted" }, t("auto.noRules")));
  } else {
    const table = el("table");
    table.append(
      el("tr", {},
        el("th", {}, "name"),
        el("th", {}, t("auto.trigger")),
        el("th", {}, t("auto.action")),
        el("th", {}, "state"),
        el("th", {}, ""),
      ),
    );
    for (const r of data.rules) {
      const stateBadge = el(
        "span",
        { class: `badge ${r.enabled ? "ok" : "warn"}` },
        r.enabled ? t("auto.enable") : t("auto.disable"),
      );
      const actionsCell = el("td", {});
      const row = el("tr", {},
        el("td", {}, r.name, el("div", { class: "hint mono" }, r.id)),
        el("td", { class: "mono" }, JSON.stringify(r.trigger)),
        el("td", { class: "mono" }, JSON.stringify(r.action)),
        el("td", {}, stateBadge),
        actionsCell,
      );

      const en = el("button", {}, r.enabled ? t("auto.disable") : t("auto.enable"));
      en.addEventListener("click", async () => {
        try {
          await api(`/automation/rules/${r.id}/enable`, {
            method: "POST",
            body: { enabled: !r.enabled },
          });
          toast(t("toast.saved"), "ok");
          view.replaceChildren();
          await renderAutomation(view);
        } catch (e: any) {
          toast(e.message, "err");
        }
      });
      const fire = el("button", { class: "primary" }, t("auto.fire"));
      fire.addEventListener("click", async () => {
        try {
          const res = await api<any>(`/automation/rules/${r.id}/run`, { method: "POST", body: {} });
          toast(`✓ ${JSON.stringify(res).slice(0, 140)}`, "ok");
          view.replaceChildren();
          await renderAutomation(view);
        } catch (e: any) {
          toast(`${t("auto.denied")}: ${e.message}`, "err");
        }
      });
      const del = el("button", { class: "danger" }, "✕");
      del.addEventListener("click", () =>
        confirmModal(t("act.delete"), r.name, async () => {
          await api(`/automation/rules/${r.id}`, { method: "DELETE" });
          view.replaceChildren();
          await renderAutomation(view);
        }),
      );
      const cellRow = el("div", { class: "row" });
      cellRow.append(en, fire, del);
      actionsCell.append(cellRow);
      table.append(row);
    }
    rc.append(table);
  }
  view.append(rc);
}

function buildTrigger(kind: string, extra: string): any {
  switch (kind) {
    case "interval": {
      const secs = parseInt(extra, 10);
      if (!Number.isFinite(secs) || secs < 10) throw new Error("interval secs >= 10");
      return { kind: "interval", secs };
    }
    case "daily": {
      const m = /hour=(\d+).*minute=(\d+)/.exec(extra) || /(\d+):(\d+)/.exec(extra);
      if (!m) throw new Error("daily needs hour=8,minute=30");
      return { kind: "daily", hour: parseInt(m[1], 10), minute: parseInt(m[2], 10) };
    }
    case "network_change":
      return { kind: "network_change" };
    default:
      return { kind: "manual" };
  }
}

function buildAction(kind: string, extra: string): any {
  switch (kind) {
    case "flush_cache":
      return { kind: "flush_cache" };
    case "set_resolver_mode": {
      const m = extra.trim() || "adaptive";
      if (!["manual", "adaptive", "racing"].includes(m)) throw new Error("mode: manual|adaptive|racing");
      return { kind: "set_resolver_mode", mode: m };
    }
    case "apply_profile": {
      const profile = extra.split(/[,\s]/)[0];
      if (!profile) throw new Error("need profile id");
      return { kind: "apply_profile", profile };
    }
    case "notify": {
      const message = extra || "notification";
      return { kind: "notify", message };
    }
    case "run_tool": {
      const tool_id = extra.split(/[,\s]/)[0];
      if (!tool_id) throw new Error("need tool id");
      return { kind: "run_tool", tool_id, params: {} };
    }
    default:
      throw new Error("unknown action");
  }
}
