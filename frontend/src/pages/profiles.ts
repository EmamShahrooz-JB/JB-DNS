// Profiles: CRUD, import/export, apply (also scheduled via Automation).

import { api } from "../api";
import { t } from "../i18n";
import { el, modal, toast, confirmModal } from "../ui";

interface Profile {
  id: string;
  name: string;
  description: string;
  resolver_mode: string | null;
  settings: Record<string, any>;
  builtin: boolean;
}

const MODES = ["manual", "adaptive", "racing"];

export async function renderProfiles(view: HTMLElement): Promise<void> {
  const data = await api<{ profiles: Profile[] }>("/profiles");
  const profiles = data.profiles;

  const bar = el("div", { class: "row" });
  const newBtn = el("button", { class: "primary" }, `+ ${t("pr.create")}`);
  const expBtn = el("button", {}, t("act.export"));
  const impBtn = el("button", {}, t("act.import"));
  bar.append(newBtn, expBtn, impBtn);
  view.append(bar);

  expBtn.addEventListener("click", async () => {
    try {
      const res = await api<any>("/profiles/export");
      const blob = new Blob([JSON.stringify(res, null, 2)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "jb-dns-profiles.json";
      a.click();
      URL.revokeObjectURL(a.href);
      toast(t("pr.exported"), "ok");
    } catch (e: any) {
      toast(e.message, "err");
    }
  });

  impBtn.addEventListener("click", () => {
    const file = el("input") as HTMLInputElement;
    file.type = "file";
    file.accept = "application/json";
    const box = el("div", {});
    box.append(file);
    modal(t("act.import"), box, [
      {
        label: t("act.import"),
        primary: true,
        onClick: async () => {
          const f = file.files?.[0];
          if (!f) throw new Error("choose a file");
          const text = await f.text();
          const json = JSON.parse(text);
          const res = await api<any>("/profiles/import", { method: "POST", body: json });
          toast(`${t("pr.imported")}: ${res.imported} (skip ${res.skipped})`, "ok");
          view.replaceChildren();
          await renderProfiles(view);
        },
      },
    ]);
  });

  newBtn.addEventListener("click", () => openEditor(null, view));

  const grid = el("div", { class: "grid cols-3" });
  grid.style.marginTop = "14px";

  for (const p of profiles) {
    const card = el("div", { class: "card" });
    const head = el("div", { class: "row" });
    head.append(el("strong", {}, p.name));
    if (p.builtin) head.append(el("span", { class: "badge" }, t("pr.builtin")));
    if (p.resolver_mode) head.append(el("span", { class: "badge info" }, p.resolver_mode));
    card.append(head);
    card.append(el("div", { class: "hint" }, p.description || p.id));

    const s = p.settings ?? {};
    const flags = [
      s.block_malware && t("sh.malware"),
      s.block_phishing && t("sh.phishing"),
      s.block_trackers && t("sh.trackers"),
      s.block_ads && t("sh.ads"),
      s.rebinding_protection && "rebinding",
      s.dnssec_validation && "dnssec",
    ].filter(Boolean) as string[];
    card.append(el("div", { class: "hint" }, flags.join(" · ") || "—"));

    const row = el("div", { class: "row" });
    row.style.marginTop = "10px";
    const apply = el("button", { class: "primary" }, t("pr.apply"));
    apply.addEventListener("click", async () => {
      try {
        // ApplyProfile needs the global network_change permission
        const perms = await api<any>("/automation/permissions");
        if (!perms.network_change) {
          await api("/automation/permissions", {
            method: "PUT",
            body: {
              permissions: { ...perms, network_change: true },
            },
          });
          toast("enabled automation permission: network_change", "ok");
        }
        const created = await api<any>("/automation/rules", {
          method: "POST",
          body: {
            id: "",
            name: `apply-${p.id}-${Date.now()}`,
            trigger: { kind: "manual" },
            action: { kind: "apply_profile", profile: p.id },
            enabled: true,
          },
        });
        await api(`/automation/rules/${created.id}/run`, { method: "POST", body: {} });
        await api(`/automation/rules/${created.id}`, { method: "DELETE" });
        toast(`✓ ${p.name} applied`, "ok");
      } catch (e: any) {
        toast(e.message, "err");
      }
    });
    const edit = el("button", {}, t("act.save"));
    edit.addEventListener("click", () => openEditor(p, view));
    const del = el("button", { class: "danger" }, t("act.delete"));
    del.addEventListener("click", () =>
      confirmModal(t("act.delete"), `${p.name} (${p.id})`, async () => {
        await api(`/profiles/${p.id}`, { method: "DELETE" });
        toast(t("toast.saved"), "ok");
        view.replaceChildren();
        await renderProfiles(view);
      }),
    );
    row.append(apply, edit, del);
    card.append(row);
    grid.append(card);
  }
  view.append(grid);
}

function openEditor(p: Profile | null, view: HTMLElement): void {
  const box = el("div", {});
  const name = el("input", { value: p?.name ?? "" }) as HTMLInputElement;
  const desc = el("input", { value: p?.description ?? "" }) as HTMLInputElement;
  const mode = el("select", {}) as HTMLSelectElement;
  mode.append(el("option", { value: "" }, t("common.none")));
  for (const m of MODES) mode.append(el("option", { value: m }, m));
  mode.value = p?.resolver_mode ?? "";

  const settings = p?.settings ?? {
    enabled: true,
    block_malware: true,
    block_phishing: true,
    block_trackers: false,
    block_ads: false,
    family_profile: "",
    rebinding_protection: true,
    dnssec_validation: true,
    sinkhole_mode: "nxdomain",
    sinkhole_ip: "",
  };
  const toggles: [string, string][] = [
    ["enabled", t("sh.enabled")],
    ["block_malware", t("sh.malware")],
    ["block_phishing", t("sh.phishing")],
    ["block_trackers", t("sh.trackers")],
    ["block_ads", t("sh.ads")],
    ["rebinding_protection", t("sh.rebinding")],
    ["dnssec_validation", t("sh.dnssec")],
  ];
  box.append(
    el("label", { class: "field" }, el("span", {}, t("pr.name")), name),
    el("label", { class: "field" }, el("span", {}, t("pr.description")), desc),
    el("label", { class: "field" }, el("span", {}, t("pr.mode")), mode),
  );
  for (const [k, label] of toggles) {
    const lab = el("label", { class: "switch" });
    const input = el("input") as HTMLInputElement;
    input.type = "checkbox";
    input.checked = Boolean(settings[k]);
    input.addEventListener("change", () => (settings[k] = input.checked));
    lab.append(input, el("span", { class: "track" }), el("span", {}, label));
    lab.style.display = "flex";
    lab.style.margin = "6px 0";
    box.append(lab);
  }

  modal(p ? `${t("act.save")} — ${p.name}` : t("pr.create"), box, [
    {
      label: p ? t("act.save") : t("act.create"),
      primary: true,
      onClick: async () => {
        const body = {
          profile: {
            name: name.value.trim(),
            description: desc.value.trim(),
            resolver_mode: mode.value || null,
            settings,
          },
        };
        if (p) await api(`/profiles/${p.id}`, { method: "PUT", body });
        else await api("/profiles", { method: "POST", body });
        toast(t("toast.saved"), "ok");
        view.replaceChildren();
        await renderProfiles(view);
      },
    },
  ]);
}
