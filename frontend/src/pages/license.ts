// Licensing: state, entitlements, activation.

import { api } from "../api";
import { t } from "../i18n";
import { el, toast } from "../ui";

export async function renderLicense(view: HTMLElement): Promise<void> {
  const lic = await api<any>("/license");

  const card = el("div", { class: "card" });
  card.append(el("h3", {}, t("lic.title")));

  const state = String(lic.state ?? "unknown");
  const cls = state === "valid" ? "ok" : state === "grace" ? "warn" : state === "not_configured" ? "info" : "bad";
  card.append(el("span", { class: `badge ${cls}` }, state));
  if (lic.note) card.append(el("div", { class: "hint" }, String(lic.note)));
  if (lic.configured === false) {
    card.append(
      el(
        "div",
        { class: "hint" },
        "Development mode: JB_LICENSE_PUBLIC_KEY is not set, so license checks are disabled. Set it (base64, 32 bytes) to enable verification.",
      ),
    );
  }

  const kv = (k: string, v: string) => {
    const r = el("div", { class: "kv" });
    r.append(el("span", { class: "k" }, k), el("span", { class: "v mono" }, v));
    return r;
  };
  if (lic.tier) card.append(kv(t("lic.tier"), String(lic.tier)));
  if (lic.holder) card.append(kv("holder", String(lic.holder)));
  if (lic.expires_at) card.append(kv("expires", String(new Date(lic.expires_at * 1000).toLocaleString())));
  if (lic.device) card.append(kv("device", String(lic.device)));
  if (lic.grace_until) card.append(kv("grace until", String(new Date(lic.grace_until * 1000).toLocaleString())));

  const ents: string[] = lic.entitlements ?? [];
  card.append(el("h3", {}, t("lic.entitlements")));
  if (ents.length === 0) {
    card.append(el("div", { class: "muted" }, t("lic.none")));
  } else {
    const row = el("div", { class: "row" });
    for (const e of ents) row.append(el("span", { class: "badge ok" }, e));
    card.append(row);
  }

  // activation form
  const input = el("textarea", { rows: "3", placeholder: "eyJ... (license token)" }) as HTMLTextAreaElement;
  input.style.direction = "ltr";
  input.style.marginTop = "12px";
  const btn = el("button", { class: "primary" }, t("lic.activate"));
  btn.style.marginTop = "8px";
  btn.addEventListener("click", async () => {
    const token = input.value.trim();
    if (!token) {
      toast("paste a token", "err");
      return;
    }
    btn.disabled = true;
    try {
      const res = await api<any>("/license/activate", { method: "POST", body: { token } });
      toast(`✓ ${res.status ?? res.tier ?? "activated"}`, "ok");
      view.replaceChildren();
      await renderLicense(view);
    } catch (e: any) {
      toast(e.message, "err");
      btn.disabled = false;
    }
  });
  card.append(el("h3", {}, t("lic.activate")), input, btn);

  view.append(card);

  const info = el("div", { class: "card" });
  info.style.marginTop = "14px";
  info.append(el("h3", {}, "How to test (development)"));
  info.append(
    el(
      "pre",
      { class: "code" },
      "cargo run -p jb-license-server-dev\ncurl -s -X POST localhost:17891/v1/licenses/demo -H 'content-type: application/json' -d '{\"tier\":\"pro\"}'",
    ),
  );
  info.append(
    el(
      "div",
      { class: "hint" },
      "The dev server is a clearly-marked mock (no auth/audit) for local testing only. Production validation happens server-side with Ed25519; the client holds only the public key.",
    ),
  );
  view.append(info);
}
