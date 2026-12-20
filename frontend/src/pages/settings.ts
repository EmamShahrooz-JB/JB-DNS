// Settings: theme, language, about/status info.

import { api } from "../api";
import { getLang, setLang, t } from "../i18n";
import { el } from "../ui";

export async function renderSettings(view: HTMLElement): Promise<void> {
  let status: any = null;
  try {
    status = await api("/status");
  } catch {
    /* shown below */
  }

  const card = el("div", { class: "card" });
  card.append(el("h3", {}, t("set.title")));

  // theme
  const themeRow = el("div", { class: "row" });
  themeRow.append(el("span", { class: "muted" }, t("set.theme")));
  const group = el("div", { class: "pill-group" });
  for (const th of ["dark", "light"] as const) {
    const b = el(
      "button",
      { class: document.documentElement.dataset.theme === th ? "active" : "" },
      th === "dark" ? t("set.dark") : t("set.light"),
    );
    b.addEventListener("click", () => {
      document.documentElement.dataset.theme = th;
      localStorage.setItem("jb_theme", th);
      view.replaceChildren();
      void renderSettings(view);
    });
    group.append(b);
  }
  themeRow.append(group);
  card.append(themeRow);

  // language
  const langRow = el("div", { class: "row" });
  langRow.style.marginTop = "14px";
  langRow.append(el("span", { class: "muted" }, t("set.language")));
  const langGroup = el("div", { class: "pill-group" });
  for (const l of ["en", "fa"] as const) {
    const b = el("button", { class: getLang() === l ? "active" : "" }, l === "en" ? "English" : "فارسی");
    b.addEventListener("click", () => {
      setLang(l);
      location.reload();
    });
    langGroup.append(b);
  }
  langRow.append(langGroup);
  card.append(langRow);

  if (status) {
    const kv = (k: string, v: string) => {
      const r = el("div", { class: "kv" });
      r.append(el("span", { class: "k" }, k), el("span", { class: "v mono" }, v));
      return r;
    };
    card.append(el("hr", { class: "hr" }));
    card.append(el("h3", {}, t("set.about")));
    card.append(
      kv("version", String(status.version ?? "—")),
      kv(t("set.apiUrl"), `${location.origin}/api/v1`),
      kv(t("set.dataDir"), String(status.data_dir ?? "—")),
      kv("network manager", String(status.network_manager ?? "—")),
      kv("uptime", `${Math.floor((status.uptime_secs ?? 0) / 60)} min`),
      kv("queries", String(status.queries_total ?? 0)),
      kv("license", String(status.license?.state ?? "—")),
      kv("ai", String(status.ai?.state ?? "—")),
    );
  } else {
    card.append(el("div", { class: "badge bad" }, t("common.error")));
  }

  const reload = el("button", { class: "primary" }, t("act.refresh"));
  reload.style.marginTop = "12px";
  reload.addEventListener("click", () => {
    view.replaceChildren();
    void renderSettings(view);
  });
  card.append(reload);
  view.append(card);

  const docs = el("div", { class: "card" });
  docs.style.marginTop = "14px";
  docs.append(el("h3", {}, "Docs"));
  docs.append(
    el("div", { class: "hint" },
      "docs/user-guide.md · docs/api-reference.md · docs/config-reference.md · docs/developer-guide.md · LICENSE_POLICY.md"),
  );
  view.append(docs);
}
