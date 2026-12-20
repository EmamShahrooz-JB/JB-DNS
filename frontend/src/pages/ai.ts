// AI panel: honest state, chat that can only suggest.

import { api } from "../api";
import { t } from "../i18n";
import { el, toast } from "../ui";

export async function renderAi(view: HTMLElement): Promise<void> {
  const state = await api<{ state: string; reason?: string; provider?: string; model?: string }>("/ai/state");

  const sc = el("div", { class: "card" });
  sc.append(el("h3", {}, t("ai.state")));
  const ready = state.state === "ready";
  sc.append(
    el("span", { class: `badge ${ready ? "ok" : "warn"}` }, ready ? t("ai.ready") : t("ai.disabled")),
  );
  if (state.reason) sc.append(el("div", { class: "hint" }, state.reason));
  if (state.provider) sc.append(el("div", { class: "hint" }, `${state.provider} · ${state.model ?? ""}`));
  sc.append(el("div", { class: "hint" }, t("ai.notice")));

  const cc = el("div", { class: "card" });
  cc.append(el("h3", {}, t("ai.chat")));
  const log = el("div", { class: "feed" });
  log.style.maxHeight = "360px";
  log.append(el("div", { class: "muted" }, t("ai.placeholder")));
  const input = el("textarea", { rows: "3", placeholder: t("ai.placeholder") }) as HTMLTextAreaElement;
  const send = el("button", { class: "primary" }, t("ai.send"));
  send.style.marginTop = "8px";
  send.disabled = !ready;

  const push = (who: string, text: string) => {
    if (log.querySelector(".muted")) log.replaceChildren();
    const item = el("div", { class: "ev" });
    item.append(el("div", { class: "t" }, who), el("div", {}, text));
    log.append(item);
    log.scrollTop = log.scrollHeight;
  };

  send.addEventListener("click", async () => {
    const msg = input.value.trim();
    if (!msg) return;
    push("you", msg);
    input.value = "";
    send.disabled = true;
    try {
      const res = await aiChat(msg);
      push("ai", res);
    } catch (e: any) {
      push("error", e.message);
      toast(e.message, "err");
    } finally {
      send.disabled = !ready;
    }
  });

  cc.append(log, input, send);
  const grid = el("div", { class: "grid cols-2" });
  grid.append(sc, cc);
  view.append(grid);

  if (!ready) {
    const help = el("div", { class: "card" });
    help.style.marginTop = "14px";
    help.append(el("h3", {}, "Configuration"));
    help.append(
      el(
        "pre",
        { class: "code" },
        "# .env (never commit real values)\nJB_AI_API_KEY=...\n\n# or config.json → ai\n{ \"provider\": \"openai_compatible\", \"base_url\": \"https://.../v1\", \"model\": \"...\", \"data_sharing_consent\": true }",
      ),
    );
    view.append(help);
  }
}

async function aiChat(message: string): Promise<string> {
  const res = await api<any>("/ai/chat", {
    method: "POST",
    body: { question: message, context: "" },
  });
  if (typeof res === "string") return res;
  return res.reply ?? res.content ?? res.message ?? JSON.stringify(res);
}
