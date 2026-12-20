// Toolkit: list real tools, run them with params, show results.

import { api } from "../api";
import { t } from "../i18n";
import { el } from "../ui";

interface ToolMeta {
  id: string;
  name: string;
  description: string;
  category: string;
  live?: boolean;
  params: { name: string; kind: string; description?: string; required?: boolean }[];
}

export async function renderTools(view: HTMLElement): Promise<void> {
  const data = await api<{ tools: ToolMeta[] }>("/tools");
  const tools = data.tools;

  const tabs = el("div", { class: "tabs" });
  const cats = ["all", ...Array.from(new Set(tools.map((x) => x.category)))];
  const grid = el("div", { class: "grid cols-2" });
  let active = "all";

  const renderGrid = () => {
    grid.replaceChildren();
    for (const tool of tools) {
      if (active !== "all" && tool.category !== active) continue;
      const card = el("div", { class: "card" });
      const head = el("div", { class: "row" });
      head.append(el("strong", {}, tool.name));
      head.append(el("span", { class: "badge info" }, tool.category));
      if (tool.live) head.append(el("span", { class: "badge ok" }, "live"));
      card.append(head);
      card.append(el("div", { class: "hint" }, tool.description));
      card.append(el("div", { class: "hint mono" }, tool.id));

      const paramsBox = el("div", {});
      const inputs = new Map<string, HTMLInputElement>();
      if (tool.params.length === 0) {
        paramsBox.append(el("div", { class: "muted" }, t("tk.noParams")));
      } else {
        for (const p of tool.params) {
          const inp = el("input", {
            placeholder: `${p.name}${p.required ? " *" : ""} — ${p.description ?? p.kind}`,
          }) as HTMLInputElement;
          inp.style.direction = "ltr";
          inp.style.marginTop = "6px";
          inputs.set(p.name, inp);
          paramsBox.append(inp);
        }
      }
      card.append(paramsBox);

      const out = el("pre", { class: "code" });
      out.style.display = "none";
      const run = el("button", { class: "primary" }, t("tk.runTool"));
      run.style.marginTop = "8px";
      run.addEventListener("click", async () => {
        run.disabled = true;
        out.style.display = "block";
        out.textContent = "…";
        const params: Record<string, string> = {};
        for (const [k, inp] of inputs) if (inp.value.trim()) params[k] = inp.value.trim();
        try {
          const res = await api<any>(`/tools/${tool.id}/run`, {
            method: "POST",
            body: { params },
          });
          out.textContent = JSON.stringify(res, null, 2);
        } catch (e: any) {
          out.textContent = `error: ${e.message}`;
        } finally {
          run.disabled = false;
        }
      });
      card.append(run, out);
      grid.append(card);
    }
  };

  for (const c of cats) {
    const b = el("button", { class: c === "all" ? "active" : "" }, c);
    b.addEventListener("click", () => {
      active = c;
      for (const x of tabs.querySelectorAll("button")) x.classList.remove("active");
      b.classList.add("active");
      renderGrid();
    });
    tabs.append(b);
  }
  view.append(tabs, grid);
  renderGrid();
}
