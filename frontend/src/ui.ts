// Small DOM/toast/modal helpers.

import { t } from "./i18n";

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string> = {},
  ...children: (Node | string | null | undefined)[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "html") node.innerHTML = v;
    else node.setAttribute(k, v);
  }
  for (const c of children) {
    if (c === null || c === undefined) continue;
    node.append(c instanceof Node ? c : document.createTextNode(c));
  }
  return node;
}

export function clear(node: HTMLElement): void {
  while (node.firstChild) node.removeChild(node.firstChild);
}

export function toast(msg: string, kind: "ok" | "err" | "" = ""): void {
  let host = document.getElementById("toasts");
  if (!host) {
    host = el("div");
    host.id = "toasts";
    document.body.append(host);
  }
  const item = el("div", { class: `toast ${kind}` }, msg);
  host.append(item);
  setTimeout(() => {
    item.style.opacity = "0";
    item.style.transition = "opacity .3s";
    setTimeout(() => item.remove(), 350);
  }, 3200);
}

export function fmt(n: unknown): string {
  if (n === null || n === undefined) return "—";
  if (typeof n === "number") return String(Math.round(n * 100) / 100);
  return String(n);
}

export function timeAgo(iso: string): string {
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return iso;
  const s = Math.max(0, (Date.now() - ts) / 1000);
  if (s < 60) return `${Math.floor(s)}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h`;
  return `${Math.floor(s / 86400)}d`;
}

/** Modal dialog; resolves to null on cancel/backdrop. */
export function modal(
  title: string,
  body: HTMLElement,
  buttons: { label: string; primary?: boolean; danger?: boolean; onClick: () => void | Promise<void> }[],
): void {
  const back = el("div", { class: "modal-back" });
  const box = el("div", { class: "modal" });
  box.append(el("h3", {}, title));
  box.append(body);
  const row = el("div", { class: "row end" });
  row.style.marginTop = "14px";
  const close = () => back.remove();
  for (const b of buttons) {
    const btn = el(
      "button",
      { class: b.primary ? "primary" : b.danger ? "danger" : "" },
      b.label,
    );
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        await b.onClick();
        close();
      } catch (e: any) {
        toast(e?.message ?? String(e), "err");
        btn.disabled = false;
      }
    });
    row.append(btn);
  }
  const cancel = el("button", { class: "ghost" }, t("act.cancel"));
  cancel.addEventListener("click", close);
  row.append(cancel);
  box.append(row);
  back.append(box);
  back.addEventListener("click", (e) => {
    if (e.target === back) close();
  });
  document.body.append(back);
}

export function confirmModal(title: string, message: string, onYes: () => void | Promise<void>): void {
  const body = el("p", {}, message);
  modal(title, body, [{ label: t("act.delete"), danger: true, onClick: onYes }]);
}
