import { readFileSync, existsSync } from "fs";
import { resolve } from "path";
import type { Page } from "@playwright/test";

export function apiToken(): string {
  // playwright runs with cwd = frontend/
  const p = resolve(process.cwd(), ".e2e-data/api_token");
  if (!existsSync(p)) throw new Error(`token file missing: ${p}`);
  return readFileSync(p, "utf8").trim();
}

/** Skip the gate by injecting the token before app scripts run. */
export async function login(page: Page): Promise<void> {
  const token = apiToken();
  await page.addInitScript((tok) => {
    window.localStorage.setItem("jb_token", tok);
  }, token);
  await page.goto("/");
}
