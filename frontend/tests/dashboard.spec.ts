import { test, expect } from "@playwright/test";
import { login } from "./helpers";

test("dashboard shows real subsystem metrics", async ({ page }) => {
  await login(page);
  await expect(page.getByText("Resolver engine").first()).toBeVisible();
  await expect(page.getByText("Local cache").first()).toBeVisible();
  await expect(page.getByText("JB Shield").first()).toBeVisible();
  await expect(page.getByText("System DNS").first()).toBeVisible();
  // license honesty: dev mode badge visible somewhere on dashboard card
  await expect(page.getByText("dev mode").first()).toBeVisible();
});

test("resolvers page lists verified directory with mode switch", async ({ page }) => {
  await login(page);
  await page.goto("/#/resolvers");
  await expect(page.getByText("Cloudflare").first()).toBeVisible();
  await expect(page.getByText("AdGuard DNS").first()).toBeVisible();
  // switch mode to racing and back — pill shows active state after API confirms
  await page.getByRole("button", { name: "Racing", exact: true }).click();
  await expect(page.locator(".pill-group button", { hasText: "Racing" })).toHaveClass(/active/, { timeout: 10_000 });
  await page.getByRole("button", { name: "Adaptive", exact: true }).click();
  await expect(page.locator(".pill-group button", { hasText: "Adaptive" })).toHaveClass(/active/, { timeout: 10_000 });
});
