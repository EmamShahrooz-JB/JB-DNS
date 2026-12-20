import { test, expect } from "@playwright/test";
import { apiToken } from "./helpers";

test("health is open, gate appears without token, login works", async ({ page }) => {
  const health = await page.request.get("/api/v1/health");
  expect(health.ok()).toBeTruthy();
  const body = await health.json();
  expect(body.ok).toBe(true);

  // no token → gate
  await page.goto("/");
  await expect(page.getByText("Connect to JB-DNS")).toBeVisible();

  // wrong token → honest error
  await page.locator("input[type=password]").fill("definitely-wrong");
  await page.getByRole("button", { name: "Connect" }).click();
  await expect(page.getByText("Token rejected")).toBeVisible({ timeout: 10_000 });

  // correct token → dashboard
  await page.locator("input[type=password]").fill(apiToken());
  await page.getByRole("button", { name: "Connect" }).click();
  await expect(page.getByText("Resolver engine").first()).toBeVisible({ timeout: 15_000 });
});

test("401 without token on protected API", async ({ page }) => {
  const res = await page.request.get("/api/v1/status");
  expect(res.status()).toBe(401);
});
