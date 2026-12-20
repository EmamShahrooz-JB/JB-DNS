import { test, expect } from "@playwright/test";
import { login } from "./helpers";

test("query inspector returns a real answer", async ({ page }) => {
  await login(page);
  await page.goto("/#/query");
  await page.getByPlaceholder("example.com").fill("example.com");
  await page.getByRole("button", { name: "Raw client" }).click();
  await expect(page.getByText("rcode: NOERROR")).toBeVisible({ timeout: 30_000 });
});

test("toolkit dns_lookup runs and returns records", async ({ page }) => {
  await login(page);
  await page.goto("/#/tools");
  await page.getByText("DNS Lookup").first().click();
  const card = page.locator(".card", { hasText: "DNS Lookup" }).first();
  await card.locator("input").first().fill("example.com");
  await card.getByRole("button", { name: "Run tool" }).click();
  await expect(card.locator("pre.code")).toContainText("NOERROR", { timeout: 30_000 });
});

test("shield domain test returns a real decision", async ({ page }) => {
  await login(page);
  await page.goto("/#/shield");
  await page.getByText("Test a domain").first().waitFor();
  const input = page.locator(".card", { hasText: "Test a domain" }).locator("input").first();
  await input.fill("example.com");
  await page.locator(".card", { hasText: "Test a domain" }).getByRole("button", { name: "Test" }).click();
  await expect(page.getByText(/allowed|blocked/).first()).toBeVisible({ timeout: 15_000 });
});

test("automation permission flow is honest", async ({ page }) => {
  await login(page);
  await page.goto("/#/automation");
  await expect(page.getByText("Permissions").first()).toBeVisible();
  await expect(page.getByText("Rules").first()).toBeVisible();
  // all permission toggles present and unchecked by default (fresh data dir)
  const toggles = page.locator(".card", { hasText: "Permissions" }).locator("input[type=checkbox]");
  await expect(toggles.first()).not.toBeChecked();
});
