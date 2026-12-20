import { test, expect } from "@playwright/test";
import { login } from "./helpers";

test("theme toggles dark/light", async ({ page }) => {
  await login(page);
  const initial = await page.getAttribute("html", "data-theme");
  // sidebar theme button (first ghost button in sidebar actions)
  await page.locator(".sidebar .actions button").first().click();
  const after = await page.getAttribute("html", "data-theme");
  expect(after).not.toBe(initial);
});

test("language switches to Persian RTL", async ({ page }) => {
  await login(page);
  await page.locator(".sidebar .actions button").nth(1).click(); // فارسی/English
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByText("داشبورد").first()).toBeVisible();
  // switch back to English
  await page.locator(".sidebar .actions button").nth(1).click();
  await expect(page.locator("html")).toHaveAttribute("dir", "ltr");
});
