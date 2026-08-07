import type { Page } from "@playwright/test";
import { expect } from "@playwright/test";

export async function loginAs(page: Page, email: string, password: string, redirectTo = "/") {
  await page.goto(`/login?callbackUrl=${encodeURIComponent(redirectTo)}`);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Log in" }).click();
  await expect(page).toHaveURL(new RegExp(`${redirectTo.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`));
}
