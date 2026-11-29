import { test, expect } from "@playwright/test";
import { loginAs } from "./helpers";
import { ADMIN, AUTHENTICATOR } from "./fixtures";

const ADMIN_ONLY_LINKS = ["Products", "Listings", "Categories", "Users", "Orders", "Payouts", "Drops", "Trend Weights", "Editorial"];

test.describe("Admin area access", () => {
  test("an authenticator sees only the overview and the auth queue", async ({ page }) => {
    await loginAs(page, AUTHENTICATOR.email, AUTHENTICATOR.password, "/dashboard/admin");

    const nav = page.locator("aside");
    await expect(nav.getByRole("link", { name: "Overview" })).toBeVisible();
    await expect(nav.getByRole("link", { name: "Auth Queue" })).toBeVisible();
    for (const name of ADMIN_ONLY_LINKS) {
      await expect(nav.getByRole("link", { name, exact: true })).toHaveCount(0);
    }

    await nav.getByRole("link", { name: "Auth Queue" }).click();
    await expect(page).toHaveURL(/\/dashboard\/admin\/authentication$/);

    // Typing an admin-only URL bounces back to the home page.
    await page.goto("/dashboard/admin/users");
    await expect(page).toHaveURL(/\/$/);
  });

  test("an admin sees every admin section", async ({ page }) => {
    await loginAs(page, ADMIN.email, ADMIN.password, "/dashboard/admin");

    const nav = page.locator("aside");
    for (const name of ["Overview", "Auth Queue", ...ADMIN_ONLY_LINKS]) {
      await expect(nav.getByRole("link", { name, exact: true })).toBeVisible();
    }

    await page.goto("/dashboard/admin/users");
    await expect(page).toHaveURL(/\/dashboard\/admin\/users$/);
  });
});
