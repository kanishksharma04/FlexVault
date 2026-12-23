import { test, expect } from "@playwright/test";
import { AUCTION_SELLER } from "./fixtures";
import { clickWhenHydrated, SIGN_IN_TIMEOUT } from "./helpers";

// Regression: while logged out, the router caches the server's redirect from
// /dashboard/seller to /login (from a prefetch of the footer link, or from
// following it). Signing in with router.push() then replayed that stale
// redirect and left the seller on the login page. Sign-in now does a full
// page load.
test("signing in reaches the callback page even after it was prefetched logged out", async ({ page }) => {
  await page.goto("/api/auth/csrf");
  await page.goto("/");

  // Logged out, the footer link (a client-side navigation once hydrated)
  // lands on the login page, and the router now holds that redirect for
  // /dashboard/seller.
  await clickWhenHydrated(page.getByRole("contentinfo").getByRole("link", { name: "Seller Dashboard" }));
  await expect(page).toHaveURL(/\/login\?callbackUrl=%2Fdashboard%2Fseller$/, { timeout: SIGN_IN_TIMEOUT });

  await page.getByLabel("Email").fill(AUCTION_SELLER.email);
  await page.getByLabel("Password").fill(AUCTION_SELLER.password);
  await page.getByRole("button", { name: "Log in" }).click();

  await expect(page).toHaveURL(/\/dashboard\/seller$/, { timeout: SIGN_IN_TIMEOUT });
  await expect(page.getByRole("progressbar")).toBeVisible();
});

test("an outside callbackUrl sends you home instead", async ({ page }) => {
  await page.goto("/api/auth/csrf");
  await page.goto("/login?callbackUrl=%2F%2Fevil.example%2Fphish");
  await page.getByLabel("Email").fill(AUCTION_SELLER.email);
  await page.getByLabel("Password").fill(AUCTION_SELLER.password);
  await page.getByRole("button", { name: "Log in" }).click();
  await expect(page).toHaveURL(/^http:\/\/localhost:3100\/$/, { timeout: SIGN_IN_TIMEOUT });
});
