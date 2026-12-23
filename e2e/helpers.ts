import type { Locator, Page } from "@playwright/test";
import { expect } from "@playwright/test";

export const SIGN_IN_TIMEOUT = 20_000;

export async function loginAs(page: Page, email: string, password: string, redirectTo = "/") {
  // Get the Auth.js CSRF cookie into this browser context before the page
  // loads. Otherwise each of the page's first /api/auth/session calls issues
  // its own CSRF cookie, and on a slow (cold `next dev`) server one can land
  // after signIn() has read its token, so an instant submit fails with
  // MissingCSRF. (A browser navigation, not page.request, so it uses the
  // browser's own connection rather than a pooled API-client socket.)
  await page.goto("/api/auth/csrf");
  await page.goto(`/login?callbackUrl=${encodeURIComponent(redirectTo)}`);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Log in" }).click();
  // Sign-in ends with a full page load of the target, which a busy `next dev`
  // can take longer than the default 5 s to render.
  await expect(page).toHaveURL(new RegExp(`${redirectTo.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`), {
    timeout: SIGN_IN_TIMEOUT,
  });
}

/**
 * Clicks a control once React has hydrated it. Straight after a full page
 * load (which is how sign-in now ends), a button can be visible before React
 * attaches its handlers, and a click then does nothing. React marks each
 * hydrated element with a `__reactProps$…` key, so wait for that first.
 */
export async function clickWhenHydrated(locator: Locator) {
  await expect
    .poll(() => locator.evaluate((el) => Object.keys(el).some((key) => key.startsWith("__reactProps$"))), {
      timeout: SIGN_IN_TIMEOUT,
    })
    .toBe(true);
  await locator.click();
}
