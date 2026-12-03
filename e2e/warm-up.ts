import { chromium } from "@playwright/test";
import { ADMIN, AUCTION_FIXTURE, CHECKOUT_FIXTURE } from "./fixtures";

/**
 * Every route the specs open. Keep this in sync when a spec starts visiting
 * a new page, or that page's first test pays the compile time again.
 */
export const WARM_UP_ROUTES = [
  "/",
  "/browse/sneakers",
  "/login",
  "/signup",
  "/faq",
  `/og/product/${CHECKOUT_FIXTURE.productSlug}`,
  `/product/${CHECKOUT_FIXTURE.productSlug}`,
  `/product/${AUCTION_FIXTURE.productSlug}`,
  "/checkout",
  "/dashboard/buyer",
  "/dashboard/buyer/orders",
  "/dashboard/seller",
  "/dashboard/admin",
  "/dashboard/admin/authentication",
  "/dashboard/admin/users",
];

// Generous on purpose: this is the step that absorbs cold compiles.
const COMPILE_TIMEOUT = 120_000;

/**
 * `next dev` compiles each route the first time it's requested. Without this,
 * that happens inside the tests: several workers sign in at once, each waits
 * on the same cold compiler, and a step can blow its 5-second expect timeout
 * on a slow or freshly cleaned (`rm -rf .next`) checkout.
 *
 * Loading each route once in a real browser compiles its server code and the
 * client chunks it loads, before any test's clock starts. It only reads: it
 * signs in as the admin (who can open every route above) and visits pages.
 */
export async function warmUpDevServer(baseURL: string) {
  const started = Date.now();
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage({ baseURL });
    page.setDefaultTimeout(COMPILE_TIMEOUT);

    // Also compiles the login page and the Auth.js routes every spec uses.
    await page.goto("/api/auth/csrf");
    await page.goto("/login?callbackUrl=%2F");
    await page.getByLabel("Email").fill(ADMIN.email);
    await page.getByLabel("Password").fill(ADMIN.password);
    await page.getByRole("button", { name: "Log in" }).click();
    await page.waitForURL((url) => url.pathname === "/");

    for (const route of WARM_UP_ROUTES) {
      const response = await page.goto(route, { waitUntil: "load" });
      if (!response?.ok()) {
        throw new Error(`[e2e/warm-up] ${route} returned ${response?.status() ?? "no response"}`);
      }
    }
  } finally {
    await browser.close();
  }
  console.log(`[e2e/warm-up] compiled ${WARM_UP_ROUTES.length} routes in ${((Date.now() - started) / 1000).toFixed(1)}s`);
}
