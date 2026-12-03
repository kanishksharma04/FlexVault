import { test, expect, type Page } from "@playwright/test";
import { loginAs } from "./helpers";
import { BUYER, CHECKOUT_FIXTURE } from "./fixtures";

// What search engines and link previews see in each page's <head>.

const meta = (page: Page, selector: string) => page.locator(selector).first().getAttribute("content");
const canonical = (page: Page) => page.locator('link[rel="canonical"]').getAttribute("href");

test("the home page uses the site title and its own canonical URL", async ({ page }) => {
  await page.goto("/");
  await expect(page).toHaveTitle("Flex Vault — Drip. Verified. Delivered.");
  expect(await canonical(page)).toMatch(/^https?:\/\/[^/]+$/);
  // Public pages carry no robots tag at all, so they're indexed.
  await expect(page.locator('meta[name="robots"]')).toHaveCount(0);
});

test("a product page has its own title, description, canonical URL and preview image", async ({ page, request }) => {
  await page.goto(`/product/${CHECKOUT_FIXTURE.productSlug}`);
  await expect(page).toHaveTitle(`${CHECKOUT_FIXTURE.productName} | Flex Vault`);
  expect(await meta(page, 'meta[name="description"]')).toContain(CHECKOUT_FIXTURE.productName);
  expect(await canonical(page)).toMatch(new RegExp(`/product/${CHECKOUT_FIXTURE.productSlug}$`));
  expect(await meta(page, 'meta[property="og:title"]')).toBe(`${CHECKOUT_FIXTURE.productName} | Flex Vault`);

  // Seeded photos are inline placeholders, so the preview is the generated card.
  const image = await meta(page, 'meta[property="og:image"]');
  expect(image).toMatch(new RegExp(`/og/product/${CHECKOUT_FIXTURE.productSlug}$`));
  const card = await request.get(new URL(image!).pathname);
  expect(card.status()).toBe(200);
  expect(card.headers()["content-type"]).toBe("image/png");
});

test("filtered browse pages share the category's canonical URL", async ({ page }) => {
  await page.goto("/browse/sneakers?sort=newest&page=2");
  await expect(page).toHaveTitle(/^Shop Sneakers \| Flex Vault$/);
  expect(await canonical(page)).toMatch(/\/browse\/sneakers$/);
});

test("static pages get the title template", async ({ page }) => {
  await page.goto("/faq");
  await expect(page).toHaveTitle("FAQ | Flex Vault");
  expect(await canonical(page)).toMatch(/\/faq$/);
  // Setting the page's own Open Graph data mustn't lose the site-wide card.
  expect(await meta(page, 'meta[property="og:image"]')).toMatch(/\/opengraph-image$/);
});

test("the sitemap lists products, categories and drops", async ({ request }) => {
  const res = await request.get("/sitemap.xml");
  expect(res.status()).toBe(200);
  const xml = await res.text();
  expect(xml).toContain(`/product/${CHECKOUT_FIXTURE.productSlug}</loc>`);
  expect(xml).toContain("/browse/sneakers</loc>");
  expect(xml).toMatch(/\/drops\/[a-z0-9-]+<\/loc>/);
  expect(xml).not.toContain("/checkout</loc>");
});

test("the preview card endpoint only draws real records", async ({ request }) => {
  expect((await request.get("/og/product/no-such-product")).status()).toBe(404);
  expect((await request.get("/og/user/admin")).status()).toBe(404);
});

test("login, checkout and dashboards are kept out of search results", async ({ page }) => {
  await page.goto("/login");
  await expect(page).toHaveTitle("Log in | Flex Vault");
  expect(await meta(page, 'meta[name="robots"]')).toBe("noindex, nofollow");

  await loginAs(page, BUYER.email, BUYER.password, "/dashboard/buyer/orders");
  await expect(page).toHaveTitle("Orders · My vault | Flex Vault");
  expect(await meta(page, 'meta[name="robots"]')).toBe("noindex, nofollow");

  await page.goto("/checkout");
  await expect(page).toHaveTitle("Checkout | Flex Vault");
  expect(await meta(page, 'meta[name="robots"]')).toBe("noindex, nofollow");
});
