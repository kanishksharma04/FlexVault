import { test, expect, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { loginAs } from "./helpers";
import { ADMIN, AUTHENTICATOR, AUCTION_SELLER, BUYER, CHECKOUT_FIXTURE } from "./fixtures";
import { mockProductImage } from "../src/lib/mock-image";

// Scans the main pages with axe in both themes and fails on any serious or
// critical WCAG 2.1 A/AA violation, so accessibility regressions fail CI.
// Set A11Y_REPORT=1 to print every finding, moderate and minor ones included.

const THEMES = ["light", "dark"] as const;
type Theme = (typeof THEMES)[number];
type Account = { email: string; password: string };

const PAGES: { name: string; path: string; as?: Account; cart?: boolean }[] = [
  { name: "home", path: "/" },
  { name: "browse", path: "/browse/sneakers" },
  { name: "product", path: `/product/${CHECKOUT_FIXTURE.productSlug}` },
  { name: "login", path: "/login" },
  { name: "signup", path: "/signup" },
  { name: "checkout", path: "/checkout", as: BUYER, cart: true },
  { name: "buyer dashboard", path: "/dashboard/buyer", as: BUYER },
  { name: "seller dashboard", path: "/dashboard/seller", as: AUCTION_SELLER },
  { name: "admin dashboard", path: "/dashboard/admin", as: ADMIN },
  { name: "authenticator dashboard", path: "/dashboard/admin", as: AUTHENTICATOR },
];

const BLOCKING = new Set(["serious", "critical"]);

/** Applies the theme before any page script runs, the way the stored preference does. */
async function useTheme(page: Page, theme: Theme, cart: boolean) {
  await page.addInitScript(
    ({ theme, cartItem }) => {
      localStorage.setItem("flexvault-theme", theme);
      if (cartItem) localStorage.setItem("flexvault:cart:v2", JSON.stringify([cartItem]));
    },
    {
      theme,
      cartItem: cart
        ? {
            listingId: "a11y-listing",
            productName: CHECKOUT_FIXTURE.productName,
            brand: CHECKOUT_FIXTURE.brand,
            image: mockProductImage(CHECKOUT_FIXTURE.productSlug, CHECKOUT_FIXTURE.productName),
            price: CHECKOUT_FIXTURE.price,
            condition: "NEW",
            sellerName: "Vault Seller",
          }
        : null,
    }
  );
}

for (const theme of THEMES) {
  test.describe(`accessibility (${theme} theme)`, () => {
    for (const target of PAGES) {
      test(`${target.name} has no serious or critical violations`, async ({ page }) => {
        await page.emulateMedia({ reducedMotion: "reduce" });
        await useTheme(page, theme, Boolean(target.cart));
        if (target.as) await loginAs(page, target.as.email, target.as.password, target.path);
        else await page.goto(target.path);

        // Streamed sections and entry fades settle shortly after load; scan the
        // finished page, not a frame mid-animation.
        await page.waitForLoadState("networkidle");
        await expect(page.locator("main#main-content")).toBeVisible();
        await page.waitForFunction(() =>
          document
            .getAnimations()
            .every((a) => a.playState !== "running" || a.effect?.getComputedTiming().iterations === Infinity)
        );
        expect(await page.evaluate(() => document.documentElement.classList.contains("dark"))).toBe(theme === "dark");

        // WCAG 2.1 A/AA rules, plus axe's heading-order check.
        const results = await new AxeBuilder({ page })
          .options({
            runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] },
            rules: { "heading-order": { enabled: true } },
          })
          .analyze();

        const describe = (v: (typeof results.violations)[number]) =>
          `[${v.impact}] ${v.id}: ${v.help}\n` +
          v.nodes
            .slice(0, 5)
            .map((n) => `    ${n.target.join(" ")}\n      ${n.failureSummary?.split("\n").slice(1).join(" ").slice(0, 300)}`)
            .join("\n");

        if (process.env.A11Y_REPORT && results.violations.length > 0) {
          console.log(`\n${target.name} (${theme}):\n` + results.violations.map(describe).join("\n"));
        }

        const blocking = results.violations.filter((v) => BLOCKING.has(v.impact ?? ""));
        expect(blocking.map(describe), `${target.name} (${theme})`).toEqual([]);
      });
    }
  });
}

// axe can't see focus styles, so tab through the page and check that every
// stop shows an outline or a ring.
test.describe("keyboard focus", () => {
  for (const path of ["/", "/login"]) {
    test(`every tab stop on ${path} has a visible focus indicator`, async ({ page }) => {
      await page.goto(path);
      await page.waitForLoadState("networkidle");
      const missing: string[] = [];
      for (let i = 0; i < 15; i++) {
        await page.keyboard.press("Tab");
        const stop = await page.evaluate(() => {
          const el = document.activeElement as HTMLElement | null;
          if (!el || el === document.body) return null;
          const style = getComputedStyle(el);
          const outline = style.outlineStyle !== "none" && parseFloat(style.outlineWidth) > 0;
          const ring = style.boxShadow !== "none";
          const label = `${el.tagName.toLowerCase()} "${(el.getAttribute("aria-label") ?? el.textContent ?? "").trim().slice(0, 40)}"`;
          return { visible: outline || ring, label };
        });
        if (!stop) break;
        if (!stop.visible) missing.push(stop.label);
      }
      expect(missing).toEqual([]);
    });
  }
});
