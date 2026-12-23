import { test, expect } from "@playwright/test";
import { clickWhenHydrated, loginAs } from "./helpers";
import { BUYER, CHECKOUT_FIXTURE } from "./fixtures";
import { insuranceFee as insuranceFeeFor } from "../src/lib/business/fees";
import { formatINR } from "../src/lib/money";

const SHIPPING = {
  fullName: "Aditya Sharma",
  line1: "221B Residency Road",
  city: "Bengaluru",
  state: "Karnataka",
  pincode: "560001",
  phone: "9876543210",
};

async function fillShipping(page: import("@playwright/test").Page) {
  await page.getByLabel("Full name").fill(SHIPPING.fullName);
  await page.getByLabel("Address line 1").fill(SHIPPING.line1);
  await page.getByLabel("City").fill(SHIPPING.city);
  await page.getByLabel("State").fill(SHIPPING.state);
  await page.getByLabel("Pincode").fill(SHIPPING.pincode);
  await page.getByLabel("Phone").fill(SHIPPING.phone);
}

// Both tests share the one seeded checkout listing, and a completed purchase
// flips it SOLD — so they must run in this order within a single worker.
test.describe.serial("Checkout", () => {
  test("blocks continuing past shipping when required fields are missing", async ({ page }) => {
    await loginAs(page, BUYER.email, BUYER.password, `/product/${CHECKOUT_FIXTURE.productSlug}`);
    await clickWhenHydrated(page.getByRole("button", { name: "Cop It", exact: true }));

    await page.goto("/checkout");
    await clickWhenHydrated(page.getByRole("button", { name: "Continue to Payment" }));

    await expect(page.getByText("Fill in all required shipping fields.")).toBeVisible();
    // Still on the shipping step — didn't advance.
    await expect(page.getByLabel("Full name")).toBeVisible();
  });

  test("completes a purchase end to end and shows it in order history", async ({ page }) => {
    await loginAs(page, BUYER.email, BUYER.password, `/product/${CHECKOUT_FIXTURE.productSlug}`);
    await expect(page.getByRole("heading", { name: CHECKOUT_FIXTURE.productName, level: 1 })).toBeVisible();

    // Adding an item opens the cart drawer automatically.
    await clickWhenHydrated(page.getByRole("button", { name: "Cop It", exact: true }));
    await page.getByRole("link", { name: "Checkout" }).click();
    await expect(page).toHaveURL(/\/checkout$/);

    await fillShipping(page);
    await page.getByRole("button", { name: "Continue to Payment" }).click();

    await page.getByRole("button", { name: "Review Order" }).click();

    const insuranceFee = insuranceFeeFor(CHECKOUT_FIXTURE.price);
    const total = CHECKOUT_FIXTURE.price + insuranceFee;
    await expect(page.getByRole("button", { name: `Place Order — ${formatINR(total)}` })).toBeVisible();

    await page.getByRole("button", { name: /Place Order/ }).click();

    await expect(page.getByRole("heading", { name: "ORDER LOCKED IN" })).toBeVisible();

    // Prices/commission are recalculated server-side from the order that was
    // actually written — confirm it landed correctly in the buyer's history.
    await page.getByRole("link", { name: "Track Orders" }).click();
    await expect(page).toHaveURL(/\/dashboard\/buyer\/orders$/);
    // exact: the "… added to your vault cart." toast can still be on screen.
    // visible: Next.js keeps the pages visited before mounted but hidden (for
    // back/forward), so the product page's heading is still in the DOM.
    await expect(page.getByText(CHECKOUT_FIXTURE.productName, { exact: true }).filter({ visible: true })).toBeVisible();
    await expect(page.getByText(formatINR(CHECKOUT_FIXTURE.price)).filter({ visible: true }).first()).toBeVisible();
  });
});
