import { test, expect, type Page } from "@playwright/test";
import { clickWhenHydrated, loginAs } from "./helpers";
import { BUYER, AUCTION_SELLER, AUCTION_FIXTURE } from "./fixtures";

async function openBidForm(page: Page) {
  await clickWhenHydrated(page.getByRole("button", { name: "Place Bid" }));
}

async function readTopBid(page: Page): Promise<number> {
  const input = page.getByPlaceholder(/^> ₹/);
  const placeholder = await input.getAttribute("placeholder");
  const match = placeholder?.match(/₹([\d,]+)/);
  if (!match) throw new Error(`Could not parse current top bid from placeholder "${placeholder}"`);
  return Number(match[1].replace(/,/g, ""));
}

// All three tests race for the same seeded auction listing's top-bid state,
// so they must run in this order within a single worker rather than in
// parallel across workers.
test.describe.serial("Bidding", () => {
  test("placing a bid above the current top succeeds", async ({ page }) => {
    await loginAs(page, BUYER.email, BUYER.password, `/product/${AUCTION_FIXTURE.productSlug}`);
    await expect(page.getByRole("heading", { name: AUCTION_FIXTURE.productName, level: 1 })).toBeVisible();

    await openBidForm(page);
    const topBid = await readTopBid(page);

    await page.getByPlaceholder(/^> ₹/).fill(String(topBid + 500));
    await page.getByRole("button", { name: "Confirm Bid" }).click();

    await expect(page.getByText("Bid placed!")).toBeVisible();
  });

  // The amount input's `min` mirrors the server's floor exactly, so a
  // too-low bid can't reach the server through the real form — the
  // interesting case a real DB lets us exercise is two valid bids racing
  // for the same listing at once. The Serializable transaction in
  // src/actions/bids.ts guarantees only one can win.
  test("only one of two simultaneous bids can win", async ({ browser }) => {
    const contextA = await browser.newContext();
    const contextB = await browser.newContext();
    try {
      const pageA = await contextA.newPage();
      const pageB = await contextB.newPage();

      await loginAs(pageA, BUYER.email, BUYER.password, `/product/${AUCTION_FIXTURE.productSlug}`);
      await loginAs(pageB, BUYER.email, BUYER.password, `/product/${AUCTION_FIXTURE.productSlug}`);
      await openBidForm(pageA);
      await openBidForm(pageB);

      // Both bid the same amount, so exactly one can win however the two
      // requests interleave: if they overlap, Postgres aborts one with a
      // serialization failure; if one commits first, the other is no longer
      // higher than the top bid. (Different amounts would let a lower bid
      // commit first and a higher one legitimately beat it — both "winning".)
      const topBid = await readTopBid(pageA);
      const amount = String(topBid + 500);
      await pageA.getByPlaceholder(/^> ₹/).fill(amount);
      await pageB.getByPlaceholder(/^> ₹/).fill(amount);

      await Promise.all([
        pageA.getByRole("button", { name: "Confirm Bid" }).click(),
        pageB.getByRole("button", { name: "Confirm Bid" }).click(),
      ]);

      const lost = /Someone else bid at the same moment|Bid must be higher than/;
      const outcome = new RegExp(`Bid placed!|${lost.source}`);
      await expect(pageA.getByText(outcome)).toBeVisible();
      await expect(pageB.getByText(outcome)).toBeVisible();

      const aWon = await pageA.getByText("Bid placed!").isVisible();
      const bWon = await pageB.getByText("Bid placed!").isVisible();
      expect(aWon).not.toBe(bWon);

      const loserPage = aWon ? pageB : pageA;
      await expect(loserPage.getByText(lost)).toBeVisible();
    } finally {
      await contextA.close();
      await contextB.close();
    }
  });

  test("sellers can't bid on their own listing", async ({ page }) => {
    await loginAs(page, AUCTION_SELLER.email, AUCTION_SELLER.password, `/product/${AUCTION_FIXTURE.productSlug}`);
    await openBidForm(page);
    const topBid = await readTopBid(page);

    await page.getByPlaceholder(/^> ₹/).fill(String(topBid + 500));
    await page.getByRole("button", { name: "Confirm Bid" }).click();

    await expect(page.getByText("You cannot bid on your own listing.")).toBeVisible();
  });
});
