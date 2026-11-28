/**
 * Shared, hard-coded identifiers for the deterministic fixture data that
 * `e2e/global-setup.ts` seeds before every Playwright run. Specs import
 * these instead of discovering products/listings at runtime, so a test
 * never depends on what the (randomized) demo seed happened to produce.
 */

import { toPaise } from "../src/lib/money";

export const DEMO_PASSWORD = "FlexVault@123";

export const BUYER = { email: "buyer@flexvault.in", password: DEMO_PASSWORD };

// Owns the auction listing below — used to exercise the "can't bid on your
// own listing" rejection with a real logged-in session.
export const AUCTION_SELLER = { email: "seller.bronze@flexvault.in", password: DEMO_PASSWORD };

// Seeded staff accounts, used to check which admin pages each role can open.
export const ADMIN = { email: "admin@flexvault.in", password: DEMO_PASSWORD };
export const AUTHENTICATOR = { email: "authenticator@flexvault.in", password: DEMO_PASSWORD };

export const CHECKOUT_FIXTURE = {
  productSku: "E2E-CHECKOUT-SKU-001",
  productSlug: "e2e-checkout-drip-runner",
  productName: "E2E Checkout Drip Runner",
  brand: "Vault Test Co.",
  // Paise, like the DB. Above INSURANCE_THRESHOLD_INR so the checkout review
  // step's insurance toggle is exercised too.
  price: toPaise(12_999),
  sellerEmail: "seller.silver@flexvault.in",
};

export const AUCTION_FIXTURE = {
  productSku: "E2E-AUCTION-SKU-001",
  productSlug: "e2e-auction-hype-racer",
  productName: "E2E Auction Hype Racer",
  brand: "Vault Test Co.",
  price: toPaise(8_000), // paise; starting top bid = price * 0.8 = ₹6,400
  sellerEmail: AUCTION_SELLER.email,
};
