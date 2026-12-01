import path from "node:path";
import dotenv from "dotenv";

// Runs as a plain Node process (not through `next dev`), so it doesn't get
// Next.js's automatic .env.local > .env loading. That's actually what we
// want here: checkout/bid tests create real Orders and Bids, so they must
// run against the disposable local Postgres in `.env` — never the shared
// Neon database in `.env.local` that `next dev` and production use (see
// `scripts/lib/db.ts` for the same convention on the content-seeding scripts).
//
// `new PrismaClient()` below reads `DATABASE_URL` when it's constructed, not
// at import time, so this just needs to run before that constructor call —
// import order doesn't matter here, only statement order within this file.
const envPath = path.resolve(__dirname, "../.env");
dotenv.config({ path: envPath, override: true });

if (!process.env.DATABASE_URL) {
  throw new Error(
    `[e2e/global-setup] DATABASE_URL is not set after loading ${envPath}. ` +
      "Run `npm run db:migrate && npm run db:seed` against a local Postgres first — see README's Getting Started section."
  );
}

import type { FullConfig } from "@playwright/test";
import { PrismaClient, ListingType, ListingStatus, Condition } from "@prisma/client";
import { mockProductImages } from "../src/lib/mock-image";
import { ADMIN, AUTHENTICATOR, AUCTION_FIXTURE, BUYER, CHECKOUT_FIXTURE } from "./fixtures";
import { warmUpDevServer } from "./warm-up";

const db = new PrismaClient();

async function requireUser(email: string) {
  const user = await db.user.findUnique({ where: { email } });
  if (!user) {
    throw new Error(
      `[e2e/global-setup] Expected demo user ${email} to exist. Run \`npm run db:seed\` against the local Postgres in .env first.`
    );
  }
  return user;
}

/** Fixture accounts check out, bid and list, which needs a verified email. */
async function verifyFixtureUsers(emails: string[]) {
  await db.user.updateMany({ where: { email: { in: emails }, emailVerified: null }, data: { emailVerified: new Date() } });
}

async function upsertFixtureProduct(opts: { sku: string; slug: string; name: string; brand: string; categoryId: string }) {
  return db.product.upsert({
    where: { sku: opts.sku },
    update: { slug: opts.slug, name: opts.name, brand: opts.brand, categoryId: opts.categoryId, archivedAt: null },
    create: {
      sku: opts.sku,
      slug: opts.slug,
      name: opts.name,
      brand: opts.brand,
      categoryId: opts.categoryId,
      description: "Seeded once per Playwright run by e2e/global-setup.ts — not real inventory.",
      images: mockProductImages(opts.slug, opts.name, 3),
      baseTrendScore: 50,
    },
  });
}

async function main(config: FullConfig) {
  const category = await db.category.findUnique({ where: { slug: "sneakers" } });
  if (!category) {
    throw new Error("[e2e/global-setup] Expected the 'sneakers' category to exist. Run `npm run db:seed` first.");
  }

  const checkoutSeller = await requireUser(CHECKOUT_FIXTURE.sellerEmail);
  const auctionSeller = await requireUser(AUCTION_FIXTURE.sellerEmail);
  await requireUser(BUYER.email);
  await verifyFixtureUsers([
    BUYER.email,
    ADMIN.email,
    AUTHENTICATOR.email,
    CHECKOUT_FIXTURE.sellerEmail,
    AUCTION_FIXTURE.sellerEmail,
  ]);

  // ── Fixed-price listing for the checkout flow ────────────────────────
  const checkoutProduct = await upsertFixtureProduct({
    sku: CHECKOUT_FIXTURE.productSku,
    slug: CHECKOUT_FIXTURE.productSlug,
    name: CHECKOUT_FIXTURE.productName,
    brand: CHECKOUT_FIXTURE.brand,
    categoryId: category.id,
  });

  const existingCheckoutListing = await db.listing.findFirst({
    where: { productId: checkoutProduct.id, listingType: ListingType.FIXED },
  });

  if (existingCheckoutListing) {
    // A previous run may have sold this listing's only unit via a completed
    // checkout — free up whatever order(s) claimed it and restock it so the
    // listing is ACTIVE with one unit again.
    await db.order.deleteMany({ where: { listingId: existingCheckoutListing.id } });
    await db.listing.update({
      where: { id: existingCheckoutListing.id },
      data: { status: ListingStatus.ACTIVE, quantity: 1, price: CHECKOUT_FIXTURE.price, sellerId: checkoutSeller.id },
    });
  } else {
    await db.listing.create({
      data: {
        productId: checkoutProduct.id,
        sellerId: checkoutSeller.id,
        price: CHECKOUT_FIXTURE.price,
        quantity: 1,
        condition: Condition.NEW,
        listingType: ListingType.FIXED,
        status: ListingStatus.ACTIVE,
      },
    });
  }

  // ── Auction listing for the bidding flow ─────────────────────────────
  const auctionProduct = await upsertFixtureProduct({
    sku: AUCTION_FIXTURE.productSku,
    slug: AUCTION_FIXTURE.productSlug,
    name: AUCTION_FIXTURE.productName,
    brand: AUCTION_FIXTURE.brand,
    categoryId: category.id,
  });

  const existingAuctionListing = await db.listing.findFirst({
    where: { productId: auctionProduct.id, listingType: ListingType.AUCTION },
  });

  const auctionEndsAt = new Date(Date.now() + 3 * 86_400_000);

  if (existingAuctionListing) {
    // Clear bids from a previous run so every run starts at the same
    // "no bids yet, top = price * 0.8" state.
    await db.bid.deleteMany({ where: { listingId: existingAuctionListing.id } });
    await db.listing.update({
      where: { id: existingAuctionListing.id },
      data: {
        status: ListingStatus.ACTIVE,
        price: AUCTION_FIXTURE.price,
        sellerId: auctionSeller.id,
        auctionEndsAt,
      },
    });
  } else {
    await db.listing.create({
      data: {
        productId: auctionProduct.id,
        sellerId: auctionSeller.id,
        price: AUCTION_FIXTURE.price,
        condition: Condition.NEW,
        listingType: ListingType.AUCTION,
        status: ListingStatus.ACTIVE,
        auctionEndsAt,
      },
    });
  }

  // Keep Product.lowestAsk (browse's price sort) in step with the fixture
  // listings written above, as refreshLowestAsk does in the app.
  await db.$executeRaw`
    UPDATE "Product" p SET "lowestAsk" = (
      SELECT MIN(l."price") FROM "Listing" l WHERE l."productId" = p."id" AND l."status" = 'ACTIVE'
    )
    WHERE p."id" IN (${checkoutProduct.id}, ${auctionProduct.id})`;

  await db.$disconnect();

  // Locally the tests run against `next dev` (CI runs a production build, see
  // playwright.config.ts), so compile the pages up front instead of mid-test.
  if (!process.env.CI) {
    const baseURL = config.projects[0]?.use.baseURL;
    if (!baseURL) throw new Error("[e2e/global-setup] No baseURL in playwright.config.ts.");
    await warmUpDevServer(baseURL);
  }
}

export default main;
