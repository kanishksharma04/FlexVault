import { cacheLife, cacheTag } from "next/cache";
import { db } from "@/lib/db";
import { BLOG_TAG, CATALOG_TAG, DROPS_TAG, HYPE_TICKER_TAG, productTag } from "@/lib/cache-tags";
import type { ProductCardData } from "@/components/vault/product-card";
import { getActiveDrop, getCategoryCounts, getTrendingProducts } from "./catalog";
import { getBrowseFacets, getFilteredProducts, getProductBySlug, getRelatedProducts, type BrowseFilters } from "./browse";
import { getHypeSpikeFeed, getHypeTicker, getTrendingGrid, type HypeTickerEntry } from "./trend";
import { getMarketGrid, getMarketMovers } from "./market";

/*
 * The cached reads behind the public pages. Each one is a "use cache" entry
 * keyed by its arguments and tagged (see src/lib/cache-tags.ts), so pages
 * prerender from them and actions that change the data expire them.
 *
 * Lifetimes: catalog data is fresh for an hour (market moves also shift as
 * IST days roll over, without any write), blog posts and drops for a day,
 * and the ticker for a minute. Tag expiry makes writes show at once.
 */

function catalogEntry(...extraTags: string[]) {
  cacheTag(CATALOG_TAG, ...extraTags);
  cacheLife("hours");
}

// ---------- Catalog ----------

export async function getCachedTrendingProducts(limit: number): Promise<ProductCardData[]> {
  "use cache";
  catalogEntry();
  return getTrendingProducts(limit);
}

export async function getCachedCategoryCounts() {
  "use cache";
  catalogEntry();
  return getCategoryCounts();
}

export async function getCachedCategory(slug: string) {
  "use cache";
  catalogEntry();
  return db.category.findUnique({ where: { slug } });
}

export async function getCachedFilteredProducts(filters: BrowseFilters) {
  "use cache";
  catalogEntry();
  return getFilteredProducts(filters);
}

export async function getCachedBrowseFacets(categorySlug?: string) {
  "use cache";
  catalogEntry();
  return getBrowseFacets(categorySlug);
}

export async function getCachedHypeSpikeFeed(limit: number, categorySlug?: string) {
  "use cache";
  catalogEntry();
  return getHypeSpikeFeed(limit, categorySlug);
}

export async function getCachedTrendingGrid(limit: number, categorySlug?: string) {
  "use cache";
  catalogEntry();
  return getTrendingGrid(limit, categorySlug);
}

export async function getCachedMarketMovers(limit: number, categorySlug?: string) {
  "use cache";
  catalogEntry();
  return getMarketMovers(limit, categorySlug);
}

export async function getCachedMarketGrid(limit: number, categorySlug?: string) {
  "use cache";
  catalogEntry();
  return getMarketGrid(limit, categorySlug);
}

export async function getCachedRelatedProducts(categoryId: string, excludeProductId: string, limit: number) {
  "use cache";
  catalogEntry();
  return getRelatedProducts(categoryId, excludeProductId, limit);
}

/** Shortest time a product page is kept before it's checked again. */
const MIN_PRODUCT_REVALIDATE_SECONDS = 60;
/** The "hours" profile's revalidate. */
const PRODUCT_REVALIDATE_SECONDS = 60 * 60;

/**
 * How long a product page may be reused before it's regenerated: an hour,
 * or until its next running auction ends (at least a minute), so an ended
 * auction stops showing as live without waiting for a write.
 */
export function productRevalidateSeconds(
  listings: { listingType: string; auctionEndsAt: Date | null }[],
  now: number
): number {
  let seconds = PRODUCT_REVALIDATE_SECONDS;
  for (const l of listings) {
    if (l.listingType !== "AUCTION" || !l.auctionEndsAt) continue;
    const untilEnd = Math.ceil((l.auctionEndsAt.getTime() - now) / 1000);
    if (untilEnd > 0) seconds = Math.min(seconds, untilEnd);
  }
  return Math.max(MIN_PRODUCT_REVALIDATE_SECONDS, seconds);
}

export async function getCachedProduct(slug: string) {
  "use cache";
  cacheTag(CATALOG_TAG, productTag(slug));
  const product = await getProductBySlug(slug);
  const revalidate = productRevalidateSeconds(product?.listings ?? [], Date.now());
  if (revalidate === PRODUCT_REVALIDATE_SECONDS) cacheLife("hours");
  else cacheLife({ revalidate, expire: 24 * 60 * 60 });
  return product;
}

// ---------- Hype ticker ----------

/** Just what the site-wide marquee shows. */
export type HypeTickerItem = Pick<HypeTickerEntry, "productId" | "productSlug" | "productName" | "score" | "delta">;

/**
 * The marquee in the root layout is on every page and the same for
 * everyone. It's kept for a minute; the trend job and admin edits that
 * change it expire HYPE_TICKER_TAG to show at once.
 */
export async function getCachedHypeTicker(limit: number): Promise<HypeTickerItem[]> {
  "use cache";
  cacheTag(HYPE_TICKER_TAG);
  cacheLife("minutes");
  return (await getHypeTicker(limit)).map(({ productId, productSlug, productName, score, delta }) => ({
    productId,
    productSlug,
    productName,
    score,
    delta,
  }));
}

// ---------- Blog ----------

export async function getCachedBlogPosts() {
  "use cache";
  cacheTag(BLOG_TAG);
  cacheLife("days");
  return db.blogPost.findMany({
    where: { publishedAt: { not: null } },
    orderBy: { publishedAt: "desc" },
    include: { author: { select: { name: true } } },
  });
}

export async function getCachedBlogPost(slug: string) {
  "use cache";
  cacheTag(BLOG_TAG);
  cacheLife("days");
  return db.blogPost.findUnique({ where: { slug }, include: { author: { select: { name: true } } } });
}

// ---------- Drops ----------

export async function getCachedActiveDrop() {
  "use cache";
  cacheTag(DROPS_TAG);
  cacheLife("days");
  return getActiveDrop();
}

export async function getCachedDrops() {
  "use cache";
  cacheTag(DROPS_TAG);
  cacheLife("days");
  return db.drop.findMany({ orderBy: { dropDate: "desc" } });
}

/** A drop with its featured products as cards (so catalog changes expire it too). */
export async function getCachedDrop(slug: string) {
  "use cache";
  cacheTag(DROPS_TAG, CATALOG_TAG);
  cacheLife("hours");
  const drop = await db.drop.findUnique({
    where: { slug },
    include: {
      featuredProducts: {
        include: {
          product: {
            include: {
              listings: { where: { status: "ACTIVE" }, orderBy: { price: "asc" }, take: 1 },
              trendHistory: { orderBy: { calculatedAt: "desc" }, take: 1 },
              _count: { select: { listings: { where: { status: "ACTIVE" } } } },
            },
          },
        },
      },
    },
  });
  if (!drop) return null;

  const { featuredProducts, ...rest } = drop;
  const products: ProductCardData[] = featuredProducts.map((fp) => ({
    slug: fp.product.slug,
    name: fp.product.name,
    brand: fp.product.brand,
    images: fp.product.images,
    fromPrice: fp.product.listings[0]?.price ?? null,
    trendScore: fp.product.trendHistory[0]?.score ?? fp.product.baseTrendScore,
    listingCount: fp.product._count.listings,
  }));
  return { ...rest, products };
}
