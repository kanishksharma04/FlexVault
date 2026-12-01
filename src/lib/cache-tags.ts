import { revalidateTag, updateTag } from "next/cache";

/**
 * Tags on the "use cache" reads in src/lib/queries/cached.ts. Public pages
 * prerender from those reads, so whatever changes the data behind them has
 * to expire the matching tag or visitors keep seeing the old copy until it
 * ages out (an hour for catalog data, a day for blog posts and drops).
 *
 * - CATALOG_TAG: anything built from products, listings, categories, trend
 *   scores or sales (home, browse, trend, market, search, product pages,
 *   the product cards on drop pages). Every listing, order, auction, trend
 *   and admin product/category change expires it.
 * - productTag(slug): one product page. A bid changes only that page.
 * - HYPE_TICKER_TAG: the site-wide marquee (trend scores, product names).
 * - BLOG_TAG, DROPS_TAG: the editorial and drop pages (and the drop on home).
 */
export const CATALOG_TAG = "catalog";
export const HYPE_TICKER_TAG = "hype-ticker";
export const BLOG_TAG = "blog";
export const DROPS_TAG = "drops";

export function productTag(slug: string): string {
  return `product:${slug}`;
}

/**
 * From a Server Action: expire the tags now, so the page the action
 * refreshes or redirects to (and the next visitor) reads fresh data.
 */
export function expireTags(...tags: string[]): void {
  for (const tag of new Set(tags)) updateTag(tag);
}

/**
 * Outside a Server Action (a Route Handler, or after() during a render),
 * where updateTag isn't allowed. "max" serves the old copy once while it
 * regenerates; { expire: 0 } makes the next request wait for fresh data.
 */
export function revalidateTags(tags: string[], profile: "max" | { expire: number } = "max"): void {
  for (const tag of new Set(tags)) revalidateTag(tag, profile);
}
