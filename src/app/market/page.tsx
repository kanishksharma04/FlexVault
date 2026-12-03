import { Suspense } from "react";
import { LineChart } from "lucide-react";
import { getCachedMarketGrid, getCachedMarketMovers } from "@/lib/queries/cached";
import { SectionHeading } from "@/components/vault/section-heading";
import { CategoryFilterTabs } from "@/components/trend/category-filter-tabs";
import { MarketMoversFeed } from "@/components/market/market-movers-feed";
import { ProductCard } from "@/components/vault/product-card";
import { FeedGridSkeleton } from "@/components/vault/feed-grid-skeleton";
import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";

export const metadata: Metadata = pageMetadata({
  title: "Market",
  description:
    "Price moves across the vault over the last 7 days: what's rising and falling in sneakers, streetwear and collectibles.",
  path: "/market",
});

type Props = { searchParams: Promise<{ category?: string | string[] }> };

export default function MarketPage({ searchParams }: Props) {
  return (
    <div className="mx-auto max-w-6xl px-4 py-10 sm:px-6">
      <div className="mb-8 flex items-center gap-2">
        <LineChart className="size-6 text-acid" />
        <SectionHeading eyebrow="Live" title="MARKET" description="Real-time price moves across the vault, 7-day window." />
      </div>

      <Suspense fallback={<div className="h-9" />}>
        <CategoryFilterTabs />
      </Suspense>

      {/* The ?category filter is per request; the data behind it is cached. */}
      <Suspense fallback={<FeedGridSkeleton />}>
        <MarketResults searchParams={searchParams} />
      </Suspense>
    </div>
  );
}

async function MarketResults({ searchParams }: Props) {
  const { category } = await searchParams;
  const categorySlug = typeof category === "string" && category ? category : undefined;

  const [movers, grid] = await Promise.all([
    getCachedMarketMovers(20, categorySlug),
    getCachedMarketGrid(12, categorySlug),
  ]);

  return (
    <div className="mt-8 grid gap-8 lg:grid-cols-[1fr_1.4fr]">
      <div>
        <h3 className="mb-3 font-mono text-xs uppercase tracking-widest text-muted-foreground">Top Movers</h3>
        <MarketMoversFeed entries={movers} />
      </div>

      <div>
        <h3 className="mb-3 font-mono text-xs uppercase tracking-widest text-muted-foreground">Biggest Price Swings</h3>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
          {grid.map((p) => (
            <ProductCard key={p.slug} product={p} />
          ))}
        </div>
      </div>
    </div>
  );
}
