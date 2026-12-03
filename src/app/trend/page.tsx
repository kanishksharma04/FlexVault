import { Suspense } from "react";
import { Flame } from "lucide-react";
import { getCachedHypeSpikeFeed, getCachedTrendingGrid } from "@/lib/queries/cached";
import { SectionHeading } from "@/components/vault/section-heading";
import { CategoryFilterTabs } from "@/components/trend/category-filter-tabs";
import { HypeSpikeFeed } from "@/components/trend/hype-spike-feed";
import { TrendGaugeCard } from "@/components/trend/trend-gauge-card";
import { FeedGridSkeleton } from "@/components/vault/feed-grid-skeleton";
import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";

export const metadata: Metadata = pageMetadata({
  title: "Hype feed",
  description:
    "Trend spikes across the vault: the sneakers, streetwear and collectibles gaining hype right now.",
  path: "/trend",
});

type Props = { searchParams: Promise<{ category?: string | string[] }> };

export default function TrendPage({ searchParams }: Props) {
  return (
    <div className="mx-auto max-w-6xl px-4 py-10 sm:px-6">
      <div className="mb-8 flex items-center gap-2">
        <Flame className="size-6 text-hype" />
        <SectionHeading eyebrow="Live" title="HYPE FEED" description="Real-time trend spikes across the vault." />
      </div>

      <Suspense fallback={<div className="h-9" />}>
        <CategoryFilterTabs />
      </Suspense>

      {/* The ?category filter is per request; the data behind it is cached. */}
      <Suspense fallback={<FeedGridSkeleton />}>
        <TrendResults searchParams={searchParams} />
      </Suspense>
    </div>
  );
}

async function TrendResults({ searchParams }: Props) {
  const { category } = await searchParams;
  const categorySlug = typeof category === "string" && category ? category : undefined;

  const [spikes, grid] = await Promise.all([
    getCachedHypeSpikeFeed(20, categorySlug),
    getCachedTrendingGrid(12, categorySlug),
  ]);

  return (
    <div className="mt-8 grid gap-8 lg:grid-cols-[1fr_1.4fr]">
      <div>
        <h3 className="mb-3 font-mono text-xs uppercase tracking-widest text-muted-foreground">
          Hype Spike Detected
        </h3>
        <HypeSpikeFeed entries={spikes} />
      </div>

      <div>
        <h3 className="mb-3 font-mono text-xs uppercase tracking-widest text-muted-foreground">Trending Now</h3>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
          {grid.map((p) => (
            <TrendGaugeCard key={p.slug} product={p} />
          ))}
        </div>
      </div>
    </div>
  );
}
