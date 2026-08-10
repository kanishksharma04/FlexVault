import { LineChart } from "lucide-react";
import { getMarketMovers, getMarketGrid } from "@/lib/queries/market";
import { SectionHeading } from "@/components/vault/section-heading";
import { CategoryFilterTabs } from "@/components/trend/category-filter-tabs";
import { MarketMoversFeed } from "@/components/market/market-movers-feed";
import { ProductCard } from "@/components/vault/product-card";

export const dynamic = "force-dynamic";

type Props = { searchParams: Promise<{ category?: string }> };

export default async function MarketPage({ searchParams }: Props) {
  const { category } = await searchParams;

  const [movers, grid] = await Promise.all([getMarketMovers(20, category), getMarketGrid(12, category)]);

  return (
    <div className="mx-auto max-w-6xl px-4 py-10 sm:px-6">
      <div className="mb-8 flex items-center gap-2">
        <LineChart className="size-6 text-acid" />
        <SectionHeading eyebrow="Live" title="MARKET" description="Real-time price moves across the vault, 7-day window." />
      </div>

      <CategoryFilterTabs />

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
    </div>
  );
}
