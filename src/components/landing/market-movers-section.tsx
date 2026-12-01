import Link from "next/link";
import { getCachedMarketMovers } from "@/lib/queries/cached";
import { MarketMoversFeed } from "@/components/market/market-movers-feed";
import { SectionHeading } from "@/components/vault/section-heading";
import { Button } from "@/components/ui/button";

export async function MarketMoversSection() {
  const movers = await getCachedMarketMovers(60);
  if (movers.length === 0) return null;

  const gainers = [...movers].filter((m) => m.changePercent >= 0).sort((a, b) => b.changePercent - a.changePercent).slice(0, 5);
  const losers = [...movers].filter((m) => m.changePercent < 0).sort((a, b) => a.changePercent - b.changePercent).slice(0, 5);

  return (
    <section className="mx-auto max-w-7xl px-4 py-16 sm:px-6">
      <div className="flex items-end justify-between">
        <SectionHeading eyebrow="Market" title="TOP MOVERS" description="7-day price moves across the vault." />
        <Button asChild variant="link" className="hidden sm:inline-flex">
          <Link href="/market">Open market →</Link>
        </Button>
      </div>
      <div className="mt-8 grid gap-8 lg:grid-cols-2">
        <div>
          <h3 className="mb-3 font-mono text-xs uppercase tracking-widest text-muted-foreground">Top Gainers</h3>
          <MarketMoversFeed entries={gainers} />
        </div>
        <div>
          <h3 className="mb-3 font-mono text-xs uppercase tracking-widest text-muted-foreground">Top Losers</h3>
          <MarketMoversFeed entries={losers} />
        </div>
      </div>
    </section>
  );
}
