import { db } from "@/lib/db";
import { DEFAULT_TREND_WEIGHTS } from "./constants";
import {
  TREND_WINDOW_DAYS,
  calcTrendScore,
  deriveTrendInputs,
  mentionsOf,
  recomputedReasonSummary,
  type TrendActivity,
} from "./trend";

const DAY_MS = 86_400_000;

export type TrendRecomputeSummary = {
  /** Products scored (every non-archived product). */
  products: number;
  computedAt: string;
};

const emptyActivity = (): TrendActivity => ({
  watchAdds: { current: 0, previous: 0 },
  bids: { current: 0, previous: 0 },
  orders: { current: 0, previous: 0 },
  disputes: 0,
});

/**
 * Score every non-archived product from marketplace activity: the last
 * TREND_WINDOW_DAYS against the window before it (see the scaling functions
 * in trend.ts). Writes one TrendScore row per product and copies the score
 * to Product.baseTrendScore, which browse sorting and filtering read.
 *
 * Run daily by /api/cron/recompute-trends and on demand from the admin trends
 * page. Running it twice just adds another row per product.
 */
export async function recomputeTrendScores(now: Date = new Date()): Promise<TrendRecomputeSummary> {
  const currentStart = new Date(now.getTime() - TREND_WINDOW_DAYS * DAY_MS);
  const previousStart = new Date(now.getTime() - 2 * TREND_WINDOW_DAYS * DAY_MS);
  const bothWindows = { gt: previousStart, lte: now };
  const viaListing = { listing: { select: { productId: true } } } as const;

  const [products, config, watchAdds, bids, orders, disputes] = await Promise.all([
    db.product.findMany({
      where: { archivedAt: null },
      select: {
        id: true,
        trendHistory: {
          orderBy: { calculatedAt: "desc" },
          take: 1,
          select: { sentimentScore: true, calculatedAt: true },
        },
      },
    }),
    db.trendWeightConfig.findFirst(),
    // A watchlist entry points at a product, or at one listing of it.
    db.watchlistItem.findMany({
      where: { createdAt: bothWindows },
      select: { createdAt: true, productId: true, ...viaListing },
    }),
    db.bid.findMany({ where: { createdAt: bothWindows }, select: { createdAt: true, ...viaListing } }),
    // A cancelled order never went through, so it isn't engagement.
    db.order.findMany({
      where: { createdAt: bothWindows, status: { not: "CANCELLED" } },
      select: { createdAt: true, ...viaListing },
    }),
    // Disputes are Review rows, raised in the current window.
    db.review.findMany({
      where: { createdAt: { gt: currentStart, lte: now } },
      select: { createdAt: true, order: { select: viaListing } },
    }),
  ]);

  const activity = new Map<string, TrendActivity>(products.map((p) => [p.id, emptyActivity()]));
  const tally = (
    productId: string | null | undefined,
    createdAt: Date,
    pick: (a: TrendActivity) => { current: number; previous: number }
  ) => {
    const entry = productId ? activity.get(productId) : undefined;
    if (!entry) return; // archived product
    pick(entry)[createdAt > currentStart ? "current" : "previous"] += 1;
  };

  for (const w of watchAdds) tally(w.productId ?? w.listing?.productId, w.createdAt, (a) => a.watchAdds);
  for (const b of bids) tally(b.listing.productId, b.createdAt, (a) => a.bids);
  for (const o of orders) tally(o.listing.productId, o.createdAt, (a) => a.orders);
  // Sentiment carries over from the previous score, so only disputes raised
  // since then count against it; otherwise every daily run in the window
  // would charge the same dispute again.
  const lastScoredAt = new Map(products.map((p) => [p.id, p.trendHistory[0]?.calculatedAt]));
  for (const d of disputes) {
    const productId = d.order.listing.productId;
    const entry = activity.get(productId);
    const since = lastScoredAt.get(productId);
    if (entry && (!since || d.createdAt > since)) entry.disputes += 1;
  }

  const weights = config ?? DEFAULT_TREND_WEIGHTS;
  const busiestMentions = Math.max(0, ...[...activity.values()].map(mentionsOf));

  const rows = products.map((p) => {
    const counts = activity.get(p.id)!;
    const inputs = deriveTrendInputs(counts, p.trendHistory[0]?.sentimentScore, busiestMentions);
    return {
      productId: p.id,
      score: calcTrendScore(inputs, weights),
      ...inputs,
      reasonSummary: recomputedReasonSummary(inputs, counts.disputes),
      calculatedAt: now,
    };
  });

  if (rows.length > 0) {
    await db.$transaction([
      db.trendScore.createMany({ data: rows }),
      ...rows.map((r) => db.product.update({ where: { id: r.productId }, data: { baseTrendScore: r.score } })),
    ]);
  }

  return { products: rows.length, computedAt: now.toISOString() };
}
