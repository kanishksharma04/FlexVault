import { db } from "@/lib/db";
import { dailyCloses, istDayStart, movementOverDays, type PricePointInput } from "@/lib/business/market";
import type { ProductCardData } from "@/components/vault/product-card";

export type MarketMoverEntry = {
  productId: string;
  productSlug: string;
  productName: string;
  brand: string;
  image: string;
  price: number;
  changePercent: number;
  changeAbs: number;
};

/** Market moves are over this many IST calendar days. */
const MOVE_DAYS = 7;
/** Charts show this many days of closing prices. */
export const CHART_DAYS = 30;
/** Recent points to read for a chart: enough for CHART_DAYS of closes on a busy product. */
export const CHART_POINT_LIMIT = 1000;

/** The last `days` daily closing prices (IST), oldest first. */
export async function getPriceHistory(productId: string, days = CHART_DAYS) {
  const points = await db.pricePoint.findMany({
    where: { productId },
    orderBy: { recordedAt: "desc" },
    take: CHART_POINT_LIMIT,
    select: { price: true, recordedAt: true },
  });
  return dailyCloses(points).slice(-days);
}

/**
 * What movementOverDays needs for each product: every point from the last
 * MOVE_DAYS - 1 days and today, plus the last point before them, which is
 * the baseline close however long ago it was.
 */
async function pointsForMoves(productIds: string[], now: Date): Promise<Map<string, PricePointInput[]>> {
  const byProduct = new Map(productIds.map((id) => [id, [] as PricePointInput[]]));
  if (productIds.length === 0) return byProduct;

  const windowStart = istDayStart(now, MOVE_DAYS - 1);
  const baselines = await db.pricePoint.groupBy({
    by: ["productId"],
    where: { productId: { in: productIds }, recordedAt: { lt: windowStart } },
    _max: { recordedAt: true },
  });
  const points = await db.pricePoint.findMany({
    where: {
      OR: [
        { productId: { in: productIds }, recordedAt: { gte: windowStart } },
        ...baselines.flatMap((b) => (b._max.recordedAt ? [{ productId: b.productId, recordedAt: b._max.recordedAt }] : [])),
      ],
    },
    select: { productId: true, price: true, recordedAt: true },
  });
  for (const p of points) byProduct.get(p.productId)?.push({ price: p.price, recordedAt: p.recordedAt });
  return byProduct;
}

export async function getMarketMovers(limit = 20, categorySlug?: string): Promise<MarketMoverEntry[]> {
  const products = await db.product.findMany({
    where: { archivedAt: null, ...(categorySlug ? { category: { slug: categorySlug } } : {}) },
    select: {
      id: true,
      slug: true,
      name: true,
      brand: true,
      images: true,
    },
    take: limit * 3,
  });
  const now = new Date();
  const points = await pointsForMoves(products.map((p) => p.id), now);

  const entries = products
    .map((p) => {
      const movement = movementOverDays(points.get(p.id) ?? [], MOVE_DAYS, now);
      if (!movement) return null;
      return {
        productId: p.id,
        productSlug: p.slug,
        productName: p.name,
        brand: p.brand,
        image: p.images[0],
        price: movement.price,
        changePercent: movement.changePercent,
        changeAbs: movement.changeAbs,
      };
    })
    .filter((e): e is MarketMoverEntry => e !== null)
    .sort((a, b) => Math.abs(b.changePercent) - Math.abs(a.changePercent));

  return entries.slice(0, limit);
}

export async function getMarketGrid(limit = 12, categorySlug?: string): Promise<(ProductCardData & { priceChangePercent: number | null })[]> {
  const products = await db.product.findMany({
    where: { archivedAt: null, ...(categorySlug ? { category: { slug: categorySlug } } : {}) },
    take: limit * 3,
    include: {
      listings: { where: { status: "ACTIVE" }, orderBy: { price: "asc" }, take: 1 },
      trendHistory: { orderBy: { calculatedAt: "desc" }, take: 1 },
      _count: { select: { listings: { where: { status: "ACTIVE" } } } },
    },
  });
  const now = new Date();
  const points = await pointsForMoves(products.map((p) => p.id), now);

  const cards = products.map((p) => {
    const movement = movementOverDays(points.get(p.id) ?? [], MOVE_DAYS, now);
    return {
      slug: p.slug,
      name: p.name,
      brand: p.brand,
      images: p.images,
      fromPrice: p.listings[0]?.price ?? null,
      trendScore: p.trendHistory[0]?.score ?? p.baseTrendScore,
      listingCount: p._count.listings,
      priceChangePercent: movement?.changePercent ?? null,
    };
  });

  cards.sort((a, b) => Math.abs(b.priceChangePercent ?? 0) - Math.abs(a.priceChangePercent ?? 0));
  return cards.slice(0, limit);
}
