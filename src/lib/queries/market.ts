import { db } from "@/lib/db";
import { priceMovement } from "@/lib/business/market";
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

const MOVER_WINDOW_DAYS = 8; // 7-day change needs 8 points (day-7 .. day-0)

export async function getPriceHistory(productId: string, days = 30) {
  return db.pricePoint.findMany({
    where: { productId },
    orderBy: { recordedAt: "asc" },
    take: days,
  });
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
      priceHistory: {
        orderBy: { recordedAt: "desc" },
        take: MOVER_WINDOW_DAYS,
      },
    },
    take: limit * 3,
  });

  const entries = products
    .map((p) => {
      const movement = priceMovement([...p.priceHistory].reverse());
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
      priceHistory: { orderBy: { recordedAt: "desc" }, take: MOVER_WINDOW_DAYS },
    },
  });

  const cards = products.map((p) => {
    const movement = priceMovement([...p.priceHistory].reverse());
    return {
      slug: p.slug,
      name: p.name,
      brand: p.brand,
      images: p.images,
      fromPrice: p.listings[0]?.price ?? null,
      trendScore: p.trendHistory[0]?.score ?? p.baseTrendScore,
      listingCount: p.listings.length,
      priceChangePercent: movement?.changePercent ?? null,
    };
  });

  cards.sort((a, b) => Math.abs(b.priceChangePercent ?? 0) - Math.abs(a.priceChangePercent ?? 0));
  return cards.slice(0, limit);
}
