import { NextRequest, NextResponse } from "next/server";
import type { OrderStatus } from "@prisma/client";
import { db } from "@/lib/db";
import { suggestPriceRange } from "@/lib/business/pricing";
import { rateLimit } from "@/lib/rate-limit";

/** A sale that was undone isn't a comparable price. */
const EXCLUDED_ORDER_STATUSES: OrderStatus[] = ["CANCELLED", "RETURNED"];

const COMPS = 10;

/**
 * GET ?productId= → { low, mid, high, basis, trendScore }. low, mid and high
 * are integer paise, like every stored price; format them with formatINR.
 */
export async function GET(req: NextRequest) {
  const limited = await rateLimit(req, "pricing-suggestion", 20, "10 s");
  if (limited) return limited;

  const productId = req.nextUrl.searchParams.get("productId");
  if (!productId) return NextResponse.json({ error: "productId required" }, { status: 400 });

  const [product, soldOrders, latestTrend] = await Promise.all([
    db.product.findUnique({ where: { id: productId }, select: { archivedAt: true, baseTrendScore: true } }),
    db.order.findMany({
      where: { listing: { productId }, status: { notIn: EXCLUDED_ORDER_STATUSES } },
      orderBy: { createdAt: "desc" },
      take: COMPS,
      select: { price: true },
    }),
    db.trendScore.findFirst({ where: { productId }, orderBy: { calculatedAt: "desc" } }),
  ]);

  // Archived products can't be listed, so they get no suggestion either.
  if (!product || product.archivedAt) return NextResponse.json({ error: "Product not found" }, { status: 404 });

  const trendScore = latestTrend?.score ?? product.baseTrendScore;
  const soldPrices = soldOrders.map((o) => o.price);

  const fallbackPrices =
    soldPrices.length > 0
      ? soldPrices
      : (
          await db.listing.findMany({
            where: { productId, status: "ACTIVE", archivedAt: null },
            select: { price: true },
            take: COMPS,
          })
        ).map((l) => l.price);

  const suggestion = suggestPriceRange(fallbackPrices, trendScore);
  return NextResponse.json({ ...suggestion, trendScore });
}
