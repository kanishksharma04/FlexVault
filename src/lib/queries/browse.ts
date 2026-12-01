import { db } from "@/lib/db";
import type { Condition, Prisma } from "@prisma/client";
import type { ProductCardData } from "@/components/vault/product-card";
import { dailyCloses } from "@/lib/business/market";
import { CHART_DAYS, CHART_POINT_LIMIT } from "@/lib/queries/market";

export type SortOption = "trending" | "price_asc" | "price_desc" | "newest";

export type BrowseFilters = {
  categorySlug?: string;
  brands?: string[];
  sizes?: string[];
  conditions?: Condition[];
  minPrice?: number;
  maxPrice?: number;
  minTrend?: number;
  sort?: SortOption;
  page?: number;
  pageSize?: number;
  query?: string;
};

/**
 * The ORDER BY for a browse sort. Every sort ends on id, so equal values keep
 * one order and paging never repeats or skips a product. Price sorts use
 * Product.lowestAsk (kept current by refreshLowestAsk), so they order the
 * whole result, not just the page; trending uses baseTrendScore, which the
 * trend job keeps current.
 */
export function browseOrderBy(sort: SortOption | undefined): Prisma.ProductOrderByWithRelationInput[] {
  const primary: Prisma.ProductOrderByWithRelationInput =
    sort === "price_asc"
      ? { lowestAsk: { sort: "asc", nulls: "last" } }
      : sort === "price_desc"
      ? { lowestAsk: { sort: "desc", nulls: "last" } }
      : sort === "newest"
      ? { releaseDate: { sort: "desc", nulls: "last" } }
      : { baseTrendScore: "desc" };
  return [primary, { id: "asc" }];
}

export async function getFilteredProducts(filters: BrowseFilters) {
  const pageSize = filters.pageSize ?? 24;
  const page = Math.max(1, filters.page ?? 1);

  const listingWhere: Prisma.ListingWhereInput = {
    status: "ACTIVE",
    ...(filters.sizes?.length ? { size: { in: filters.sizes } } : {}),
    ...(filters.conditions?.length ? { condition: { in: filters.conditions } } : {}),
    ...(filters.minPrice != null || filters.maxPrice != null
      ? { price: { gte: filters.minPrice ?? undefined, lte: filters.maxPrice ?? undefined } }
      : {}),
  };

  const where: Prisma.ProductWhereInput = {
    archivedAt: null,
    ...(filters.categorySlug ? { category: { slug: filters.categorySlug } } : {}),
    ...(filters.brands?.length ? { brand: { in: filters.brands } } : {}),
    ...(filters.minTrend != null ? { baseTrendScore: { gte: filters.minTrend } } : {}),
    ...(filters.query
      ? {
          OR: [
            { name: { contains: filters.query, mode: "insensitive" } },
            { brand: { contains: filters.query, mode: "insensitive" } },
            { subcategory: { contains: filters.query, mode: "insensitive" } },
          ],
        }
      : {}),
    listings: { some: listingWhere },
  };

  const [total, products] = await Promise.all([
    db.product.count({ where }),
    db.product.findMany({
      where,
      orderBy: browseOrderBy(filters.sort),
      skip: (page - 1) * pageSize,
      take: pageSize,
      include: {
        // The cheapest listing that matches the filters, for the card's price.
        listings: { where: listingWhere, orderBy: { price: "asc" }, take: 1 },
        trendHistory: { orderBy: { calculatedAt: "desc" }, take: 1 },
        _count: { select: { listings: { where: listingWhere } } },
      },
    }),
  ]);

  const cards: ProductCardData[] = products.map((p) => ({
    slug: p.slug,
    name: p.name,
    brand: p.brand,
    images: p.images,
    fromPrice: p.listings[0]?.price ?? null,
    trendScore: p.trendHistory[0]?.score ?? p.baseTrendScore,
    listingCount: p._count.listings,
  }));

  return { products: cards, total, page, pageSize, pageCount: Math.max(1, Math.ceil(total / pageSize)) };
}

export async function getBrowseFacets(categorySlug?: string) {
  const where: Prisma.ProductWhereInput = {
    archivedAt: null,
    ...(categorySlug ? { category: { slug: categorySlug } } : {}),
  };

  const [brandsRaw, sizesRaw] = await Promise.all([
    db.product.findMany({ where, select: { brand: true }, distinct: ["brand"], orderBy: { brand: "asc" } }),
    db.listing.findMany({
      where: { status: "ACTIVE", product: where },
      select: { size: true },
      distinct: ["size"],
    }),
  ]);

  return {
    brands: brandsRaw.map((b) => b.brand),
    sizes: sizesRaw.map((s) => s.size).filter((s): s is string => Boolean(s)).sort(),
  };
}

export async function getProductBySlug(slug: string) {
  const product = await db.product.findUnique({
    where: { slug },
    include: {
      category: true,
      listings: {
        where: { status: "ACTIVE" },
        orderBy: { price: "asc" },
        include: {
          seller: { select: { id: true, name: true, sellerTier: true, image: true } },
          authenticationRecord: true,
          bids: { orderBy: { amount: "desc" }, take: 5, include: { bidder: { select: { name: true } } } },
        },
      },
      trendHistory: { orderBy: { calculatedAt: "asc" }, take: 14 },
      priceHistory: { orderBy: { recordedAt: "desc" }, take: CHART_POINT_LIMIT },
    },
  });
  if (!product) return null;
  // Every sale records a point; the chart shows one closing price per day.
  return { ...product, priceHistory: dailyCloses(product.priceHistory).slice(-CHART_DAYS) };
}

export async function getRelatedProducts(categoryId: string, excludeProductId: string, limit = 4): Promise<ProductCardData[]> {
  const products = await db.product.findMany({
    where: { categoryId, id: { not: excludeProductId }, archivedAt: null },
    take: limit,
    orderBy: { baseTrendScore: "desc" },
    include: {
      listings: { where: { status: "ACTIVE" }, orderBy: { price: "asc" }, take: 1 },
      trendHistory: { orderBy: { calculatedAt: "desc" }, take: 1 },
      _count: { select: { listings: { where: { status: "ACTIVE" } } } },
    },
  });
  return products.map((p) => ({
    slug: p.slug,
    name: p.name,
    brand: p.brand,
    images: p.images,
    fromPrice: p.listings[0]?.price ?? null,
    trendScore: p.trendHistory[0]?.score ?? p.baseTrendScore,
    listingCount: p._count.listings,
  }));
}
