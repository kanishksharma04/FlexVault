import { describe, it, expect, vi, beforeEach } from "vitest";

const { mockDb, calls, queries } = vi.hoisted(() => ({
  mockDb: {
    product: { findMany: vi.fn() },
    category: { findUnique: vi.fn() },
    blogPost: { findMany: vi.fn(), findUnique: vi.fn() },
    drop: { findMany: vi.fn(), findUnique: vi.fn() },
  },
  // What each cached read registered, in call order.
  calls: { tags: [] as string[][], lives: [] as unknown[] },
  queries: {
    getTrendingProducts: vi.fn(async () => []),
    getFilteredProducts: vi.fn(async () => ({ products: [], total: 0, page: 1, pageSize: 24, pageCount: 1 })),
    getProductBySlug: vi.fn(),
  },
}));

vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("next/cache", () => ({
  cacheTag: (...tags: string[]) => calls.tags.push(tags),
  cacheLife: (life: unknown) => calls.lives.push(life),
}));
vi.mock("../catalog", () => ({
  getTrendingProducts: queries.getTrendingProducts,
  getActiveDrop: vi.fn(),
  getCategoryCounts: vi.fn(),
}));
vi.mock("../browse", () => ({
  getFilteredProducts: queries.getFilteredProducts,
  getBrowseFacets: vi.fn(),
  getProductBySlug: queries.getProductBySlug,
  getRelatedProducts: vi.fn(),
}));
vi.mock("../market", () => ({ getMarketGrid: vi.fn(), getMarketMovers: vi.fn() }));

const cached = await import("../cached");

const HOUR = 60 * 60;
const NOW = Date.UTC(2026, 11, 1, 12);

beforeEach(() => {
  vi.clearAllMocks();
  calls.tags.length = 0;
  calls.lives.length = 0;
});

const trendProduct = (id: string, scores: number[]) => ({
  id,
  slug: `${id}-slug`,
  name: `Product ${id}`,
  brand: "Brand",
  images: [`/${id}.jpg`],
  trendHistory: scores.map((score, i) => ({ score, calculatedAt: new Date(Date.UTC(2026, 11, 11, 12 - i)) })),
});

describe("getCachedHypeTicker", () => {
  it("is kept for a minute under the hype-ticker tag", async () => {
    mockDb.product.findMany.mockResolvedValue([]);
    await cached.getCachedHypeTicker(18);
    expect(calls.tags).toEqual([["hype-ticker"]]);
    expect(calls.lives).toEqual(["minutes"]);
  });

  it("keeps only what the marquee shows, biggest movers first", async () => {
    mockDb.product.findMany.mockResolvedValue([
      trendProduct("a", [70, 68]),
      trendProduct("b", [50, 60]),
      trendProduct("c", []),
    ]);

    expect(await cached.getCachedHypeTicker(18)).toEqual([
      { productId: "b", productSlug: "b-slug", productName: "Product b", score: 50, delta: -10 },
      { productId: "a", productSlug: "a-slug", productName: "Product a", score: 70, delta: 2 },
    ]);
  });
});

describe("catalog reads", () => {
  it("are tagged catalog and kept for an hour", async () => {
    await cached.getCachedTrendingProducts(8);
    await cached.getCachedFilteredProducts({ categorySlug: "sneakers", sort: "price_asc", page: 2 });
    mockDb.category.findUnique.mockResolvedValue(null);
    await cached.getCachedCategory("sneakers");

    expect(calls.tags).toEqual([["catalog"], ["catalog"], ["catalog"]]);
    expect(calls.lives).toEqual(["hours", "hours", "hours"]);
    expect(queries.getFilteredProducts).toHaveBeenCalledWith({ categorySlug: "sneakers", sort: "price_asc", page: 2 });
  });
});

describe("getCachedProduct", () => {
  const listing = (listingType: string, auctionEndsAt: Date | null) => ({ listingType, auctionEndsAt });

  it("is tagged with the catalog and the product", async () => {
    queries.getProductBySlug.mockResolvedValue({ listings: [listing("BUY_NOW", null)] });
    await cached.getCachedProduct("air-jordan-1");
    expect(calls.tags).toEqual([["catalog", "product:air-jordan-1"]]);
    expect(calls.lives).toEqual(["hours"]);
  });

  it("is kept only until its next auction ends", async () => {
    vi.spyOn(Date, "now").mockReturnValue(NOW);
    queries.getProductBySlug.mockResolvedValue({ listings: [listing("AUCTION", new Date(NOW + 10 * 60_000))] });
    await cached.getCachedProduct("watch");
    expect(calls.lives).toEqual([{ revalidate: 600, expire: 24 * HOUR }]);
    vi.restoreAllMocks();
  });

  it("caches a missing product too (an action that creates it expires the catalog)", async () => {
    queries.getProductBySlug.mockResolvedValue(null);
    expect(await cached.getCachedProduct("nope")).toBeNull();
    expect(calls.lives).toEqual(["hours"]);
  });
});

describe("productRevalidateSeconds", () => {
  const auction = (minutesFromNow: number) => ({ listingType: "AUCTION", auctionEndsAt: new Date(NOW + minutesFromNow * 60_000) });

  it("is an hour without a running auction", () => {
    expect(cached.productRevalidateSeconds([], NOW)).toBe(HOUR);
    expect(cached.productRevalidateSeconds([{ listingType: "BUY_NOW", auctionEndsAt: null }], NOW)).toBe(HOUR);
    // Already ended: settled on the next view, not a reason to refresh constantly.
    expect(cached.productRevalidateSeconds([auction(-5)], NOW)).toBe(HOUR);
  });

  it("ends at the soonest running auction, but no sooner than a minute", () => {
    expect(cached.productRevalidateSeconds([auction(30), auction(10), auction(90)], NOW)).toBe(600);
    expect(cached.productRevalidateSeconds([auction(0.25)], NOW)).toBe(60);
    expect(cached.productRevalidateSeconds([auction(5 * 60)], NOW)).toBe(HOUR);
  });
});

describe("blog and drop reads", () => {
  it("are tagged blog or drops and kept for a day", async () => {
    mockDb.blogPost.findMany.mockResolvedValue([]);
    mockDb.blogPost.findUnique.mockResolvedValue(null);
    mockDb.drop.findMany.mockResolvedValue([]);
    await cached.getCachedBlogPosts();
    await cached.getCachedBlogPost("hello");
    await cached.getCachedDrops();

    expect(calls.tags).toEqual([["blog"], ["blog"], ["drops"]]);
    expect(calls.lives).toEqual(["days", "days", "days"]);
    expect(mockDb.blogPost.findMany).toHaveBeenCalledWith(expect.objectContaining({ where: { publishedAt: { not: null } } }));
  });

  it("tags a drop page with the catalog too, and turns its products into cards", async () => {
    mockDb.drop.findUnique.mockResolvedValue({
      id: "d1",
      slug: "winter",
      title: "Winter",
      featuredProducts: [
        {
          product: {
            slug: "p1",
            name: "P1",
            brand: "B",
            images: ["/p1.jpg"],
            baseTrendScore: 40,
            listings: [{ price: 12_300 }],
            trendHistory: [],
            _count: { listings: 3 },
          },
        },
      ],
    });

    const drop = await cached.getCachedDrop("winter");

    expect(calls.tags).toEqual([["drops", "catalog"]]);
    expect(calls.lives).toEqual(["hours"]);
    expect(drop).toEqual({
      id: "d1",
      slug: "winter",
      title: "Winter",
      products: [{ slug: "p1", name: "P1", brand: "B", images: ["/p1.jpg"], fromPrice: 12_300, trendScore: 40, listingCount: 3 }],
    });
  });
});
