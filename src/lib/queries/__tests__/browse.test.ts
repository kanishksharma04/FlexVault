import { describe, it, expect, vi, beforeEach } from "vitest";
import { browseOrderBy, getBrowseFacets, getFilteredProducts, getProductBySlug, getRelatedProducts } from "../browse";
import { productSearchWhere } from "../product-search";
import { CHART_DAYS, CHART_POINT_LIMIT } from "../market";

const { mockDb } = vi.hoisted(() => ({
  mockDb: { product: { count: vi.fn(), findMany: vi.fn(), findUnique: vi.fn() }, listing: { findMany: vi.fn() } },
}));
vi.mock("@/lib/db", () => ({ db: mockDb }));

const row = (slug: string, cheapest: number | null, matching: number) => ({
  slug,
  name: slug,
  brand: "Brand",
  images: [],
  baseTrendScore: 50,
  listings: cheapest == null ? [] : [{ price: cheapest }],
  trendHistory: [{ score: 61 }],
  _count: { listings: matching },
});

beforeEach(() => {
  vi.clearAllMocks();
  mockDb.product.count.mockResolvedValue(60);
  mockDb.product.findMany.mockResolvedValue([]);
});

describe("browseOrderBy", () => {
  it("sorts prices by the stored lowest ask, products with none last", () => {
    expect(browseOrderBy("price_asc")).toEqual([{ lowestAsk: { sort: "asc", nulls: "last" } }, { id: "asc" }]);
    expect(browseOrderBy("price_desc")).toEqual([{ lowestAsk: { sort: "desc", nulls: "last" } }, { id: "asc" }]);
  });

  it("sorts trending (the default) by baseTrendScore and newest by release date", () => {
    expect(browseOrderBy("trending")).toEqual([{ baseTrendScore: "desc" }, { id: "asc" }]);
    expect(browseOrderBy(undefined)).toEqual(browseOrderBy("trending"));
    expect(browseOrderBy("newest")).toEqual([{ releaseDate: { sort: "desc", nulls: "last" } }, { id: "asc" }]);
  });

  it("always ends on id, so paging is stable", () => {
    for (const sort of ["price_asc", "price_desc", "trending", "newest"] as const) {
      expect(browseOrderBy(sort).at(-1)).toEqual({ id: "asc" });
    }
  });
});

describe("getFilteredProducts", () => {
  it("orders the whole result in the query and pages it there", async () => {
    await getFilteredProducts({ sort: "price_asc", page: 3, pageSize: 24 });

    expect(mockDb.product.findMany).toHaveBeenCalledWith(
      expect.objectContaining({ orderBy: browseOrderBy("price_asc"), skip: 48, take: 24 })
    );
  });

  it("counts the listings that match the same filters, not just the cheapest one", async () => {
    await getFilteredProducts({ sizes: ["UK9"], conditions: ["NEW"], minPrice: 100_000, maxPrice: 900_000 });

    const listingWhere = {
      status: "ACTIVE",
      size: { in: ["UK9"] },
      condition: { in: ["NEW"] },
      price: { gte: 100_000, lte: 900_000 },
    };
    const args = mockDb.product.findMany.mock.calls[0][0];
    expect(args.where.listings).toEqual({ some: listingWhere });
    expect(args.include.listings).toEqual({ where: listingWhere, orderBy: { price: "asc" }, take: 1 });
    expect(args.include._count).toEqual({ select: { listings: { where: listingWhere } } });
  });

  it("returns cards in the database's order with real listing counts", async () => {
    mockDb.product.findMany.mockResolvedValue([row("b", 200_000, 3), row("a", 900_000, 1), row("c", null, 0)]);

    const result = await getFilteredProducts({ sort: "price_desc" });

    expect(result.products.map((p) => [p.slug, p.fromPrice, p.listingCount])).toEqual([
      ["b", 200_000, 3],
      ["a", 900_000, 1],
      ["c", null, 0],
    ]);
    expect(result).toMatchObject({ total: 60, page: 1, pageSize: 24, pageCount: 3 });
  });
});

describe("getFilteredProducts: product filters", () => {
  it("combines category, brands, trend floor and search, always on live products with a matching listing", async () => {
    await getFilteredProducts({ categorySlug: "watches", brands: ["Rolex", "Tudor"], minTrend: 60, query: "black bay" });
    const where = mockDb.product.count.mock.calls[0][0].where;
    expect(where).toEqual({
      archivedAt: null,
      category: { slug: "watches" },
      brand: { in: ["Rolex", "Tudor"] },
      baseTrendScore: { gte: 60 },
      ...productSearchWhere("black bay"),
      listings: { some: { status: "ACTIVE" } },
    });
    // count and page use the same filter, so totals match the cards.
    expect(mockDb.product.findMany.mock.calls[0][0].where).toEqual(where);
  });

  it("leaves out empty filters, and treats one price bound as open-ended", async () => {
    await getFilteredProducts({ brands: [], sizes: [], conditions: [], minPrice: 50_000 });
    const where = mockDb.product.count.mock.calls[0][0].where;
    expect(where).toEqual({ archivedAt: null, listings: { some: { status: "ACTIVE", price: { gte: 50_000, lte: undefined } } } });
  });

  it("clamps page to 1 and still reports at least one page when nothing matches", async () => {
    mockDb.product.count.mockResolvedValue(0);
    const result = await getFilteredProducts({ page: -4 });
    expect(mockDb.product.findMany.mock.calls[0][0].skip).toBe(0);
    expect(result).toMatchObject({ total: 0, page: 1, pageCount: 1, products: [] });
  });

  it("falls back to the base trend score when a product has no history yet", async () => {
    mockDb.product.findMany.mockResolvedValue([{ ...row("a", 1, 1), trendHistory: [] }]);
    expect((await getFilteredProducts({})).products[0].trendScore).toBe(50);
  });
});

describe("getBrowseFacets", () => {
  it("lists distinct brands and the sizes on active listings, sorted, without blanks", async () => {
    mockDb.product.findMany.mockResolvedValue([{ brand: "Adidas" }, { brand: "Nike" }]);
    mockDb.listing.findMany.mockResolvedValue([{ size: "UK9" }, { size: null }, { size: "UK10" }, { size: "" }]);

    expect(await getBrowseFacets("sneakers")).toEqual({ brands: ["Adidas", "Nike"], sizes: ["UK10", "UK9"] });

    const productWhere = { archivedAt: null, category: { slug: "sneakers" } };
    expect(mockDb.product.findMany).toHaveBeenCalledWith({ where: productWhere, select: { brand: true }, distinct: ["brand"], orderBy: { brand: "asc" } });
    expect(mockDb.listing.findMany).toHaveBeenCalledWith({
      where: { status: "ACTIVE", product: productWhere },
      select: { size: true },
      distinct: ["size"],
    });
  });

  it("covers every category when none is given", async () => {
    mockDb.listing.findMany.mockResolvedValue([]);
    await getBrowseFacets();
    expect(mockDb.product.findMany.mock.calls[0][0].where).toEqual({ archivedAt: null });
  });
});

describe("getProductBySlug", () => {
  it("returns null for an unknown slug", async () => {
    mockDb.product.findUnique.mockResolvedValue(null);
    expect(await getProductBySlug("nope")).toBeNull();
  });

  it("loads only active listings, never seller emails, and turns sales into daily closes", async () => {
    const at = (iso: string) => new Date(iso);
    mockDb.product.findUnique.mockResolvedValue({
      slug: "p",
      priceHistory: [
        { price: 300, recordedAt: at("2026-12-01T10:00:00Z") },
        { price: 280, recordedAt: at("2026-12-01T04:00:00Z") },
        { price: 250, recordedAt: at("2026-11-30T10:00:00Z") },
      ],
    });

    const product = await getProductBySlug("p");

    const args = mockDb.product.findUnique.mock.calls[0][0];
    expect(args.where).toEqual({ slug: "p" });
    expect(args.include.listings.where).toEqual({ status: "ACTIVE" });
    expect(args.include.listings.include.seller).toEqual({ select: { id: true, name: true, sellerTier: true, image: true } });
    expect(args.include.priceHistory).toEqual({ orderBy: { recordedAt: "desc" }, take: CHART_POINT_LIMIT });
    expect(product?.priceHistory.map((c) => [c.day, c.price])).toEqual([
      ["2026-11-30", 250],
      ["2026-12-01", 300],
    ]);
  });

  it("charts at most CHART_DAYS closes", async () => {
    const points = Array.from({ length: CHART_DAYS + 5 }, (_, i) => ({ price: i, recordedAt: new Date(Date.UTC(2026, 9, 1 + i, 6)) }));
    mockDb.product.findUnique.mockResolvedValue({ slug: "p", priceHistory: points });
    const product = await getProductBySlug("p");
    expect(product?.priceHistory).toHaveLength(CHART_DAYS);
    expect(product?.priceHistory.at(-1)?.price).toBe(CHART_DAYS + 4);
  });
});

describe("getRelatedProducts", () => {
  it("picks other live products in the category, most trending first", async () => {
    mockDb.product.findMany.mockResolvedValue([row("x", 5000, 2)]);
    const related = await getRelatedProducts("c1", "p1", 4);
    expect(mockDb.product.findMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: { categoryId: "c1", id: { not: "p1" }, archivedAt: null },
        take: 4,
        orderBy: { baseTrendScore: "desc" },
      })
    );
    expect(related).toEqual([{ slug: "x", name: "x", brand: "Brand", images: [], fromPrice: 5000, trendScore: 61, listingCount: 2 }]);
  });
});
