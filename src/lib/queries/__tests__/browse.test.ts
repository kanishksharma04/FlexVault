import { describe, it, expect, vi, beforeEach } from "vitest";
import { browseOrderBy, getFilteredProducts } from "../browse";

const { mockDb } = vi.hoisted(() => ({
  mockDb: { product: { count: vi.fn(), findMany: vi.fn() } },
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
