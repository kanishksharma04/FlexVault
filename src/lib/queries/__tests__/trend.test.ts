import { describe, it, expect, vi, beforeEach } from "vitest";
import { getHypeSpikeFeed, getHypeTicker, getTrendHistory, getTrendingGrid } from "../trend";

const { mockDb } = vi.hoisted(() => ({ mockDb: { product: { findMany: vi.fn() }, trendScore: { findMany: vi.fn() } } }));
vi.mock("@/lib/db", () => ({ db: mockDb }));

const at = new Date("2026-12-01T00:00:00Z");
const product = (id: string, scores: number[]) => ({
  id,
  slug: `${id}-slug`,
  name: id,
  brand: "B",
  images: [`${id}.jpg`],
  trendHistory: scores.map((score) => ({ score, calculatedAt: at })),
});

beforeEach(() => vi.clearAllMocks());

describe("getHypeTicker", () => {
  it("ranks by the size of the latest change and skips products with no score yet", async () => {
    mockDb.product.findMany.mockResolvedValue([
      product("steady", [60, 59.96]),
      product("none", []),
      product("falling", [40, 52.34]),
      product("rising", [70.15, 65]),
      product("first", [55]), // one score: no change yet
    ]);

    const ticker = await getHypeTicker(10, "watches");

    expect(ticker.map((e) => [e.productId, e.delta])).toEqual([
      ["falling", -12.3], // rounded to one decimal
      ["rising", 5.2],
      ["steady", 0],
      ["first", 0],
    ]);
    expect(ticker[0]).toEqual({ productId: "falling", productSlug: "falling-slug", productName: "falling", brand: "B", image: "falling.jpg", score: 40, delta: -12.3, calculatedAt: at });
    expect(mockDb.product.findMany).toHaveBeenCalledWith(
      expect.objectContaining({ where: { archivedAt: null, category: { slug: "watches" } }, take: 30 })
    );
  });

  it("returns at most `limit` entries", async () => {
    mockDb.product.findMany.mockResolvedValue(["a", "b", "c"].map((id, i) => product(id, [50 + i, 50])));
    expect((await getHypeTicker(2)).map((e) => e.productId)).toEqual(["c", "b"]);
  });
});

describe("getHypeSpikeFeed", () => {
  it("keeps only moves of 3 points or more", async () => {
    mockDb.product.findMany.mockResolvedValue([product("big", [60, 50]), product("edge", [53, 50]), product("small", [52.9, 50])]);
    expect((await getHypeSpikeFeed(10)).map((e) => e.productId)).toEqual(["big", "edge"]);
  });
});

describe("getTrendHistory", () => {
  it("reads the product's scores oldest first", async () => {
    await getTrendHistory("p1", 7);
    expect(mockDb.trendScore.findMany).toHaveBeenCalledWith({ where: { productId: "p1" }, orderBy: { calculatedAt: "asc" }, take: 7 });
  });
});

describe("getTrendingGrid", () => {
  it("lists live products by trend score as cards", async () => {
    mockDb.product.findMany.mockResolvedValue([
      { slug: "s", name: "N", brand: "B", images: [], baseTrendScore: 44, listings: [{ price: 900 }], trendHistory: [], _count: { listings: 2 } },
    ]);
    expect(await getTrendingGrid(12)).toEqual([{ slug: "s", name: "N", brand: "B", images: [], fromPrice: 900, trendScore: 44, listingCount: 2 }]);
    expect(mockDb.product.findMany).toHaveBeenCalledWith(
      expect.objectContaining({ where: { archivedAt: null }, orderBy: { baseTrendScore: "desc" }, take: 12 })
    );
  });
});
