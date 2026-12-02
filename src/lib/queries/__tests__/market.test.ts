import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { getMarketGrid, getMarketMovers, getPriceHistory, CHART_POINT_LIMIT } from "../market";

const { mockDb } = vi.hoisted(() => ({
  mockDb: { product: { findMany: vi.fn() }, pricePoint: { findMany: vi.fn(), groupBy: vi.fn() } },
}));
vi.mock("@/lib/db", () => ({ db: mockDb }));

// Noon IST on 2 Dec 2026.
const NOW = new Date("2026-12-02T06:30:00.000Z");
const daysAgo = (n: number, hourUtc = 6) => new Date(Date.UTC(2026, 11, 2 - n, hourUtc, 0, 0));
const point = (productId: string, price: number, at: Date) => ({ productId, price, recordedAt: at });

const product = (id: string, extra: Record<string, unknown> = {}) => ({
  id,
  slug: `${id}-slug`,
  name: `Product ${id}`,
  brand: "Brand",
  images: [`img-${id}`],
  baseTrendScore: 40,
  listings: [],
  trendHistory: [],
  _count: { listings: 0 },
  ...extra,
});

beforeEach(() => {
  vi.clearAllMocks();
  vi.useFakeTimers();
  vi.setSystemTime(NOW);
  mockDb.pricePoint.groupBy.mockResolvedValue([]);
  mockDb.pricePoint.findMany.mockResolvedValue([]);
});
afterEach(() => vi.useRealTimers());

describe("getPriceHistory", () => {
  it("reads the most recent points and returns one close per IST day, oldest first", async () => {
    mockDb.pricePoint.findMany.mockResolvedValue([
      { price: 300, recordedAt: daysAgo(0, 5) },
      { price: 250, recordedAt: daysAgo(0, 1) }, // same IST day, earlier: not the close
      { price: 200, recordedAt: daysAgo(1) },
    ]);
    const closes = await getPriceHistory("p1");
    expect(mockDb.pricePoint.findMany).toHaveBeenCalledWith({
      where: { productId: "p1" },
      orderBy: { recordedAt: "desc" },
      take: CHART_POINT_LIMIT,
      select: { price: true, recordedAt: true },
    });
    expect(closes.map((c) => c.price)).toEqual([200, 300]);
  });

  it("keeps only the last `days` closes", async () => {
    mockDb.pricePoint.findMany.mockResolvedValue([1, 2, 3, 4, 5].map((d) => ({ price: d * 100, recordedAt: daysAgo(d) })));
    expect((await getPriceHistory("p1", 2)).map((c) => c.price)).toEqual([200, 100]);
  });
});

describe("getMarketMovers", () => {
  it("skips the price queries entirely when there are no products", async () => {
    mockDb.product.findMany.mockResolvedValue([]);
    expect(await getMarketMovers()).toEqual([]);
    expect(mockDb.pricePoint.findMany).not.toHaveBeenCalled();
  });

  it("asks for each product's points in the 7-day window plus its last earlier point", async () => {
    mockDb.product.findMany.mockResolvedValue([product("a"), product("b")]);
    mockDb.pricePoint.groupBy.mockResolvedValue([
      { productId: "a", _max: { recordedAt: daysAgo(20) } },
      { productId: "b", _max: { recordedAt: null } },
    ]);
    await getMarketMovers(5, "sneakers");

    expect(mockDb.product.findMany).toHaveBeenCalledWith(
      expect.objectContaining({ where: { archivedAt: null, category: { slug: "sneakers" } }, take: 15 })
    );
    const windowStart = new Date("2026-11-25T18:30:00.000Z"); // midnight IST, 6 days before today
    expect(mockDb.pricePoint.groupBy).toHaveBeenCalledWith({
      by: ["productId"],
      where: { productId: { in: ["a", "b"] }, recordedAt: { lt: windowStart } },
      _max: { recordedAt: true },
    });
    expect(mockDb.pricePoint.findMany).toHaveBeenCalledWith({
      where: {
        OR: [
          { productId: { in: ["a", "b"] }, recordedAt: { gte: windowStart } },
          { productId: "a", recordedAt: daysAgo(20) },
        ],
      },
      select: { productId: true, price: true, recordedAt: true },
    });
  });

  it("ranks by the size of the move, up or down, and drops products that haven't traded on two days", async () => {
    mockDb.product.findMany.mockResolvedValue([product("flat"), product("up"), product("down"), product("new")]);
    mockDb.pricePoint.findMany.mockResolvedValue([
      point("up", 1000, daysAgo(10)),
      point("up", 1100, daysAgo(1)), // +10%
      point("down", 1000, daysAgo(10)),
      point("down", 700, daysAgo(2)), // -30%
      point("flat", 500, daysAgo(9)),
      point("flat", 500, daysAgo(0)),
      point("new", 900, daysAgo(0)), // one day only: no movement
    ]);

    const movers = await getMarketMovers(10);

    expect(movers.map((m) => [m.productId, m.changePercent])).toEqual([
      ["down", -30],
      ["up", 10],
      ["flat", 0],
    ]);
    expect(movers[0]).toEqual({
      productId: "down",
      productSlug: "down-slug",
      productName: "Product down",
      brand: "Brand",
      image: "img-down",
      price: 700,
      changePercent: -30,
      changeAbs: -300,
    });
  });

  it("returns at most `limit` movers", async () => {
    mockDb.product.findMany.mockResolvedValue(["a", "b", "c"].map((id) => product(id)));
    mockDb.pricePoint.findMany.mockResolvedValue(
      ["a", "b", "c"].flatMap((id, i) => [point(id, 100, daysAgo(10)), point(id, 100 + (i + 1) * 10, daysAgo(1))])
    );
    expect((await getMarketMovers(2)).map((m) => m.productId)).toEqual(["c", "b"]);
  });
});

describe("getMarketGrid", () => {
  it("builds cards with the cheapest ask, latest trend score and listing count, biggest movers first", async () => {
    mockDb.product.findMany.mockResolvedValue([
      product("quiet", { listings: [], trendHistory: [], _count: { listings: 0 } }),
      product("mover", { listings: [{ price: 4200 }], trendHistory: [{ score: 77 }], _count: { listings: 3 } }),
    ]);
    mockDb.pricePoint.findMany.mockResolvedValue([point("mover", 4000, daysAgo(8)), point("mover", 5000, daysAgo(1))]);

    const cards = await getMarketGrid(12);

    expect(cards).toEqual([
      { slug: "mover-slug", name: "Product mover", brand: "Brand", images: ["img-mover"], fromPrice: 4200, trendScore: 77, listingCount: 3, priceChangePercent: 25 },
      { slug: "quiet-slug", name: "Product quiet", brand: "Brand", images: ["img-quiet"], fromPrice: null, trendScore: 40, listingCount: 0, priceChangePercent: null },
    ]);
  });
});
