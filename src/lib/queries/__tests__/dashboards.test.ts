import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { getBuyerBids, getBuyerOrders, getBuyerPortfolio, getBuyerStats, getBuyerVaultItems, getBuyerWatchlist } from "../buyer";
import { getSellerListings, getSellerOrders, getSellerPayouts, getSellerSalesByDay, getSellerStats } from "../seller";
import { getAdminStats, getAuthQueue } from "../admin";
import { getAdminProducts } from "../admin-products";
import { getActiveDrop, getCategoryCounts, getTrendingProducts } from "../catalog";
import { netPayout } from "@/lib/business/fees";

const { mockDb } = vi.hoisted(() => {
  const model = () => ({ findMany: vi.fn(), findFirst: vi.fn(), count: vi.fn(), aggregate: vi.fn() });
  return {
    mockDb: {
      order: model(),
      bid: model(),
      watchlistItem: model(),
      listing: model(),
      payout: model(),
      user: model(),
      review: model(),
      authenticationRecord: model(),
      product: model(),
      drop: model(),
      category: model(),
    },
  };
});
vi.mock("@/lib/db", () => ({ db: mockDb }));

const whereOf = (mock: ReturnType<typeof vi.fn>, call = 0) => mock.mock.calls[call][0].where;

beforeEach(() => {
  vi.clearAllMocks();
  for (const m of Object.values(mockDb)) {
    m.findMany.mockResolvedValue([]);
    m.count.mockResolvedValue(0);
  }
});

describe("buyer dashboard queries", () => {
  it("only ever read the signed-in buyer's own rows", async () => {
    await getBuyerOrders("u1");
    await getBuyerVaultItems("u1");
    await getBuyerWatchlist("u1");
    await getBuyerBids("u1");
    expect(whereOf(mockDb.order.findMany, 0)).toEqual({ buyerId: "u1" });
    expect(whereOf(mockDb.order.findMany, 1)).toEqual({ buyerId: "u1", status: "DELIVERED" });
    expect(whereOf(mockDb.watchlistItem.findMany)).toEqual({ userId: "u1" });
    expect(whereOf(mockDb.bid.findMany)).toEqual({ bidderId: "u1" });
    // The seller shown on an order is name and tier only, never contact details.
    expect(mockDb.order.findMany.mock.calls[0][0].include.listing.include.seller).toEqual({ select: { name: true, sellerTier: true } });
  });

  it("counts orders, active bids, watchlist and vault items", async () => {
    mockDb.order.count.mockResolvedValueOnce(5).mockResolvedValueOnce(2);
    mockDb.bid.count.mockResolvedValue(3);
    mockDb.watchlistItem.count.mockResolvedValue(7);
    expect(await getBuyerStats("u1")).toEqual({ orderCount: 5, activeBids: 3, watchlistCount: 7, vaultCount: 2 });
    expect(whereOf(mockDb.bid.count)).toEqual({ bidderId: "u1", status: "ACTIVE" });
  });

  describe("getBuyerPortfolio", () => {
    const order = (id: string, price: number, product: { priceHistory: { price: number }[]; listings: { price: number }[] }) => ({
      id,
      price,
      createdAt: new Date("2026-11-01T00:00:00Z"),
      listing: { product: { name: id, ...product } },
    });

    it("values each holding at the last sale, else the lowest ask, else what was paid", async () => {
      mockDb.order.findMany.mockResolvedValue([
        order("sold", 10_000, { priceHistory: [{ price: 12_500 }], listings: [{ price: 99_999 }] }),
        order("listed", 20_000, { priceHistory: [], listings: [{ price: 18_000 }] }),
        order("quiet", 5_000, { priceHistory: [], listings: [] }),
      ]);

      const p = await getBuyerPortfolio("u1");

      expect(whereOf(mockDb.order.findMany)).toEqual({ buyerId: "u1", status: "DELIVERED" });
      expect(p.holdings.map((h) => [h.orderId, h.currentPrice, h.pnlAbs, h.pnlPercent])).toEqual([
        ["sold", 12_500, 2_500, 25],
        ["listed", 18_000, -2_000, -10],
        ["quiet", 5_000, 0, 0],
      ]);
      expect(p).toMatchObject({ totalInvested: 35_000, totalCurrentValue: 35_500, totalPnlAbs: 500, totalPnlPercent: 1.4 });
    });

    it("is all zeros with nothing delivered, and a free item doesn't divide by zero", async () => {
      expect(await getBuyerPortfolio("u1")).toEqual({ holdings: [], totalInvested: 0, totalCurrentValue: 0, totalPnlAbs: 0, totalPnlPercent: 0 });
      mockDb.order.findMany.mockResolvedValue([order("free", 0, { priceHistory: [{ price: 100 }], listings: [] })]);
      expect((await getBuyerPortfolio("u1")).holdings[0].pnlPercent).toBe(0);
    });
  });
});

describe("seller dashboard queries", () => {
  it("only ever read the seller's own listings, orders and payouts", async () => {
    await getSellerListings("s1");
    await getSellerOrders("s1");
    await getSellerPayouts("s1");
    expect(whereOf(mockDb.listing.findMany)).toEqual({ sellerId: "s1", archivedAt: null });
    expect(whereOf(mockDb.order.findMany)).toEqual({ listing: { sellerId: "s1" } });
    expect(whereOf(mockDb.payout.findMany)).toEqual({ sellerId: "s1" });
    // The buyer on a seller's order is their name only.
    expect(mockDb.order.findMany.mock.calls[0][0].include.buyer).toEqual({ select: { name: true } });
  });

  it("totals listings, sales and payout after commission", async () => {
    mockDb.listing.count.mockResolvedValueOnce(4).mockResolvedValueOnce(1).mockResolvedValueOnce(9);
    mockDb.order.findMany.mockResolvedValue([
      { price: 100_000, commissionRate: 0.1, status: "DELIVERED" },
      { price: 50_001, commissionRate: 0.08, status: "SHIPPED" },
    ]);
    expect(await getSellerStats("s1")).toEqual({
      activeListings: 4,
      pendingAuth: 1,
      totalListings: 9,
      totalSales: 2,
      deliveredSales: 1,
      grossRevenue: 150_001,
      netPayout: netPayout(100_000, 0.1) + netPayout(50_001, 0.08),
    });
    expect(whereOf(mockDb.listing.count, 0)).toEqual({ sellerId: "s1", status: "ACTIVE", archivedAt: null });
    expect(whereOf(mockDb.listing.count, 1)).toEqual({ sellerId: "s1", status: "PENDING_AUTH", archivedAt: null });
  });

  it("leaves cancelled and returned orders out of sales, revenue and payout", async () => {
    await getSellerStats("s1");
    expect(whereOf(mockDb.order.findMany)).toEqual({
      listing: { sellerId: "s1" },
      status: { notIn: ["CANCELLED", "RETURNED"] },
    });
  });

  describe("getSellerSalesByDay", () => {
    // 2 Dec 2026, 17:30 in India.
    beforeEach(() => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date("2026-12-02T12:00:00Z"));
    });
    afterEach(() => vi.useRealTimers());

    it("returns one total per India calendar day for the window, oldest first, including empty days", async () => {
      mockDb.order.findMany.mockResolvedValue([
        { createdAt: new Date("2026-12-02T09:00:00Z"), price: 300 },
        { createdAt: new Date("2026-12-02T10:00:00Z"), price: 200 },
        { createdAt: new Date("2026-11-30T10:00:00Z"), price: 1_000 },
      ]);
      const days = await getSellerSalesByDay("s1", 3);
      expect(days).toEqual([
        { date: "2026-11-30", total: 1_000 },
        { date: "2026-12-01", total: 0 },
        { date: "2026-12-02", total: 500 },
      ]);
      // From midnight in India on the oldest day (18:30 UTC the day before),
      // counting only orders that weren't cancelled or returned.
      expect(whereOf(mockDb.order.findMany)).toEqual({
        listing: { sellerId: "s1" },
        status: { notIn: ["CANCELLED", "RETURNED"] },
        createdAt: { gte: new Date("2026-11-29T18:30:00Z") },
      });
    });

    it("puts an order on the day it was placed in India, not the UTC day", async () => {
      mockDb.order.findMany.mockResolvedValue([
        // 1 Dec, 23:00 UTC is already 2 Dec, 04:30 in India.
        { createdAt: new Date("2026-12-01T23:00:00Z"), price: 700 },
        // 1 Dec, 18:29 UTC is still 1 Dec, 23:59 in India.
        { createdAt: new Date("2026-12-01T18:29:00Z"), price: 40 },
      ]);
      expect(await getSellerSalesByDay("s1", 2)).toEqual([
        { date: "2026-12-01", total: 40 },
        { date: "2026-12-02", total: 700 },
      ]);
    });

    it("rolls over to a new day at midnight in India", async () => {
      // 2 Dec, 19:00 UTC is 3 Dec, 00:30 in India: today is 3 Dec there.
      vi.setSystemTime(new Date("2026-12-02T19:00:00Z"));
      mockDb.order.findMany.mockResolvedValue([{ createdAt: new Date("2026-12-02T18:45:00Z"), price: 90 }]);
      expect(await getSellerSalesByDay("s1", 2)).toEqual([
        { date: "2026-12-02", total: 0 },
        { date: "2026-12-03", total: 90 },
      ]);
    });
  });
});

describe("admin queries", () => {
  it("summarises the marketplace, with no sales meaning zero GMV", async () => {
    mockDb.listing.count.mockResolvedValueOnce(3).mockResolvedValueOnce(40);
    mockDb.user.count.mockResolvedValue(12);
    mockDb.order.count.mockResolvedValue(8);
    mockDb.review.count.mockResolvedValue(1);
    mockDb.order.aggregate.mockResolvedValue({ _sum: { price: null } });
    expect(await getAdminStats()).toEqual({ pendingAuth: 3, activeListings: 40, totalUsers: 12, totalOrders: 8, openDisputes: 1, gmv: 0 });
    expect(whereOf(mockDb.review.count)).toEqual({ status: { in: ["OPEN", "UNDER_REVIEW"] } });
  });

  it("leaves cancelled and returned orders out of GMV but not out of the order count", async () => {
    mockDb.listing.count.mockResolvedValue(0);
    mockDb.user.count.mockResolvedValue(0);
    mockDb.order.count.mockResolvedValue(5);
    mockDb.review.count.mockResolvedValue(0);
    mockDb.order.aggregate.mockResolvedValue({ _sum: { price: 250_000 } });
    const stats = await getAdminStats();
    expect(stats).toMatchObject({ totalOrders: 5, gmv: 250_000 });
    expect(mockDb.order.aggregate).toHaveBeenCalledWith({
      where: { status: { notIn: ["CANCELLED", "RETURNED"] } },
      _sum: { price: true },
    });
    expect(mockDb.order.count).toHaveBeenCalledWith();
  });

  it("pages the authentication queue oldest first, in a stable order", async () => {
    mockDb.authenticationRecord.count.mockResolvedValue(31);
    const queue = await getAuthQueue({ skip: 20, take: 10 });
    expect(queue.total).toBe(31);
    const args = mockDb.authenticationRecord.findMany.mock.calls[0][0];
    expect(args).toMatchObject({ where: { status: "PENDING" }, orderBy: [{ createdAt: "asc" }, { id: "asc" }], skip: 20, take: 10 });
    expect(args.include.listing.include.seller).toEqual({ select: { name: true, sellerTier: true } });
  });

  it("searches admin products by name or brand and pages them", async () => {
    mockDb.product.count.mockResolvedValue(45);
    const res = await getAdminProducts("jordan", { page: 2, skip: 20, take: 20, pageSize: 20 });
    expect(whereOf(mockDb.product.count)).toEqual({
      archivedAt: null,
      OR: [{ name: { contains: "jordan", mode: "insensitive" } }, { brand: { contains: "jordan", mode: "insensitive" } }],
    });
    expect(mockDb.product.findMany.mock.calls[0][0]).toMatchObject({ skip: 20, take: 20, orderBy: [{ createdAt: "desc" }, { id: "asc" }] });
    expect(res.pageCount).toBe(3);

    await getAdminProducts(undefined, { page: 1, skip: 0, take: 20, pageSize: 20 });
    expect(whereOf(mockDb.product.count, 1)).toEqual({ archivedAt: null });
  });
});

describe("catalog queries", () => {
  it("builds trending cards from live products", async () => {
    mockDb.product.findMany.mockResolvedValue([
      { slug: "a", name: "A", brand: "B", images: ["a.jpg"], baseTrendScore: 70, listings: [], trendHistory: [{ score: 81 }], _count: { listings: 0 } },
    ]);
    expect(await getTrendingProducts(4)).toEqual([{ slug: "a", name: "A", brand: "B", images: ["a.jpg"], fromPrice: null, trendScore: 81, listingCount: 0 }]);
    expect(mockDb.product.findMany.mock.calls[0][0]).toMatchObject({ where: { archivedAt: null }, orderBy: { baseTrendScore: "desc" }, take: 4 });
  });

  it("picks the soonest active drop and lists top-level categories", async () => {
    await getActiveDrop();
    expect(mockDb.drop.findFirst).toHaveBeenCalledWith({ where: { isActive: true }, orderBy: { dropDate: "asc" } });
    await getCategoryCounts();
    expect(mockDb.category.findMany).toHaveBeenCalledWith({
      where: { parentId: null },
      include: { _count: { select: { products: true } } },
      orderBy: { name: "asc" },
    });
  });
});
