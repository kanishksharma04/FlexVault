import { describe, it, expect, vi, beforeEach } from "vitest";
import { recomputeTrendScores } from "../trend-job";
import { calcTrendScore } from "../trend";

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    product: { findMany: vi.fn(), update: vi.fn((args: unknown) => ({ op: "product.update", args })) },
    trendWeightConfig: { findFirst: vi.fn() },
    watchlistItem: { findMany: vi.fn() },
    bid: { findMany: vi.fn() },
    order: { findMany: vi.fn() },
    review: { findMany: vi.fn() },
    trendScore: { createMany: vi.fn((args: unknown) => ({ op: "trendScore.createMany", args })) },
    $transaction: vi.fn(),
  },
}));
vi.mock("@/lib/db", () => ({ db: mockDb }));

const NOW = new Date("2026-12-01T00:00:00Z");
const daysAgo = (d: number) => new Date(NOW.getTime() - d * 86_400_000);
const onListing = (productId: string, createdAt: Date) => ({ createdAt, listing: { productId } });

beforeEach(() => {
  vi.clearAllMocks();
  mockDb.product.findMany.mockResolvedValue([
    { id: "hot", trendHistory: [{ sentimentScore: 70, calculatedAt: daysAgo(1) }] },
    { id: "quiet", trendHistory: [{ sentimentScore: 55, calculatedAt: daysAgo(1) }] },
    { id: "new", trendHistory: [] },
  ]);
  mockDb.trendWeightConfig.findFirst.mockResolvedValue(null);
  mockDb.watchlistItem.findMany.mockResolvedValue([]);
  mockDb.bid.findMany.mockResolvedValue([]);
  mockDb.order.findMany.mockResolvedValue([]);
  mockDb.review.findMany.mockResolvedValue([]);
  mockDb.$transaction.mockResolvedValue([]);
});

function writtenRows() {
  const createMany = mockDb.trendScore.createMany.mock.calls[0][0] as { data: Array<Record<string, unknown>> };
  return Object.fromEntries(createMany.data.map((r) => [r.productId as string, r]));
}

describe("recomputeTrendScores", () => {
  it("reads only the last two windows of activity, for non-archived products", async () => {
    await recomputeTrendScores(NOW);

    expect(mockDb.product.findMany).toHaveBeenCalledWith(expect.objectContaining({ where: { archivedAt: null } }));
    const window = { createdAt: { gt: daysAgo(14), lte: NOW } };
    expect(mockDb.watchlistItem.findMany).toHaveBeenCalledWith(expect.objectContaining({ where: window }));
    expect(mockDb.bid.findMany).toHaveBeenCalledWith(expect.objectContaining({ where: window }));
    expect(mockDb.order.findMany).toHaveBeenCalledWith(
      expect.objectContaining({ where: { ...window, status: { not: "CANCELLED" } } })
    );
    // Disputes only count in the current window.
    expect(mockDb.review.findMany).toHaveBeenCalledWith(
      expect.objectContaining({ where: { createdAt: { gt: daysAgo(7), lte: NOW } } })
    );
  });

  it("scores each product from its own activity, splitting current and previous windows", async () => {
    mockDb.watchlistItem.findMany.mockResolvedValue([
      { createdAt: daysAgo(1), productId: "hot", listing: null },
      { createdAt: daysAgo(2), productId: null, listing: { productId: "hot" } }, // watching one listing
      { createdAt: daysAgo(10), productId: "quiet", listing: null },
    ]);
    mockDb.bid.findMany.mockResolvedValue([onListing("hot", daysAgo(1)), onListing("hot", daysAgo(3)), onListing("quiet", daysAgo(9))]);
    mockDb.order.findMany.mockResolvedValue([onListing("hot", daysAgo(2))]);
    mockDb.review.findMany.mockResolvedValue([{ createdAt: daysAgo(0.5), order: { listing: { productId: "quiet" } } }]);

    await recomputeTrendScores(NOW);
    const rows = writtenRows();

    // hot: 2 watch adds + 2 bids now (the busiest, but under the reference of 20).
    expect(rows.hot).toMatchObject({ sentimentScore: 70, calculatedAt: NOW });
    expect(rows.hot.mentionVelocity).toBeGreaterThan(0);
    expect(rows.hot.engagementGrowth).toBe(100); // 5 now vs 0 before: (6/1) = 6x
    // quiet: activity only in the previous window, and one dispute now.
    expect(rows.quiet).toMatchObject({ mentionVelocity: 0, sentimentScore: 45 });
    expect(rows.quiet.engagementGrowth).toBeLessThan(50);
    expect(rows.quiet.reasonSummary).toContain("1 new dispute");
    // new: never scored, no activity.
    expect(rows.new).toMatchObject({ mentionVelocity: 0, sentimentScore: 50, engagementGrowth: 50 });
  });

  it("charges each dispute once: only those raised since the product was last scored", async () => {
    mockDb.review.findMany.mockResolvedValue([
      { createdAt: daysAgo(3), order: { listing: { productId: "hot" } } }, // before hot's last score: already charged
      { createdAt: daysAgo(0.5), order: { listing: { productId: "hot" } } }, // new since then
      { createdAt: daysAgo(3), order: { listing: { productId: "new" } } }, // never scored: counts
    ]);

    await recomputeTrendScores(NOW);
    const rows = writtenRows();

    expect(rows.hot.sentimentScore).toBe(60); // 70 - one dispute
    expect(rows.new.sentimentScore).toBe(40); // neutral 50 - one dispute
    expect(rows.quiet.sentimentScore).toBe(55);
  });

  it("uses the admin's weights and copies each score to baseTrendScore", async () => {
    const weights = { mentionVelocityWeight: 0.2, sentimentWeight: 0.6, engagementWeight: 0.2 };
    mockDb.trendWeightConfig.findFirst.mockResolvedValue({ id: "cfg", ...weights, updatedAt: NOW });

    expect(await recomputeTrendScores(NOW)).toEqual({ products: 3, computedAt: NOW.toISOString() });
    const rows = writtenRows();

    const expected = calcTrendScore({ mentionVelocity: 0, sentimentScore: 55, engagementGrowth: 50 }, weights);
    expect(rows.quiet.score).toBe(expected);
    expect(mockDb.product.update).toHaveBeenCalledWith({ where: { id: "quiet" }, data: { baseTrendScore: expected } });
    expect(mockDb.product.update).toHaveBeenCalledTimes(3);
    // All in one transaction: the new rows and the sort column change together.
    const ops = mockDb.$transaction.mock.calls[0][0] as unknown[];
    expect(ops).toHaveLength(4);
  });

  it("ignores activity on archived products and does nothing with no products", async () => {
    mockDb.bid.findMany.mockResolvedValue([onListing("archived", daysAgo(1))]);
    mockDb.product.findMany.mockResolvedValue([]);

    expect(await recomputeTrendScores(NOW)).toEqual({ products: 0, computedAt: NOW.toISOString() });
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });
});
