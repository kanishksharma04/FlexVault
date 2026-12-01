import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { revalidatePath, updateTag } from "next/cache";
import { assertAdmin } from "@/lib/auth-guards";
import { recomputeTrendScores } from "@/lib/business/trend-job";
import { overrideTrendScore, recomputeTrendsNow } from "../admin-trends";

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    product: { findUnique: vi.fn(), update: vi.fn((args: unknown) => ({ op: "product.update", args })) },
    trendScore: { create: vi.fn((args: unknown) => ({ op: "trendScore.create", args })) },
    $transaction: vi.fn(),
  },
}));
vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth-guards", () => ({ assertAdmin: vi.fn() }));
vi.mock("@/lib/business/trend-job", () => ({ recomputeTrendScores: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn(), updateTag: vi.fn() }));

const mockAssertAdmin = assertAdmin as unknown as Mock;

beforeEach(() => {
  vi.clearAllMocks();
  mockAssertAdmin.mockResolvedValue({ id: "admin1", role: "ADMIN" });
  mockDb.product.findUnique.mockResolvedValue({ archivedAt: null });
  mockDb.$transaction.mockResolvedValue([]);
  vi.mocked(recomputeTrendScores).mockResolvedValue({ products: 42, computedAt: "2026-12-01T00:00:00.000Z" });
});

describe("recomputeTrendsNow", () => {
  it("runs the recompute for an admin and refreshes the trend views", async () => {
    expect(await recomputeTrendsNow()).toEqual({ success: true, products: 42 });
    expect(recomputeTrendScores).toHaveBeenCalledTimes(1);
    expect(revalidatePath).toHaveBeenCalledWith("/dashboard/admin/trends");
    // Scores show on every product card, /trend and the ticker.
    expect(updateTag).toHaveBeenCalledWith("catalog");
    expect(updateTag).toHaveBeenCalledWith("hype-ticker");
  });

  it("refuses anyone else", async () => {
    mockAssertAdmin.mockResolvedValue(null);
    expect(await recomputeTrendsNow()).toEqual({ error: "Not authorized." });
    expect(recomputeTrendScores).not.toHaveBeenCalled();
  });
});

describe("overrideTrendScore", () => {
  it("writes the score and keeps baseTrendScore in step, in one transaction", async () => {
    expect(await overrideTrendScore("p1", 88, "Restock hype")).toEqual({ success: true });
    expect(mockDb.trendScore.create).toHaveBeenCalledWith({
      data: expect.objectContaining({ productId: "p1", score: 88, reasonSummary: "Restock hype" }),
    });
    expect(mockDb.product.update).toHaveBeenCalledWith({ where: { id: "p1" }, data: { baseTrendScore: 88 } });
    expect(mockDb.$transaction).toHaveBeenCalledTimes(1);
    expect(mockDb.$transaction.mock.calls[0][0]).toHaveLength(2);
  });

  it("refuses a missing or archived product", async () => {
    mockDb.product.findUnique.mockResolvedValue(null);
    expect(await overrideTrendScore("gone", 50, "")).toEqual({ error: "That product no longer exists." });
    mockDb.product.findUnique.mockResolvedValue({ archivedAt: new Date() });
    expect(await overrideTrendScore("old", 50, "")).toEqual({ error: "That product no longer exists." });
    expect(await overrideTrendScore("" as string, 50, "")).toEqual({ error: "Pick a product." });
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });
});
