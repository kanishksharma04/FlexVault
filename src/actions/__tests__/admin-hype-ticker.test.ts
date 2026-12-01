import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { updateTag } from "next/cache";
import { assertAdmin } from "@/lib/auth-guards";
import { archiveProduct, updateProduct } from "../admin-products";
import { overrideTrendScore } from "../admin-trends";

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    product: { update: vi.fn(), findUnique: vi.fn() },
    trendScore: { create: vi.fn() },
    $transaction: vi.fn(),
  },
}));
vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth-guards", () => ({ assertAdmin: vi.fn() }));
vi.mock("@/lib/business/trend-job", () => ({ recomputeTrendScores: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn(), updateTag: vi.fn(), unstable_cache: (fn: unknown) => fn }));

const mockAssertAdmin = assertAdmin as unknown as Mock;

beforeEach(() => {
  vi.clearAllMocks();
  mockAssertAdmin.mockResolvedValue({ id: "admin1", role: "ADMIN" });
  mockDb.product.findUnique.mockResolvedValue({ archivedAt: null });
  mockDb.$transaction.mockResolvedValue([]);
});

describe("admin edits refresh the cached hype ticker", () => {
  it("after a trend score override", async () => {
    expect(await overrideTrendScore("p1", 88, "Restock hype")).toEqual({ success: true });
    expect(updateTag).toHaveBeenCalledWith("hype-ticker");
  });

  it("after a product is renamed", async () => {
    expect(await updateProduct("p1", { name: "New name" })).toEqual({ success: true });
    expect(updateTag).toHaveBeenCalledWith("hype-ticker");
  });

  it("after a product is archived", async () => {
    expect(await archiveProduct("p1")).toEqual({ success: true });
    expect(updateTag).toHaveBeenCalledWith("hype-ticker");
  });

  it("not when the edit is refused", async () => {
    mockAssertAdmin.mockResolvedValue(null);
    expect(await overrideTrendScore("p1", 88, "")).toEqual({ error: "Not authorized." });
    expect(await updateProduct("p1", { name: "x" })).toEqual({ error: "Not authorized." });
    expect(await archiveProduct("p1")).toEqual({ error: "Not authorized." });
    expect(updateTag).not.toHaveBeenCalled();
    expect(mockDb.trendScore.create).not.toHaveBeenCalled();
    expect(mockDb.product.update).not.toHaveBeenCalled();
  });

  it("not when the score is out of range", async () => {
    expect(await overrideTrendScore("p1", 150, "")).toEqual({ error: "Score must be a number between 0 and 100." });
    expect(updateTag).not.toHaveBeenCalled();
  });
});
