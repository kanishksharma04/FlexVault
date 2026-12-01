import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { revalidatePath, updateTag } from "next/cache";
import { getCurrentUser } from "@/lib/auth-guards";
import { toggleWatchlist } from "../watchlist";

const { mockDb } = vi.hoisted(() => ({
  mockDb: { watchlistItem: { findUnique: vi.fn(), create: vi.fn(), delete: vi.fn() } },
}));
vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth-guards", () => ({ getCurrentUser: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn(), updateTag: vi.fn() }));

const mockUser = getCurrentUser as unknown as Mock;

beforeEach(() => {
  vi.clearAllMocks();
  mockUser.mockResolvedValue({ id: "buyer1", role: "BUYER" });
});

describe("toggleWatchlist", () => {
  it("adds an item and refreshes the watchlist, without expiring any cached page", async () => {
    mockDb.watchlistItem.findUnique.mockResolvedValue(null);
    expect(await toggleWatchlist("p1")).toEqual({ watching: true });
    expect(mockDb.watchlistItem.create).toHaveBeenCalledWith({ data: { userId: "buyer1", productId: "p1" } });
    expect(revalidatePath).toHaveBeenCalledWith("/dashboard/buyer/watchlist");
    // Watch state streams into the product page per visitor; it's in no cache entry.
    expect(revalidatePath).not.toHaveBeenCalledWith(expect.stringMatching(/^\/product\//));
    expect(updateTag).not.toHaveBeenCalled();
  });

  it("removes an item the buyer already watches", async () => {
    mockDb.watchlistItem.findUnique.mockResolvedValue({ id: "w1" });
    expect(await toggleWatchlist("p1")).toEqual({ watching: false });
    expect(mockDb.watchlistItem.delete).toHaveBeenCalledWith({ where: { id: "w1" } });
  });

  it("asks a signed-out visitor to log in", async () => {
    mockUser.mockResolvedValue(null);
    expect(await toggleWatchlist("p1")).toEqual({ error: "Log in to save items to your watchlist." });
    expect(mockDb.watchlistItem.create).not.toHaveBeenCalled();
  });
});
