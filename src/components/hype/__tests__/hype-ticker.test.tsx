import { describe, it, expect, vi, beforeEach } from "vitest";

const { mockGetCachedHypeTicker } = vi.hoisted(() => ({
  mockGetCachedHypeTicker: vi.fn(async () => [] as unknown[]),
}));

vi.mock("@/lib/queries/cached", () => ({ getCachedHypeTicker: mockGetCachedHypeTicker }));
vi.mock("../hype-ticker-marquee", () => ({ HypeTickerMarquee: () => null }));

const { HypeTicker } = await import("../hype-ticker");

beforeEach(() => vi.clearAllMocks());

describe("HypeTicker", () => {
  it("reads the shared cached ticker (so it prerenders instead of querying per visit)", async () => {
    await HypeTicker();
    expect(mockGetCachedHypeTicker).toHaveBeenCalledWith(18);
  });

  it("renders nothing when there are no trend scores", async () => {
    expect(await HypeTicker()).toBeNull();
  });

  it("renders the marquee when there are entries", async () => {
    mockGetCachedHypeTicker.mockResolvedValueOnce([{ productId: "a", productSlug: "a", productName: "A", score: 50, delta: 1 }]);
    expect(await HypeTicker()).not.toBeNull();
  });
});
