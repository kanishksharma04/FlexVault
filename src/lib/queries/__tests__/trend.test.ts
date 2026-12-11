import { describe, it, expect, vi, beforeEach } from "vitest";

type CacheOptions = { revalidate?: number; tags?: string[] };
const { mockDb, cached } = vi.hoisted(() => ({
  mockDb: { product: { findMany: vi.fn() } },
  cached: { keyParts: [] as string[], options: {} as CacheOptions },
}));

vi.mock("@/lib/db", () => ({ db: mockDb }));
// Run the wrapped function directly and record how it was registered.
vi.mock("next/cache", () => ({
  unstable_cache: (fn: (...args: unknown[]) => unknown, keyParts: string[], options: CacheOptions) => {
    cached.keyParts = keyParts;
    cached.options = options;
    return fn;
  },
}));

const { getCachedHypeTicker, HYPE_TICKER_TAG } = await import("../trend");

const product = (id: string, scores: number[]) => ({
  id,
  slug: `${id}-slug`,
  name: `Product ${id}`,
  brand: "Brand",
  images: [`/${id}.jpg`],
  trendHistory: scores.map((score, i) => ({ score, calculatedAt: new Date(Date.UTC(2026, 11, 11, 12 - i)) })),
});

beforeEach(() => vi.clearAllMocks());

describe("getCachedHypeTicker", () => {
  it("is cached for a minute under the hype-ticker tag", () => {
    expect(HYPE_TICKER_TAG).toBe("hype-ticker");
    expect(cached.options).toEqual({ revalidate: 60, tags: ["hype-ticker"] });
    expect(cached.keyParts).toEqual(["hype-ticker"]);
  });

  it("keeps only what the marquee shows, biggest movers first", async () => {
    mockDb.product.findMany.mockResolvedValue([product("a", [70, 68]), product("b", [50, 60]), product("c", [])]);

    const items = await getCachedHypeTicker(18);

    expect(items).toEqual([
      { productId: "b", productSlug: "b-slug", productName: "Product b", score: 50, delta: -10 },
      { productId: "a", productSlug: "a-slug", productName: "Product a", score: 70, delta: 2 },
    ]);
    // Plain JSON values only: a Date would come back from the cache as a string.
    expect(JSON.parse(JSON.stringify(items))).toEqual(items);
  });
});
