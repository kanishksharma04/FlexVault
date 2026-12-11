import { describe, it, expect, vi, beforeEach } from "vitest";

const { calls, mockConnection, mockGetCachedHypeTicker } = vi.hoisted(() => {
  const calls: string[] = [];
  return {
    calls,
    mockConnection: vi.fn(async () => void calls.push("connection")),
    mockGetCachedHypeTicker: vi.fn(async () => {
      calls.push("query");
      return [] as unknown[];
    }),
  };
});

vi.mock("next/server", () => ({ connection: mockConnection }));
vi.mock("@/lib/queries/trend", () => ({ getCachedHypeTicker: mockGetCachedHypeTicker }));
vi.mock("../hype-ticker-marquee", () => ({ HypeTickerMarquee: () => null }));

const { HypeTicker } = await import("../hype-ticker");

beforeEach(() => {
  calls.length = 0;
  vi.clearAllMocks();
});

describe("HypeTicker", () => {
  it("waits for a real request before querying, so the build never hits the database", async () => {
    await HypeTicker();
    expect(calls).toEqual(["connection", "query"]);
  });

  it("doesn't query at all while prerendering", async () => {
    // During `next build`, connection() never resolves for a prerender; it
    // throws to stop rendering instead.
    mockConnection.mockRejectedValueOnce(new Error("prerender bailout"));
    await expect(HypeTicker()).rejects.toThrow("prerender bailout");
    expect(mockGetCachedHypeTicker).not.toHaveBeenCalled();
  });

  it("renders nothing when there are no trend scores", async () => {
    expect(await HypeTicker()).toBeNull();
  });
});
