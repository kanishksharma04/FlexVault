import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";
import { rateLimit } from "@/lib/rate-limit";
import { toPaise } from "@/lib/money";
import { GET } from "../route";

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    product: { findUnique: vi.fn() },
    order: { findMany: vi.fn() },
    trendScore: { findFirst: vi.fn() },
    listing: { findMany: vi.fn() },
  },
}));

vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/rate-limit", () => ({ rateLimit: vi.fn() }));

const get = (query = "?productId=p1") => GET(new NextRequest(`http://localhost/api/pricing-suggestion${query}`));

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(rateLimit).mockResolvedValue(null);
  mockDb.product.findUnique.mockResolvedValue({ archivedAt: null, baseTrendScore: 50 });
  mockDb.order.findMany.mockResolvedValue([]);
  mockDb.trendScore.findFirst.mockResolvedValue(null);
  mockDb.listing.findMany.mockResolvedValue([]);
});

describe("GET /api/pricing-suggestion", () => {
  it("counts only sales that weren't cancelled or returned", async () => {
    await get();
    expect(mockDb.order.findMany).toHaveBeenCalledWith({
      where: { listing: { productId: "p1" }, status: { notIn: ["CANCELLED", "RETURNED"] } },
      orderBy: { createdAt: "desc" },
      take: 10,
      select: { price: true },
    });
  });

  it("suggests from those sales, in paise", async () => {
    mockDb.order.findMany.mockResolvedValue([
      { price: toPaise(10_000) },
      { price: toPaise(12_000) },
      { price: toPaise(11_000.5) },
    ]);

    const res = await get();

    expect(res.status).toBe(200);
    // Median ₹11,000.50 at a neutral trend score of 50.
    expect(await res.json()).toEqual({
      low: 990_045,
      mid: toPaise(11_000.5),
      high: 1_232_056,
      basis: "Based on 3 recent sales (median ₹11,000.5) adjusted for a trend score of 50.",
      trendScore: 50,
    });
    expect(mockDb.listing.findMany).not.toHaveBeenCalled();
  });

  it("falls back to live, unarchived listings when nothing has sold", async () => {
    mockDb.listing.findMany.mockResolvedValue([{ price: toPaise(8_000) }]);
    mockDb.trendScore.findFirst.mockResolvedValue({ score: 100 });

    const body = await (await get()).json();

    expect(mockDb.listing.findMany).toHaveBeenCalledWith({
      where: { productId: "p1", status: "ACTIVE", archivedAt: null },
      select: { price: true },
      take: 10,
    });
    expect(body).toMatchObject({ mid: toPaise(9_200), trendScore: 100 });
  });

  it("returns zeros when there are no comparables at all", async () => {
    expect(await (await get()).json()).toMatchObject({ low: 0, mid: 0, high: 0 });
  });

  it("404s for an archived product", async () => {
    mockDb.product.findUnique.mockResolvedValue({ archivedAt: new Date(), baseTrendScore: 50 });
    const res = await get();
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "Product not found" });
    expect(mockDb.listing.findMany).not.toHaveBeenCalled();
  });

  it("404s for a missing product", async () => {
    mockDb.product.findUnique.mockResolvedValue(null);
    expect((await get()).status).toBe(404);
  });

  it("requires a productId", async () => {
    expect((await get("")).status).toBe(400);
    expect(mockDb.product.findUnique).not.toHaveBeenCalled();
  });

  it("is rate limited", async () => {
    vi.mocked(rateLimit).mockResolvedValue(new Response(null, { status: 429 }) as never);
    expect((await get()).status).toBe(429);
    expect(mockDb.order.findMany).not.toHaveBeenCalled();
  });
});
