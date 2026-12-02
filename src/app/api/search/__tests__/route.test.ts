import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";
import { rateLimit } from "@/lib/rate-limit";
import { productSearchWhere } from "@/lib/queries/product-search";
import { GET } from "../route";

const { mockDb } = vi.hoisted(() => ({ mockDb: { product: { findMany: vi.fn() } } }));
vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/rate-limit", () => ({ rateLimit: vi.fn() }));

const search = (qs: string) => GET(new NextRequest(`http://localhost/api/search${qs}`));

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(rateLimit).mockResolvedValue(null);
  mockDb.product.findMany.mockResolvedValue([
    { id: "p1", slug: "jordan-1", name: "Jordan 1", brand: "Nike", images: ["a.jpg", "b.jpg"] },
  ]);
});

describe("GET /api/search", () => {
  it("returns live matches with just the first image", async () => {
    const res = await search("?q=jordan&category=sneakers");
    expect(await res.json()).toEqual({ results: [{ id: "p1", slug: "jordan-1", name: "Jordan 1", brand: "Nike", image: "a.jpg" }] });
    expect(mockDb.product.findMany).toHaveBeenCalledWith({
      where: { archivedAt: null, category: { slug: "sneakers" }, ...productSearchWhere("jordan") },
      take: 8,
      select: { id: true, slug: true, name: true, brand: true, images: true },
    });
  });

  it("doesn't query for fewer than two characters", async () => {
    for (const qs of ["", "?q=", "?q=%20a%20"]) expect(await (await search(qs)).json()).toEqual({ results: [] });
    expect(mockDb.product.findMany).not.toHaveBeenCalled();
  });

  it("caps the query at 100 characters and ignores a blank category", async () => {
    await search(`?q=${"x".repeat(500)}&category=%20`);
    expect(mockDb.product.findMany.mock.calls[0][0].where).toEqual({ archivedAt: null, ...productSearchWhere("x".repeat(100)) });
  });

  it("is rate limited per IP before querying", async () => {
    vi.mocked(rateLimit).mockResolvedValue(Response.json({ error: "Too many requests." }, { status: 429 }));
    const res = await search("?q=jordan");
    expect(res.status).toBe(429);
    expect(rateLimit).toHaveBeenCalledWith(expect.anything(), "search", 20, "10 s");
    expect(mockDb.product.findMany).not.toHaveBeenCalled();
  });
});
