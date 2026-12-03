import { describe, it, expect, vi, beforeEach } from "vitest";

const { cached } = vi.hoisted(() => ({
  cached: {
    getCachedProduct: vi.fn(),
    getCachedCategory: vi.fn(),
    getCachedDrop: vi.fn(),
    getCachedBlogPost: vi.fn(),
  },
}));
vi.mock("@/lib/queries/cached", () => cached);

import { getOgCard } from "../og";

beforeEach(() => {
  for (const fn of Object.values(cached)) fn.mockReset().mockResolvedValue(null);
});

describe("getOgCard", () => {
  it("builds a product card from the product record", async () => {
    cached.getCachedProduct.mockResolvedValue({ name: "Air Max 1", brand: "Nike", archivedAt: null, category: { name: "Sneakers" } });
    expect(await getOgCard("product", "air-max-1")).toEqual({
      eyebrow: "Nike",
      title: "Air Max 1",
      subtitle: "Sneakers · Authenticated by Flex Vault",
    });
    expect(cached.getCachedProduct).toHaveBeenCalledWith("air-max-1");
  });

  it("has no card for an archived product", async () => {
    cached.getCachedProduct.mockResolvedValue({ name: "Old", brand: "X", archivedAt: new Date(), category: { name: "Y" } });
    expect(await getOgCard("product", "old")).toBeNull();
  });

  it("builds category, drop and blog cards", async () => {
    cached.getCachedCategory.mockResolvedValue({ name: "Diecast" });
    cached.getCachedDrop.mockResolvedValue({ title: "Monsoon Heat", isActive: true });
    cached.getCachedBlogPost.mockResolvedValue({ title: "Top 5", publishedAt: new Date(), author: { name: "Admin" } });
    expect(await getOgCard("category", "diecast")).toMatchObject({ title: "Diecast" });
    expect(await getOgCard("drop", "monsoon-heat")).toMatchObject({ eyebrow: "Live drop", title: "Monsoon Heat" });
    expect(await getOgCard("blog", "top-5")).toMatchObject({ eyebrow: "Editorial", title: "Top 5", subtitle: "By Admin" });
  });

  it("has no card for an unpublished post, a missing record, or an absurd slug", async () => {
    cached.getCachedBlogPost.mockResolvedValue({ title: "Draft", publishedAt: null, author: { name: "A" } });
    expect(await getOgCard("blog", "draft")).toBeNull();
    expect(await getOgCard("category", "nope")).toBeNull();
    expect(await getOgCard("product", "x".repeat(201))).toBeNull();
    expect(await getOgCard("product", "")).toBeNull();
    expect(await getOgCard("nonsense" as never, "x")).toBeNull();
  });
});
