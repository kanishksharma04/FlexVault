import { describe, it, expect, vi } from "vitest";

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    product: { findMany: vi.fn(async () => []) },
    category: { findMany: vi.fn(async () => []) },
    blogPost: { findMany: vi.fn(async () => []) },
    drop: { findMany: vi.fn(async () => []) },
  },
}));
vi.mock("@/lib/db", () => ({ db: mockDb }));

import { getSitemapEntries } from "../sitemap";

type Args = { where?: unknown; select?: unknown };
const argsOf = (fn: { mock: { calls: unknown[][] } }) => fn.mock.calls[0][0] as Args;

describe("getSitemapEntries", () => {
  it("reads only live products and published posts, and only slugs and dates", async () => {
    await getSitemapEntries();
    const product = argsOf(mockDb.product.findMany);
    const post = argsOf(mockDb.blogPost.findMany);
    expect(product.where).toEqual({ archivedAt: null });
    expect(product.select).toEqual({ slug: true, updatedAt: true });
    expect(post.where).toEqual({ publishedAt: { not: null } });
    expect(argsOf(mockDb.category.findMany).select).toEqual({ slug: true });
    expect(argsOf(mockDb.drop.findMany).select).toEqual({ slug: true, createdAt: true, isActive: true });
  });
});
