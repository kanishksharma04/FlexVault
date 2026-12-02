import { describe, it, expect, vi, beforeEach } from "vitest";
import { assertAdmin } from "@/lib/auth-guards";
import { updateProduct } from "../admin-products";
import { updateCategory, deleteCategory } from "../admin-categories";
import { updateUser, archiveUser } from "../admin-users";
import { updateBlogPost } from "../admin-blog";
import { toggleDropActive, addFeaturedProduct } from "../admin-drops";
import { updateTrendWeights, overrideTrendScore } from "../admin-trends";

// Admin actions take objects straight from the browser. Prisma rejects unknown
// keys but accepts any *real* column, so each action must copy only the fields
// it means to change. These calls smuggle in extra real columns and check that
// exactly the allowed fields reach the database.

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    product: { update: vi.fn(), findUnique: vi.fn(), count: vi.fn() },
    category: { update: vi.fn(), delete: vi.fn() },
    user: { update: vi.fn() },
    blogPost: { update: vi.fn() },
    drop: { update: vi.fn() },
    dropProduct: { upsert: vi.fn() },
    trendWeightConfig: { findFirst: vi.fn(), update: vi.fn(), create: vi.fn() },
    trendScore: { create: vi.fn() },
    $transaction: vi.fn(),
  },
}));
vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth-guards", () => ({ assertAdmin: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn(), updateTag: vi.fn() }));
vi.mock("@/lib/business/trend-job", () => ({ recomputeTrendScores: vi.fn() }));

// Typed as the action's own input, plus columns it must not write.
function smuggle<T>(fields: T, extra: Record<string, unknown>) {
  return { ...fields, ...extra } as T;
}

const lastData = (mock: ReturnType<typeof vi.fn>) => mock.mock.calls.at(-1)?.[0].data;

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(assertAdmin).mockResolvedValue({ id: "admin1", role: "ADMIN" } as Awaited<ReturnType<typeof assertAdmin>>);
});

describe("updateProduct", () => {
  it("writes only name, brand, score and description", async () => {
    await updateProduct(
      "p1",
      smuggle({ name: " New ", brand: "B", baseTrendScore: 60, description: "D" }, { slug: "hijack", sku: "X", categoryId: "c9", archivedAt: null, images: ["https://evil/x.jpg"] })
    );
    expect(mockDb.product.update).toHaveBeenCalledWith({
      where: { id: "p1" },
      data: { name: "New", brand: "B", baseTrendScore: 60, description: "D" },
    });
  });

  it("refuses a blank name or brand", async () => {
    expect(await updateProduct("p1", { name: "  " })).toEqual({ error: "Name cannot be empty." });
    expect(await updateProduct("p1", { brand: "" })).toEqual({ error: "Brand cannot be empty." });
    expect(mockDb.product.update).not.toHaveBeenCalled();
  });
});

describe("updateCategory", () => {
  it("writes only name and phase", async () => {
    await updateCategory("c1", smuggle({ name: " Kicks ", phase: "PHASE_2" as const }, { slug: "hijack", parentId: "c0" }));
    expect(mockDb.category.update).toHaveBeenCalledWith({ where: { id: "c1" }, data: { name: "Kicks", phase: "PHASE_2" } });
  });

  it("refuses an unknown phase or blank name", async () => {
    expect(await updateCategory("c1", { phase: "HIDDEN" as never })).toEqual({ error: "Select a valid phase." });
    expect(await updateCategory("c1", { name: " " })).toEqual({ error: "Name cannot be empty." });
    expect(mockDb.category.update).not.toHaveBeenCalled();
  });

  it("won't delete a category that still has products", async () => {
    mockDb.product.count.mockResolvedValue(3);
    const res = await deleteCategory("c1");
    expect(res).toHaveProperty("error");
    expect(mockDb.category.delete).not.toHaveBeenCalled();
  });
});

describe("updateUser", () => {
  it("writes only role, tier and pro membership", async () => {
    await updateUser(
      "u2",
      smuggle({ role: "SELLER" as const, sellerTier: "GOLD" as const, isProMember: true }, { passwordHash: "x", email: "a@b.c", emailVerified: new Date(), archivedAt: null })
    );
    expect(mockDb.user.update).toHaveBeenCalledWith({
      where: { id: "u2" },
      data: { role: "SELLER", sellerTier: "GOLD", isProMember: true },
    });
  });

  it("refuses an unknown role or tier", async () => {
    expect(await updateUser("u2", { role: "OWNER" as never })).toEqual({ error: "Invalid role." });
    expect(await updateUser("u2", { sellerTier: "DIAMOND" as never })).toEqual({ error: "Invalid seller tier." });
    expect(mockDb.user.update).not.toHaveBeenCalled();
  });

  it("won't let an admin archive themselves", async () => {
    expect(await archiveUser("admin1")).toEqual({ error: "You cannot archive your own account." });
    expect(mockDb.user.update).not.toHaveBeenCalled();
    await archiveUser("u2");
    expect(lastData(mockDb.user.update)).toEqual({ archivedAt: expect.any(Date) });
  });
});

describe("updateBlogPost", () => {
  it("writes only title, excerpt, content and published date", async () => {
    await updateBlogPost("b1", smuggle({ title: "T", excerpt: "E", content: "C", published: true }, { slug: "hijack", authorId: "u9", coverImage: "https://evil/x.jpg" }));
    expect(mockDb.blogPost.update).toHaveBeenCalledWith({
      where: { id: "b1" },
      data: { title: "T", excerpt: "E", content: "C", publishedAt: expect.any(Date) },
    });
  });

  it("unpublishes, and leaves the date alone when published isn't sent", async () => {
    await updateBlogPost("b1", { published: false });
    expect(lastData(mockDb.blogPost.update).publishedAt).toBeNull();
    await updateBlogPost("b1", { title: "T" });
    expect(lastData(mockDb.blogPost.update).publishedAt).toBeUndefined();
  });
});

describe("drops", () => {
  it("toggling writes only isActive", async () => {
    await toggleDropActive("d1", false);
    expect(mockDb.drop.update).toHaveBeenCalledWith({ where: { id: "d1" }, data: { isActive: false } });
  });

  it("featuring a product twice doesn't duplicate it", async () => {
    await addFeaturedProduct("d1", "p1");
    expect(mockDb.dropProduct.upsert).toHaveBeenCalledWith({
      where: { dropId_productId: { dropId: "d1", productId: "p1" } },
      update: {},
      create: { dropId: "d1", productId: "p1" },
    });
  });
});

describe("updateTrendWeights", () => {
  function weights(m: string, s: string, e: string, extra: Record<string, string> = {}) {
    const fd = new FormData();
    for (const [k, v] of Object.entries({ mentionVelocityWeight: m, sentimentWeight: s, engagementWeight: e, ...extra })) fd.set(k, v);
    return fd;
  }

  it("updates the existing config with only the three weights", async () => {
    mockDb.trendWeightConfig.findFirst.mockResolvedValue({ id: "w1" });
    await updateTrendWeights(weights("0.5", "0.3", "0.2", { id: "other", updatedAt: "x" }));
    expect(mockDb.trendWeightConfig.update).toHaveBeenCalledWith({
      where: { id: "w1" },
      data: { mentionVelocityWeight: 0.5, sentimentWeight: 0.3, engagementWeight: 0.2 },
    });
  });

  it("creates the config the first time", async () => {
    mockDb.trendWeightConfig.findFirst.mockResolvedValue(null);
    await updateTrendWeights(weights("1", "1", "1"));
    expect(mockDb.trendWeightConfig.create).toHaveBeenCalledWith({
      data: { mentionVelocityWeight: 1, sentimentWeight: 1, engagementWeight: 1 },
    });
  });

  it("refuses non-numeric weights", async () => {
    expect(await updateTrendWeights(weights("abc", "1", "1"))).toEqual({ error: "Enter valid numeric weights." });
    expect(mockDb.trendWeightConfig.findFirst).not.toHaveBeenCalled();
  });
});

describe("overrideTrendScore", () => {
  it("refuses a bad score or missing product id before reading", async () => {
    expect(await overrideTrendScore("p1", 101, "")).toEqual({ error: "Score must be a number between 0 and 100." });
    expect(await overrideTrendScore("", 50, "")).toEqual({ error: "Pick a product." });
    expect(mockDb.product.findUnique).not.toHaveBeenCalled();
  });
});
