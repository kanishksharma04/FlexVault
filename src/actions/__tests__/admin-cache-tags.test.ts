import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { updateTag } from "next/cache";
import { assertAdmin } from "@/lib/auth-guards";
import { archiveProduct, createProduct, updateProduct } from "../admin-products";
import { overrideTrendScore } from "../admin-trends";
import { createCategory, deleteCategory, updateCategory } from "../admin-categories";
import { addFeaturedProduct, createDrop, deleteDrop, removeFeaturedProduct, toggleDropActive } from "../admin-drops";
import { createBlogPost, deleteBlogPost, updateBlogPost } from "../admin-blog";
import { updateUser } from "../admin-users";

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    product: { create: vi.fn(), update: vi.fn(), findUnique: vi.fn(), count: vi.fn() },
    trendScore: { create: vi.fn() },
    category: { create: vi.fn(), update: vi.fn(), delete: vi.fn(), findUnique: vi.fn() },
    drop: { create: vi.fn(), update: vi.fn(), delete: vi.fn() },
    dropProduct: { upsert: vi.fn(), delete: vi.fn() },
    blogPost: { create: vi.fn(), update: vi.fn(), delete: vi.fn() },
    user: { update: vi.fn() },
    $transaction: vi.fn(),
  },
}));
vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth-guards", () => ({ assertAdmin: vi.fn() }));
vi.mock("@/lib/business/trend-job", () => ({ recomputeTrendScores: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn(), updateTag: vi.fn() }));

const mockAssertAdmin = assertAdmin as unknown as Mock;

function form(fields: Record<string, string>) {
  const fd = new FormData();
  for (const [k, v] of Object.entries(fields)) fd.set(k, v);
  return fd;
}

/** The tags the action expired, in call order. */
const expired = () => vi.mocked(updateTag).mock.calls.map(([tag]) => tag);

beforeEach(() => {
  vi.clearAllMocks();
  mockAssertAdmin.mockResolvedValue({ id: "admin1", role: "ADMIN" });
  mockDb.product.findUnique.mockResolvedValue({ archivedAt: null });
  mockDb.product.count.mockResolvedValue(0);
  mockDb.category.findUnique.mockResolvedValue(null);
  mockDb.$transaction.mockResolvedValue([]);
});

describe("product and trend edits expire the catalog and the hype ticker", () => {
  it("after a trend score override", async () => {
    expect(await overrideTrendScore("p1", 88, "Restock hype")).toEqual({ success: true });
    expect(expired()).toEqual(["catalog", "hype-ticker"]);
  });

  it("after a product is renamed", async () => {
    expect(await updateProduct("p1", { name: "New name" })).toEqual({ success: true });
    expect(expired()).toEqual(["catalog", "hype-ticker"]);
  });

  it("after a product is archived", async () => {
    expect(await archiveProduct("p1")).toEqual({ success: true });
    expect(expired()).toEqual(["catalog", "hype-ticker"]);
  });

  it("after a product is created (catalog only: it has no trend score yet)", async () => {
    expect(await createProduct({}, form({ name: "New", brand: "B", categoryId: "c1" }))).toEqual({ success: true });
    expect(expired()).toEqual(["catalog"]);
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

describe("category edits expire the catalog", () => {
  it("on create, update and delete", async () => {
    expect(await createCategory({}, form({ name: "Bags", phase: "PHASE_1" }))).toEqual({ success: true });
    expect(await updateCategory("c1", { name: "Handbags" })).toEqual({ success: true });
    expect(await deleteCategory("c1")).toEqual({ success: true });
    expect(expired()).toEqual(["catalog", "catalog", "catalog"]);
  });

  it("not when a delete is refused", async () => {
    mockDb.product.count.mockResolvedValue(3);
    expect(await deleteCategory("c1")).toHaveProperty("error");
    expect(updateTag).not.toHaveBeenCalled();
  });
});

describe("drop edits expire the drops", () => {
  it("on every change", async () => {
    expect(await createDrop({}, form({ title: "Winter", dropDate: "2026-12-20" }))).toEqual({ success: true });
    await toggleDropActive("d1", false);
    await addFeaturedProduct("d1", "p1");
    await removeFeaturedProduct("dp1");
    await deleteDrop("d1");
    expect(expired()).toEqual(["drops", "drops", "drops", "drops", "drops"]);
  });

  it("not when the admin check fails", async () => {
    mockAssertAdmin.mockResolvedValue(null);
    await toggleDropActive("d1", false);
    expect(updateTag).not.toHaveBeenCalled();
  });
});

describe("blog edits expire the blog", () => {
  it("on create, update and delete", async () => {
    expect(await createBlogPost({}, form({ title: "T", excerpt: "E", content: "C", publish: "on" }))).toEqual({ success: true });
    await updateBlogPost("b1", { published: false });
    await deleteBlogPost("b1");
    expect(expired()).toEqual(["blog", "blog", "blog"]);
  });
});

describe("user edits", () => {
  it("expire the catalog when a seller's tier changes (product pages show it)", async () => {
    expect(await updateUser("u1", { sellerTier: "GOLD" })).toEqual({ success: true });
    expect(expired()).toEqual(["catalog"]);
  });

  it("leave it alone for a role change", async () => {
    expect(await updateUser("u1", { role: "SELLER" })).toEqual({ success: true });
    expect(updateTag).not.toHaveBeenCalled();
  });
});
