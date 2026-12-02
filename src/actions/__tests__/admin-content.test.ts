import { describe, it, expect, vi, beforeEach } from "vitest";
import { assertAdmin } from "@/lib/auth-guards";
import { createCategory } from "../admin-categories";
import { createDrop } from "../admin-drops";
import { createBlogPost } from "../admin-blog";

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    category: { findUnique: vi.fn(), create: vi.fn() },
    drop: { create: vi.fn() },
    blogPost: { create: vi.fn() },
  },
}));
vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth-guards", () => ({ assertAdmin: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn(), updateTag: vi.fn() }));

function form(fields: Record<string, string>) {
  const fd = new FormData();
  for (const [k, v] of Object.entries(fields)) fd.set(k, v);
  return fd;
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(assertAdmin).mockResolvedValue({ id: "admin1", role: "ADMIN" } as Awaited<ReturnType<typeof assertAdmin>>);
  mockDb.category.findUnique.mockResolvedValue(null);
});

describe("createCategory", () => {
  it("creates it with a slug from the name, defaulting to phase 1 at the top level", async () => {
    expect(await createCategory({}, form({ name: "  Trading Cards ", slug: "hijack", id: "x" }))).toEqual({ success: true });
    expect(mockDb.category.create).toHaveBeenCalledWith({ data: { name: "Trading Cards", slug: "trading-cards", phase: "PHASE_1", parentId: null } });
  });

  it("files it under a parent when one is picked", async () => {
    await createCategory({}, form({ name: "Jordans", phase: "PHASE_2", parentId: "c1" }));
    expect(mockDb.category.create).toHaveBeenCalledWith({ data: { name: "Jordans", slug: "jordans", phase: "PHASE_2", parentId: "c1" } });
  });

  it("refuses a blank name, an unknown phase, or a name that's already taken", async () => {
    expect(await createCategory({}, form({ name: " " }))).toEqual({ error: "Name is required." });
    expect(await createCategory({}, form({ name: "X", phase: "PHASE_9" }))).toEqual({ error: "Select a valid phase." });
    mockDb.category.findUnique.mockResolvedValue({ id: "c1" });
    expect(await createCategory({}, form({ name: "Sneakers" }))).toEqual({ error: "A category with that name already exists." });
    expect(mockDb.category.create).not.toHaveBeenCalled();
  });
});

describe("createDrop", () => {
  it("creates an active drop with placeholder art, counting down to its date", async () => {
    expect(await createDrop({}, form({ title: "Monsoon Heat", dropDate: "2026-12-20T18:00", isActive: "false", coverImage: "https://evil/x.jpg" }))).toEqual({ success: true });
    const { data } = mockDb.drop.create.mock.calls[0][0];
    expect(data).toMatchObject({
      title: "Monsoon Heat",
      description: "Monsoon Heat — curated by the Flex Vault team.",
      dropDate: new Date("2026-12-20T18:00"),
      countdownTarget: new Date("2026-12-20T18:00"),
      isActive: true,
    });
    expect(data.slug).toMatch(/^monsoon-heat-\d+$/);
    expect(data.coverImage).toMatch(/^data:image\/svg\+xml;base64,/);
  });

  it("refuses a missing title or date, or a date it can't read", async () => {
    expect(await createDrop({}, form({ title: "X" }))).toEqual({ error: "Title and drop date are required." });
    expect(await createDrop({}, form({ dropDate: "2026-12-20" }))).toEqual({ error: "Title and drop date are required." });
    expect(await createDrop({}, form({ title: "X", dropDate: "someday" }))).toEqual({ error: "Enter a valid drop date." });
    expect(mockDb.drop.create).not.toHaveBeenCalled();
  });
});

describe("createBlogPost", () => {
  const post = { title: "Hello", excerpt: "Short", content: "Long" };

  it("credits the signed-in admin and publishes only when ticked", async () => {
    await createBlogPost({}, form({ ...post, authorId: "someone-else" }));
    expect(mockDb.blogPost.create.mock.calls[0][0].data).toMatchObject({ ...post, authorId: "admin1", publishedAt: null });

    await createBlogPost({}, form({ ...post, publish: "on" }));
    expect(mockDb.blogPost.create.mock.calls[1][0].data.publishedAt).toBeInstanceOf(Date);
  });

  it("requires a title, excerpt and content", async () => {
    for (const missing of ["title", "excerpt", "content"]) {
      expect(await createBlogPost({}, form({ ...post, [missing]: " " }))).toEqual({ error: "Title, excerpt, and content are required." });
    }
    expect(mockDb.blogPost.create).not.toHaveBeenCalled();
  });
});
