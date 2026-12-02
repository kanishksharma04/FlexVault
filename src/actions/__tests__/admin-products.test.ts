import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { assertAdmin } from "@/lib/auth-guards";
import { updateTag } from "next/cache";
import { createProduct, updateProduct, updateProductImages } from "../admin-products";
import { placeholderImagesFor } from "@/lib/product-images";

const { mockDb } = vi.hoisted(() => ({
  mockDb: { product: { create: vi.fn(), update: vi.fn(), findUnique: vi.fn() } },
}));
vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth-guards", () => ({ assertAdmin: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn(), updateTag: vi.fn() }));

const mockAssertAdmin = assertAdmin as unknown as Mock;
const SCORE_ERROR = { error: "Score must be a number between 0 and 100." };

function form(fields: Record<string, string>) {
  const fd = new FormData();
  for (const [k, v] of Object.entries(fields)) fd.set(k, v);
  return fd;
}
const product = (score?: string) => form({ name: "New", brand: "B", categoryId: "c1", ...(score === undefined ? {} : { baseTrendScore: score }) });

beforeEach(() => {
  vi.clearAllMocks();
  mockAssertAdmin.mockResolvedValue({ id: "admin1", role: "ADMIN" });
});

describe("updateProduct trend score", () => {
  it("saves a fractional score (the recompute job writes them)", async () => {
    expect(await updateProduct("p1", { baseTrendScore: 71.7 })).toEqual({ success: true });
    expect(mockDb.product.update).toHaveBeenCalledWith({ where: { id: "p1" }, data: { baseTrendScore: 71.7 } });
  });

  it.each([150, -1, NaN])("refuses %s without writing", async (score) => {
    expect(await updateProduct("p1", { baseTrendScore: score })).toEqual(SCORE_ERROR);
    expect(mockDb.product.update).not.toHaveBeenCalled();
  });
});

describe("createProduct trend score", () => {
  it("saves a fractional score", async () => {
    expect(await createProduct({}, product("62.5"))).toEqual({ success: true });
    expect(mockDb.product.create).toHaveBeenCalledWith({ data: expect.objectContaining({ baseTrendScore: 62.5 }) });
  });

  it("starts at 50 when left empty", async () => {
    expect(await createProduct({}, product(""))).toEqual({ success: true });
    expect(await createProduct({}, product())).toEqual({ success: true });
    for (const [call] of mockDb.product.create.mock.calls) expect(call.data.baseTrendScore).toBe(50);
  });

  it.each(["101", "-5", "abc"])("refuses %s without writing", async (score) => {
    expect(await createProduct({}, product(score))).toEqual(SCORE_ERROR);
    expect(mockDb.product.create).not.toHaveBeenCalled();
  });
});

describe("updateProductImages", () => {
  const UPLOAD = "/uploads/3f2b8c1e-4d5a-4b6c-8d7e-9f0a1b2c3d4e.jpg";
  const UPLOAD_2 = "/uploads/0a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d.webp";
  const existing = { slug: "nike-air-max-97-1234", name: "Nike Air Max 97", brand: "Nike", images: ["data:image/svg+xml;base64,AAA"] };

  beforeEach(() => {
    vi.stubEnv("BLOB_READ_WRITE_TOKEN", "");
    mockDb.product.findUnique.mockResolvedValue(existing);
  });

  it("refuses non-admins before reading anything", async () => {
    mockAssertAdmin.mockResolvedValue(null);
    expect(await updateProductImages("p1", [UPLOAD])).toEqual({ error: "Not authorized." });
    expect(mockDb.product.findUnique).not.toHaveBeenCalled();
    expect(mockDb.product.update).not.toHaveBeenCalled();
  });

  it("saves uploaded photos in order, writing only the images field", async () => {
    expect(await updateProductImages("p1", [UPLOAD_2, UPLOAD, existing.images[0]])).toEqual({ success: true });
    expect(mockDb.product.update).toHaveBeenCalledWith({
      where: { id: "p1" },
      data: { images: [UPLOAD_2, UPLOAD, existing.images[0]] },
    });
    expect(updateTag).toHaveBeenCalledWith("catalog");
    expect(updateTag).toHaveBeenCalledWith("product:nike-air-max-97-1234");
  });

  it("drops duplicate entries", async () => {
    await updateProductImages("p1", [UPLOAD, UPLOAD]);
    expect(mockDb.product.update).toHaveBeenCalledWith({ where: { id: "p1" }, data: { images: [UPLOAD] } });
  });

  it.each([
    ["a retailer CDN", "https://images.stockx.com/a.jpg"],
    ["a new data: URL", "data:image/svg+xml;base64,PHN2Zz4="],
    ["a path outside /uploads", "/images/blog-top-5-drops.jpg"],
    ["an upload path trick", "/uploads/../../etc/passwd"],
  ])("refuses %s", async (_label, url) => {
    expect(await updateProductImages("p1", [UPLOAD, url])).toEqual({
      error: "Photos must be uploaded here, not linked from another site.",
    });
    expect(mockDb.product.update).not.toHaveBeenCalled();
  });

  it("restores the placeholders when every photo is removed", async () => {
    await updateProductImages("p1", []);
    expect(mockDb.product.update).toHaveBeenCalledWith({
      where: { id: "p1" },
      data: { images: placeholderImagesFor(existing) },
    });
  });

  it.each([
    ["not an array", "x"],
    ["non-string entries", [UPLOAD, 3]],
  ])("refuses a list that is %s", async (_label, images) => {
    expect(await updateProductImages("p1", images)).toEqual({ error: "Invalid photo list." });
    expect(mockDb.product.update).not.toHaveBeenCalled();
  });

  it("caps the number of photos", async () => {
    const many = Array.from({ length: 9 }, (_, i) => `/uploads/3f2b8c1e-4d5a-4b6c-8d7e-9f0a1b2c3d4${i}.jpg`);
    expect(await updateProductImages("p1", many)).toEqual({ error: "A product can have up to 8 photos." });
    expect(mockDb.product.update).not.toHaveBeenCalled();
  });

  it("reports a missing product", async () => {
    mockDb.product.findUnique.mockResolvedValue(null);
    expect(await updateProductImages("nope", [UPLOAD])).toEqual({ error: "Product not found." });
    expect(mockDb.product.update).not.toHaveBeenCalled();
  });
});
