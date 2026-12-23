import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { assertAdmin } from "@/lib/auth-guards";
import { createProduct, updateProduct } from "../admin-products";

const { mockDb } = vi.hoisted(() => ({
  mockDb: { product: { create: vi.fn(), update: vi.fn() } },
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
