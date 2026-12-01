import { describe, it, expect, vi, beforeEach } from "vitest";
import { refreshLowestAsk } from "../lowest-ask";

const { mockDb } = vi.hoisted(() => ({ mockDb: { $executeRaw: vi.fn() } }));
vi.mock("@/lib/db", () => ({ db: mockDb }));

const sqlOf = (call: unknown[]) => (call[0] as TemplateStringsArray).join("?").replace(/\s+/g, " ").trim();

beforeEach(() => vi.clearAllMocks());

describe("refreshLowestAsk", () => {
  it("sets lowestAsk to the cheapest ACTIVE listing's price, in one statement", async () => {
    await refreshLowestAsk("product1");

    expect(mockDb.$executeRaw).toHaveBeenCalledTimes(1);
    const call = mockDb.$executeRaw.mock.calls[0];
    expect(sqlOf(call)).toBe(
      'UPDATE "Product" SET "lowestAsk" = ( SELECT MIN("price") FROM "Listing" WHERE "productId" = ? AND "status" = \'ACTIVE\' ) WHERE "id" = ?'
    );
    // Both placeholders are bound parameters, never spliced into the SQL.
    expect(call.slice(1)).toEqual(["product1", "product1"]);
  });

  it("runs on the caller's transaction when given one", async () => {
    const tx = { $executeRaw: vi.fn() };
    await refreshLowestAsk("product2", tx as never);

    expect(tx.$executeRaw).toHaveBeenCalledTimes(1);
    expect(tx.$executeRaw.mock.calls[0].slice(1)).toEqual(["product2", "product2"]);
    expect(mockDb.$executeRaw).not.toHaveBeenCalled();
  });
});
