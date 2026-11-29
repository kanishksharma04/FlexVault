import { describe, it, expect, vi, beforeEach } from "vitest";
import type { Prisma } from "@prisma/client";
import { cancelPendingPayout, onOrderDelivered, promoteSellerIfEarned } from "../delivery";
import { toPaise } from "@/lib/money";

const tx = {
  order: { findUniqueOrThrow: vi.fn(), count: vi.fn() },
  payout: { upsert: vi.fn(), deleteMany: vi.fn() },
  user: { updateMany: vi.fn() },
  $queryRaw: vi.fn(),
};
const asTx = tx as unknown as Prisma.TransactionClient;

const DELIVERED = new Date("2026-11-29T06:00:00.000Z");

/** The seller's current tier (read under a row lock) and DELIVERED sales. */
function mockSeller(sellerTier: string, deliveredSales: number) {
  tx.$queryRaw.mockResolvedValue([{ sellerTier }]);
  tx.order.count.mockResolvedValue(deliveredSales);
}

beforeEach(() => {
  vi.clearAllMocks();
  mockSeller("BRONZE", 1);
});

describe("onOrderDelivered", () => {
  it.each([
    ["BRONZE", 7],
    ["SILVER", 5],
    ["GOLD", 3],
    ["PLATINUM", 1],
  ])("records a %s seller's payout, due %i days after delivery", async (tier, days) => {
    tx.order.findUniqueOrThrow.mockResolvedValue({
      price: toPaise(12_999),
      commissionRate: 0.1,
      listing: { sellerId: "seller1", seller: { sellerTier: tier } },
    });

    await onOrderDelivered(asTx, "order1", DELIVERED);

    expect(tx.payout.upsert).toHaveBeenCalledWith({
      where: { orderId: "order1" },
      create: {
        orderId: "order1",
        sellerId: "seller1",
        // ₹12,999 minus 10% (₹1,299.90) = ₹11,699.10
        amount: 1_169_910,
        status: "PENDING",
        dueAt: new Date(DELIVERED.getTime() + days * 86_400_000),
      },
      // Delivered again after a dispute: the original payout stands.
      update: {},
    });
  });

  it("promotes the seller in the same transaction", async () => {
    tx.order.findUniqueOrThrow.mockResolvedValue({
      price: toPaise(5_000),
      commissionRate: 0.1,
      listing: { sellerId: "seller1", seller: { sellerTier: "BRONZE" } },
    });
    mockSeller("BRONZE", 10);

    await onOrderDelivered(asTx, "order1", DELIVERED);

    // The payout for this sale uses the tier it was made under.
    expect(tx.payout.upsert).toHaveBeenCalledWith(
      expect.objectContaining({ create: expect.objectContaining({ dueAt: new Date(DELIVERED.getTime() + 7 * 86_400_000) }) })
    );
    expect(tx.user.updateMany).toHaveBeenCalledWith({
      where: { id: "seller1", sellerTier: { in: ["BRONZE"] } },
      data: { sellerTier: "SILVER" },
    });
  });
});

describe("promoteSellerIfEarned", () => {
  it("locks the seller's row and counts only their DELIVERED orders", async () => {
    await promoteSellerIfEarned(asTx, "seller1");

    const [sql, ...values] = tx.$queryRaw.mock.calls[0];
    expect(sql.join("?")).toMatch(/SELECT "sellerTier" FROM "User" WHERE "id" = \? FOR UPDATE/);
    expect(values).toEqual(["seller1"]);
    expect(tx.order.count).toHaveBeenCalledWith({ where: { status: "DELIVERED", listing: { sellerId: "seller1" } } });
  });

  it("promotes BRONZE to SILVER on the 10th delivered sale", async () => {
    mockSeller("BRONZE", 10);

    expect(await promoteSellerIfEarned(asTx, "seller1")).toBe("SILVER");
    expect(tx.user.updateMany).toHaveBeenCalledWith({
      where: { id: "seller1", sellerTier: { in: ["BRONZE"] } },
      data: { sellerTier: "SILVER" },
    });
  });

  it("leaves BRONZE alone at 9 delivered sales", async () => {
    mockSeller("BRONZE", 9);
    expect(await promoteSellerIfEarned(asTx, "seller1")).toBeNull();
    expect(tx.user.updateMany).not.toHaveBeenCalled();
  });

  it("keeps an admin-set GOLD seller with 3 sales at GOLD", async () => {
    mockSeller("GOLD", 3);
    expect(await promoteSellerIfEarned(asTx, "seller1")).toBeNull();
    expect(tx.user.updateMany).not.toHaveBeenCalled();
  });

  it("doesn't touch a seller already at the earned tier", async () => {
    mockSeller("SILVER", 49);
    expect(await promoteSellerIfEarned(asTx, "seller1")).toBeNull();
    expect(tx.user.updateMany).not.toHaveBeenCalled();
  });

  it("can skip tiers, but never moves a higher tier down", async () => {
    mockSeller("SILVER", 150);

    expect(await promoteSellerIfEarned(asTx, "seller1")).toBe("PLATINUM");
    expect(tx.user.updateMany).toHaveBeenCalledWith({
      where: { id: "seller1", sellerTier: { in: ["BRONZE", "SILVER", "GOLD"] } },
      data: { sellerTier: "PLATINUM" },
    });
  });

  it("does nothing for a seller that no longer exists", async () => {
    tx.$queryRaw.mockResolvedValue([]);
    expect(await promoteSellerIfEarned(asTx, "seller1")).toBeNull();
    expect(tx.order.count).not.toHaveBeenCalled();
  });
});

describe("cancelPendingPayout", () => {
  it("drops only an unpaid payout", async () => {
    await cancelPendingPayout(asTx, "order1");
    expect(tx.payout.deleteMany).toHaveBeenCalledWith({ where: { orderId: "order1", status: "PENDING" } });
  });
});
