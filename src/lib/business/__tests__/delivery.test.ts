import { describe, it, expect, vi, beforeEach } from "vitest";
import type { Prisma } from "@prisma/client";
import { cancelPendingPayout, onOrderDelivered } from "../delivery";
import { toPaise } from "@/lib/money";

const tx = {
  order: { findUniqueOrThrow: vi.fn() },
  payout: { upsert: vi.fn(), deleteMany: vi.fn() },
};
const asTx = tx as unknown as Prisma.TransactionClient;

const DELIVERED = new Date("2026-11-29T06:00:00.000Z");

beforeEach(() => vi.clearAllMocks());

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
});

describe("cancelPendingPayout", () => {
  it("drops only an unpaid payout", async () => {
    await cancelPendingPayout(asTx, "order1");
    expect(tx.payout.deleteMany).toHaveBeenCalledWith({ where: { orderId: "order1", status: "PENDING" } });
  });
});
