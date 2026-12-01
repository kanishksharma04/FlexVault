import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import type { OrderStatus } from "@prisma/client";
import { auth } from "@/lib/auth";
import { updateTag } from "next/cache";
import { cancelPendingPayout, onOrderDelivered } from "@/lib/business/delivery";
import { updateOrderStatus, resolveDispute } from "../admin-orders";
import { refreshLowestAsk } from "@/lib/business/lowest-ask";

const mockAuth = auth as unknown as Mock;

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    user: { findUnique: vi.fn() },
    order: { findUnique: vi.fn(), updateMany: vi.fn() },
    listing: { findUnique: vi.fn(), update: vi.fn(), updateMany: vi.fn() },
    review: { findUnique: vi.fn(), updateMany: vi.fn() },
    $transaction: vi.fn(),
  },
}));

vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/business/lowest-ask", () => ({ refreshLowestAsk: vi.fn() }));
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn(), updateTag: vi.fn() }));
vi.mock("@/lib/business/delivery", () => ({ onOrderDelivered: vi.fn(), cancelPendingPayout: vi.fn() }));

const adminToken = {
  user: { id: "admin1", role: "ADMIN" as const, sellerTier: "BRONZE", isProMember: false, name: "", email: "" },
};

function signInWithRole(role: string) {
  mockAuth.mockResolvedValue(adminToken);
  mockDb.user.findUnique.mockResolvedValue({ ...adminToken.user, role, archivedAt: null });
}

function mockOrder(status: OrderStatus, openDisputes = 0) {
  mockDb.order.findUnique.mockResolvedValue({
    status,
    listingId: "listing1",
    trackingEvents: [{ status: "PLACED", label: "Order placed", at: "2026-11-01T00:00:00.000Z" }],
    reviews: Array.from({ length: openDisputes }, (_, i) => ({ id: `review${i}` })),
  });
}

function mockReview(reviewStatus: string, orderStatus: OrderStatus) {
  mockDb.review.findUnique.mockResolvedValue({
    status: reviewStatus,
    orderId: "order1",
    order: { status: orderStatus, trackingEvents: [] },
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  signInWithRole("ADMIN");
  mockDb.$transaction.mockImplementation(async (fn: (tx: typeof mockDb) => unknown) => fn(mockDb));
  mockDb.order.updateMany.mockResolvedValue({ count: 1 });
  mockDb.review.updateMany.mockResolvedValue({ count: 1 });
  mockDb.listing.updateMany.mockResolvedValue({ count: 1 });
});

describe("updateOrderStatus", () => {
  it.each(["AUTHENTICATOR", "SELLER", "BUYER"])("rejects a %s", async (role) => {
    signInWithRole(role);
    expect(await updateOrderStatus("order1", "SHIPPED")).toEqual({ error: "Not authorized." });
    expect(mockDb.order.updateMany).not.toHaveBeenCalled();
  });

  it("rejects a status that isn't an OrderStatus", async () => {
    const result = await updateOrderStatus("order1", "REFUNDED" as OrderStatus);
    expect(result.error).toMatch(/unknown order status/i);
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });

  it("rejects a missing order", async () => {
    mockDb.order.findUnique.mockResolvedValue(null);
    expect(await updateOrderStatus("order1", "SHIPPED")).toEqual({ error: "Order not found." });
  });

  it.each<[OrderStatus, OrderStatus]>([
    ["PLACED", "SHIPPED"],
    ["PLACED", "DELIVERED"],
    ["SHIPPED", "CANCELLED"],
    ["DELIVERED", "RETURNED"],
    ["CANCELLED", "PLACED"],
    ["RETURNED", "DELIVERED"],
  ])("rejects %s -> %s", async (from, to) => {
    mockOrder(from);
    const result = await updateOrderStatus("order1", to);
    expect(result.error).toMatch(/can't move/i);
    expect(mockDb.order.updateMany).not.toHaveBeenCalled();
  });

  it("applies an allowed transition conditionally and appends a tracking event", async () => {
    mockOrder("AUTHENTICATED");

    expect(await updateOrderStatus("order1", "SHIPPED")).toEqual({ success: true });
    expect(updateTag).not.toHaveBeenCalled(); // nothing public changed

    expect(mockDb.order.updateMany).toHaveBeenCalledWith({
      where: { id: "order1", status: "AUTHENTICATED" },
      data: {
        status: "SHIPPED",
        trackingEvents: [
          expect.objectContaining({ status: "PLACED" }),
          expect.objectContaining({ status: "SHIPPED", label: "Status updated to SHIPPED by admin" }),
        ],
      },
    });
    expect(mockDb.listing.update).not.toHaveBeenCalled();
    expect(mockDb.listing.updateMany).not.toHaveBeenCalled();
  });

  it("records the seller's payout when an order is delivered", async () => {
    mockOrder("SHIPPED");
    expect(await updateOrderStatus("order1", "DELIVERED")).toEqual({ success: true });
    expect(onOrderDelivered).toHaveBeenCalledWith(mockDb, "order1");
    expect(cancelPendingPayout).not.toHaveBeenCalled();
  });

  it("cancels the unpaid payout when a disputed order is returned", async () => {
    mockOrder("DISPUTED");
    expect(await updateOrderStatus("order1", "RETURNED")).toEqual({ success: true });
    expect(cancelPendingPayout).toHaveBeenCalledWith(mockDb, "order1");
    expect(onOrderDelivered).not.toHaveBeenCalled();
  });

  it("touches no payout on other transitions", async () => {
    mockOrder("AUTHENTICATED");
    await updateOrderStatus("order1", "SHIPPED");
    expect(onOrderDelivered).not.toHaveBeenCalled();
    expect(cancelPendingPayout).not.toHaveBeenCalled();
  });

  it("records no payout when the order changed in between", async () => {
    mockOrder("SHIPPED");
    mockDb.order.updateMany.mockResolvedValue({ count: 0 });
    await updateOrderStatus("order1", "DELIVERED");
    expect(onOrderDelivered).not.toHaveBeenCalled();
  });

  it("fails cleanly when another admin changed the order first", async () => {
    mockOrder("PLACED");
    mockDb.order.updateMany.mockResolvedValue({ count: 0 });

    const result = await updateOrderStatus("order1", "AUTHENTICATED");
    expect(result.error).toMatch(/changed by someone else/i);
  });

  it("sends disputed orders with an open dispute through resolveDispute", async () => {
    mockOrder("DISPUTED", 1);
    const result = await updateOrderStatus("order1", "RETURNED");
    expect(result.error).toMatch(/resolve the open dispute/i);
    expect(mockDb.order.updateMany).not.toHaveBeenCalled();
  });

  describe("cancelling returns the stock", () => {
    it("relists a sold-out listing with one unit", async () => {
      mockOrder("PLACED");
      mockDb.listing.findUnique.mockResolvedValue({ productId: "product1", status: "SOLD", quantity: 0, archivedAt: null });

      expect(await updateOrderStatus("order1", "CANCELLED")).toEqual({ success: true });

      expect(mockDb.listing.updateMany).toHaveBeenCalledWith({
        where: { id: "listing1", status: "SOLD" },
        data: { quantity: 1, status: "ACTIVE" },
      });
      // Back on sale, so the product's lowest ask may drop.
      expect(refreshLowestAsk).toHaveBeenCalledWith("product1", expect.anything());
      expect(updateTag).toHaveBeenCalledWith("catalog");
    });

    it("doesn't double count a listing sold before quantity was tracked", async () => {
      mockOrder("AUTHENTICATED");
      mockDb.listing.findUnique.mockResolvedValue({ status: "SOLD", quantity: 1, archivedAt: null });

      await updateOrderStatus("order1", "CANCELLED");

      expect(mockDb.listing.updateMany).toHaveBeenCalledWith({
        where: { id: "listing1", status: "SOLD" },
        data: { quantity: 1, status: "ACTIVE" },
      });
    });

    it("adds the unit back to a listing that is still on sale", async () => {
      mockOrder("PLACED");
      mockDb.listing.findUnique.mockResolvedValue({ status: "ACTIVE", quantity: 3, archivedAt: null });

      await updateOrderStatus("order1", "CANCELLED");

      expect(mockDb.listing.update).toHaveBeenCalledWith({
        where: { id: "listing1" },
        data: { quantity: { increment: 1 } },
      });
      expect(mockDb.listing.updateMany).not.toHaveBeenCalled();
    });

    it("doesn't relist an archived listing", async () => {
      mockOrder("PLACED");
      mockDb.listing.findUnique.mockResolvedValue({ status: "SOLD", quantity: 0, archivedAt: new Date() });

      await updateOrderStatus("order1", "CANCELLED");

      expect(mockDb.listing.updateMany).toHaveBeenCalledWith({
        where: { id: "listing1", status: "SOLD" },
        data: { quantity: 1 },
      });
    });
  });
});

describe("resolveDispute", () => {
  it("rejects non-admins", async () => {
    signInWithRole("AUTHENTICATOR");
    expect(await resolveDispute("review1", "RESOLVED_BUYER", "Fake")).toEqual({ error: "Not authorized." });
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });

  it("rejects an unknown resolution and an empty note", async () => {
    expect((await resolveDispute("review1", "RESOLVED_NOBODY" as "RESOLVED_BUYER", "x")).error).toMatch(/resolution/i);
    expect((await resolveDispute("review1", "RESOLVED_BUYER", "   ")).error).toMatch(/note/i);
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });

  it.each([["OPEN"], ["UNDER_REVIEW"]])("refunds the buyer on a %s dispute in one transaction", async (status) => {
    mockReview(status, "DISPUTED");

    expect(await resolveDispute("review1", "RESOLVED_BUYER", "Counterfeit stitching")).toEqual({ success: true });

    expect(mockDb.$transaction).toHaveBeenCalledTimes(1);
    expect(mockDb.review.updateMany).toHaveBeenCalledWith({
      where: { id: "review1", status: { in: ["OPEN", "UNDER_REVIEW"] } },
      data: expect.objectContaining({ status: "RESOLVED_BUYER", resolution: "Counterfeit stitching", refundIssued: true }),
    });
    expect(mockDb.order.updateMany).toHaveBeenCalledWith({
      where: { id: "order1", status: "DISPUTED" },
      data: expect.objectContaining({ status: "RETURNED" }),
    });
    expect(cancelPendingPayout).toHaveBeenCalledWith(mockDb, "order1");
    expect(onOrderDelivered).not.toHaveBeenCalled();
  });

  it("upholds the seller by marking the order delivered", async () => {
    mockReview("OPEN", "DISPUTED");

    await resolveDispute("review1", "RESOLVED_SELLER", "Genuine");

    expect(mockDb.review.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({ data: expect.objectContaining({ status: "RESOLVED_SELLER", refundIssued: false }) })
    );
    expect(mockDb.order.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({ data: expect.objectContaining({ status: "DELIVERED" }) })
    );
    // Releases the held payout, or records one if the dispute came before delivery.
    expect(onOrderDelivered).toHaveBeenCalledWith(mockDb, "order1");
    expect(cancelPendingPayout).not.toHaveBeenCalled();
  });

  it.each([["RESOLVED_BUYER"], ["RESOLVED_SELLER"]])("rejects a dispute already %s", async (status) => {
    mockReview(status, "DISPUTED");
    const result = await resolveDispute("review1", "RESOLVED_BUYER", "Again");
    expect(result.error).toMatch(/already been resolved/i);
    expect(mockDb.review.updateMany).not.toHaveBeenCalled();
    expect(mockDb.order.updateMany).not.toHaveBeenCalled();
  });

  it.each<[OrderStatus]>([["SHIPPED"], ["DELIVERED"], ["RETURNED"], ["CANCELLED"]])(
    "rejects when the order is %s rather than DISPUTED",
    async (orderStatus) => {
      mockReview("OPEN", orderStatus);
      const result = await resolveDispute("review1", "RESOLVED_BUYER", "Refund");
      expect(result.error).toMatch(/only disputed orders/i);
      expect(mockDb.review.updateMany).not.toHaveBeenCalled();
    }
  );

  it("rolls back when another admin resolved the dispute first", async () => {
    mockReview("OPEN", "DISPUTED");
    mockDb.review.updateMany.mockResolvedValue({ count: 0 });

    const result = await resolveDispute("review1", "RESOLVED_BUYER", "Refund");

    expect(result.error).toMatch(/already been resolved/i);
    expect(mockDb.order.updateMany).not.toHaveBeenCalled();
  });

  it("rolls back the review update when the order moved on", async () => {
    mockReview("OPEN", "DISPUTED");
    mockDb.order.updateMany.mockResolvedValue({ count: 0 });

    const result = await resolveDispute("review1", "RESOLVED_BUYER", "Refund");

    // The thrown error aborts the transaction, so the review update is undone.
    expect(result.error).toMatch(/only disputed orders/i);
  });
});
