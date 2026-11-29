import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import type { OrderStatus } from "@prisma/client";
import { auth } from "@/lib/auth";
import { markShipped } from "../seller-orders";

const mockAuth = auth as unknown as Mock;

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    user: { findUnique: vi.fn() },
    order: { findUnique: vi.fn(), updateMany: vi.fn() },
    $transaction: vi.fn(),
  },
}));

vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));

function signInAs(role: string | null, id = "seller1") {
  const user = { id, role, sellerTier: "BRONZE", isProMember: false, name: "", email: "" };
  mockAuth.mockResolvedValue(role ? { user } : null);
  mockDb.user.findUnique.mockResolvedValue(role ? { ...user, archivedAt: null } : null);
}

function mockOrder(status: OrderStatus, { sellerId = "seller1", addressId = "addr1" as string | null } = {}) {
  mockDb.order.findUnique.mockResolvedValue({
    status,
    addressId,
    trackingEvents: [{ status: "AUTHENTICATED", label: "Authenticated", at: "2026-11-20T00:00:00.000Z" }],
    listing: { sellerId },
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  signInAs("SELLER");
  mockDb.$transaction.mockImplementation(async (fn: (tx: typeof mockDb) => unknown) => fn(mockDb));
  mockDb.order.updateMany.mockResolvedValue({ count: 1 });
  mockOrder("AUTHENTICATED");
});

describe("markShipped", () => {
  it.each([[null], ["BUYER"], ["AUTHENTICATOR"]])("rejects a %s user", async (role) => {
    signInAs(role);
    expect((await markShipped("order1")).error).toMatch(/only sellers/i);
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });

  it("ships the seller's own authenticated order and records the tracking number", async () => {
    expect(await markShipped("order1", "  DTDC-12345  ")).toEqual({ success: true });

    expect(mockDb.order.updateMany).toHaveBeenCalledWith({
      where: { id: "order1", status: "AUTHENTICATED" },
      data: {
        status: "SHIPPED",
        trackingEvents: [
          expect.objectContaining({ status: "AUTHENTICATED" }),
          expect.objectContaining({ status: "SHIPPED", label: "Shipped by the seller, tracking number DTDC-12345" }),
        ],
      },
    });
  });

  it("ships without a tracking number", async () => {
    await markShipped("order1");
    expect(mockDb.order.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          trackingEvents: expect.arrayContaining([expect.objectContaining({ label: "Shipped by the seller" })]),
        }),
      })
    );
  });

  it("hides another seller's order", async () => {
    mockOrder("AUTHENTICATED", { sellerId: "seller2" });
    expect(await markShipped("order1")).toEqual({ error: "Order not found." });
    expect(mockDb.order.updateMany).not.toHaveBeenCalled();
  });

  it("doesn't let an admin ship someone else's order through the seller action", async () => {
    signInAs("ADMIN", "admin1");
    expect(await markShipped("order1")).toEqual({ error: "Order not found." });
  });

  it("rejects a missing order", async () => {
    mockDb.order.findUnique.mockResolvedValue(null);
    expect(await markShipped("order1")).toEqual({ error: "Order not found." });
  });

  it.each<[OrderStatus]>([["PLACED"], ["SHIPPED"], ["DELIVERED"], ["DISPUTED"], ["CANCELLED"], ["RETURNED"]])(
    "rejects a %s order",
    async (status) => {
      mockOrder(status);
      expect((await markShipped("order1")).error).toMatch(/only authenticated orders/i);
      expect(mockDb.order.updateMany).not.toHaveBeenCalled();
    }
  );

  it("waits for the buyer's address", async () => {
    mockOrder("AUTHENTICATED", { addressId: null });
    expect((await markShipped("order1")).error).toMatch(/hasn't added a shipping address/i);
    expect(mockDb.order.updateMany).not.toHaveBeenCalled();
  });

  it.each([["abc"], ["has spaces 123"], ["x".repeat(41)], ["<script>"]])("rejects tracking number %j", async (tracking) => {
    expect((await markShipped("order1", tracking)).error).toMatch(/tracking numbers/i);
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });

  it("fails cleanly when the order changed in between", async () => {
    mockDb.order.updateMany.mockResolvedValue({ count: 0 });
    expect((await markShipped("order1")).error).toMatch(/changed by someone else/i);
  });
});
