import { describe, it, expect, vi, beforeEach, afterEach, type Mock } from "vitest";
import type { OrderStatus } from "@prisma/client";
import { auth } from "@/lib/auth";
import { onOrderDelivered } from "@/lib/business/delivery";
import { addOrderAddress, confirmDelivery, openDispute } from "../buyer-orders";

const mockAuth = auth as unknown as Mock;

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    user: { findUnique: vi.fn() },
    address: { create: vi.fn() },
    order: { findUnique: vi.fn(), updateMany: vi.fn() },
    review: { create: vi.fn() },
    $transaction: vi.fn(),
  },
}));

vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));
vi.mock("@/lib/business/delivery", () => ({ onOrderDelivered: vi.fn() }));

const buyer = { id: "buyer1", role: "BUYER", sellerTier: "BRONZE", isProMember: false, name: "Asha", email: "" };

const ADDRESS = {
  fullName: "Aditya Sharma",
  line1: "221B Residency Road",
  line2: "",
  city: "Bengaluru",
  state: "Karnataka",
  pincode: "560001",
  phone: "9876543210",
};

function formData(entries: Record<string, string>) {
  const fd = new FormData();
  for (const [key, value] of Object.entries(entries)) fd.set(key, value);
  return fd;
}

function signInAs(user: typeof buyer | null) {
  mockAuth.mockResolvedValue(user ? { user } : null);
  mockDb.user.findUnique.mockResolvedValue(user ? { ...user, archivedAt: null } : null);
}

beforeEach(() => {
  vi.clearAllMocks();
  signInAs(buyer);
  mockDb.$transaction.mockImplementation(async (fn: (tx: typeof mockDb) => unknown) => fn(mockDb));
  mockDb.address.create.mockResolvedValue({ id: "addr1" });
  mockDb.order.updateMany.mockResolvedValue({ count: 1 });
});

describe("addOrderAddress", () => {
  it("requires login", async () => {
    signInAs(null);
    expect((await addOrderAddress("order1", {}, formData(ADDRESS))).error).toMatch(/log in/i);
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });

  it("saves the address and attaches it only to the buyer's own address-less, unshipped order", async () => {
    const result = await addOrderAddress("order1", {}, formData({ ...ADDRESS, userId: "someone-else", isDefault: "true" }));

    expect(result).toEqual({ success: true });
    // Only whitelisted fields are written, with the signed-in user as owner.
    expect(mockDb.address.create).toHaveBeenCalledWith({
      data: { userId: "buyer1", ...ADDRESS, line2: null },
    });
    expect(mockDb.order.updateMany).toHaveBeenCalledWith({
      where: { id: "order1", buyerId: "buyer1", addressId: null, status: { in: ["PLACED", "AUTHENTICATED"] } },
      data: { addressId: "addr1" },
    });
  });

  it("rolls back when the order isn't theirs, already has an address, or has shipped", async () => {
    mockDb.order.updateMany.mockResolvedValue({ count: 0 });
    const result = await addOrderAddress("order1", {}, formData(ADDRESS));
    expect(result.error).toMatch(/can't take a new address/i);
  });

  it.each([
    ["a bad pincode", { pincode: "5600" }, /pincode/i],
    ["a bad phone number", { phone: "12345" }, /phone/i],
    ["a missing city", { city: "  " }, /city/i],
  ])("rejects %s", async (_label, change, message) => {
    const result = await addOrderAddress("order1", {}, formData({ ...ADDRESS, ...change }));
    expect(result.error).toMatch(message);
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });
});

const NOW = new Date("2026-11-29T06:00:00.000Z");
const daysAgo = (days: number) => new Date(NOW.getTime() - days * 86_400_000).toISOString();

function mockOrder(
  status: OrderStatus,
  { buyerId = "buyer1", deliveredDaysAgo, disputes = 0 }: { buyerId?: string; deliveredDaysAgo?: number; disputes?: number } = {}
) {
  const trackingEvents: { status: string; label: string; at: string }[] = [
    { status: "SHIPPED", label: "Shipped by the seller", at: daysAgo(10) },
  ];
  if (deliveredDaysAgo !== undefined) trackingEvents.push({ status: "DELIVERED", label: "Delivered", at: daysAgo(deliveredDaysAgo) });
  mockDb.order.findUnique.mockResolvedValue({ buyerId, status, trackingEvents, _count: { reviews: disputes } });
}

describe("confirmDelivery", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(NOW);
    mockOrder("SHIPPED");
  });
  afterEach(() => vi.useRealTimers());

  it("requires login", async () => {
    signInAs(null);
    expect((await confirmDelivery("order1")).error).toMatch(/log in/i);
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });

  it("marks the buyer's shipped order delivered and records the payout in the same transaction", async () => {
    expect(await confirmDelivery("order1")).toEqual({ success: true });

    expect(mockDb.order.updateMany).toHaveBeenCalledWith({
      where: { id: "order1", buyerId: "buyer1", status: "SHIPPED" },
      data: {
        status: "DELIVERED",
        trackingEvents: [
          expect.objectContaining({ status: "SHIPPED" }),
          { status: "DELIVERED", label: "Delivery confirmed by the buyer", at: NOW.toISOString() },
        ],
      },
    });
    expect(onOrderDelivered).toHaveBeenCalledWith(mockDb, "order1", NOW);
  });

  it("hides another buyer's order", async () => {
    mockOrder("SHIPPED", { buyerId: "buyer2" });
    expect(await confirmDelivery("order1")).toEqual({ error: "Order not found." });
    expect(mockDb.order.updateMany).not.toHaveBeenCalled();
    expect(onOrderDelivered).not.toHaveBeenCalled();
  });

  it.each<[OrderStatus]>([["PLACED"], ["AUTHENTICATED"], ["DELIVERED"], ["DISPUTED"], ["CANCELLED"], ["RETURNED"]])(
    "rejects a %s order",
    async (status) => {
      mockOrder(status);
      expect((await confirmDelivery("order1")).error).toMatch(/only shipped orders/i);
      expect(mockDb.order.updateMany).not.toHaveBeenCalled();
    }
  );

  it("doesn't record a payout when the order changed in between", async () => {
    mockDb.order.updateMany.mockResolvedValue({ count: 0 });
    expect((await confirmDelivery("order1")).error).toMatch(/changed by someone else/i);
    expect(onOrderDelivered).not.toHaveBeenCalled();
  });
});

describe("openDispute", () => {
  const REASON = "  The serial number doesn't match the box.  ";

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(NOW);
    mockOrder("SHIPPED");
  });
  afterEach(() => vi.useRealTimers());

  it("requires login", async () => {
    signInAs(null);
    expect((await openDispute("order1", REASON)).error).toMatch(/log in/i);
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });

  it.each([
    ["too short", "Fake", /at least 10/i],
    ["too long", "x".repeat(1001), /under 1000/i],
    ["blank", "          ", /at least 10/i],
  ])("rejects a reason that is %s", async (_label, reason, message) => {
    expect((await openDispute("order1", reason)).error).toMatch(message);
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });

  it("disputes a shipped order and opens a review for the admins", async () => {
    expect(await openDispute("order1", REASON)).toEqual({ success: true });

    expect(mockDb.order.updateMany).toHaveBeenCalledWith({
      where: { id: "order1", buyerId: "buyer1", status: "SHIPPED" },
      data: {
        status: "DISPUTED",
        trackingEvents: [
          expect.objectContaining({ status: "SHIPPED" }),
          { status: "DISPUTED", label: "Dispute opened by the buyer", at: NOW.toISOString() },
        ],
      },
    });
    expect(mockDb.review.create).toHaveBeenCalledWith({
      data: { orderId: "order1", raisedById: "buyer1", reason: REASON.trim(), status: "OPEN" },
    });
  });

  it("disputes a delivered order within 7 days", async () => {
    mockOrder("DELIVERED", { deliveredDaysAgo: 6 });
    expect(await openDispute("order1", REASON)).toEqual({ success: true });
    expect(mockDb.order.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({ where: { id: "order1", buyerId: "buyer1", status: "DELIVERED" } })
    );
  });

  it("refuses a delivered order after 7 days", async () => {
    mockOrder("DELIVERED", { deliveredDaysAgo: 8 });
    expect((await openDispute("order1", REASON)).error).toMatch(/within 7 days of delivery/i);
    expect(mockDb.order.updateMany).not.toHaveBeenCalled();
    expect(mockDb.review.create).not.toHaveBeenCalled();
  });

  it("allows only one dispute per order", async () => {
    mockOrder("DELIVERED", { deliveredDaysAgo: 1, disputes: 1 });
    expect((await openDispute("order1", REASON)).error).toMatch(/already been raised/i);
    expect(mockDb.order.updateMany).not.toHaveBeenCalled();
  });

  it("hides another buyer's order", async () => {
    mockOrder("SHIPPED", { buyerId: "buyer2" });
    expect(await openDispute("order1", REASON)).toEqual({ error: "Order not found." });
    expect(mockDb.review.create).not.toHaveBeenCalled();
  });

  it.each<[OrderStatus]>([["PLACED"], ["AUTHENTICATED"], ["DISPUTED"], ["CANCELLED"], ["RETURNED"]])(
    "rejects a %s order",
    async (status) => {
      mockOrder(status);
      expect((await openDispute("order1", REASON)).error).toMatch(/only shipped or recently delivered/i);
      expect(mockDb.review.create).not.toHaveBeenCalled();
    }
  );

  it("doesn't open a review when the order changed in between", async () => {
    mockDb.order.updateMany.mockResolvedValue({ count: 0 });
    expect((await openDispute("order1", REASON)).error).toMatch(/changed by someone else/i);
    expect(mockDb.review.create).not.toHaveBeenCalled();
  });
});
