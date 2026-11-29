import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { auth } from "@/lib/auth";
import { addOrderAddress } from "../buyer-orders";

const mockAuth = auth as unknown as Mock;

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    user: { findUnique: vi.fn() },
    address: { create: vi.fn() },
    order: { updateMany: vi.fn() },
    $transaction: vi.fn(),
  },
}));

vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));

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
