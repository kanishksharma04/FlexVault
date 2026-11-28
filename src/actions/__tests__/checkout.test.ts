import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { auth } from "@/lib/auth";
import { sendEmail } from "@/lib/email";
import { submitOrder } from "../checkout";
import { toPaise } from "@/lib/money";

// `auth` is typed for both its RSC and middleware-wrapper overloads; the mock
// only needs to stand in for the no-args `() => Promise<Session | null>` form
// actions actually call.
const mockAuth = auth as unknown as Mock;

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    user: { findUnique: vi.fn() },
    listing: {
      findMany: vi.fn(),
      updateMany: vi.fn(),
    },
    address: {
      create: vi.fn(),
    },
    order: {
      create: vi.fn(),
    },
    $transaction: vi.fn(),
  },
}));

vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));
vi.mock("@/lib/email", () => ({ sendEmail: vi.fn() }));

const session = {
  user: { id: "buyer1", role: "BUYER" as const, sellerTier: "BRONZE", isProMember: false, name: "", email: "" },
};

const SHIPPING_FIELDS = {
  fullName: "Aditya Sharma",
  line1: "123 MG Road",
  city: "Bengaluru",
  state: "Karnataka",
  pincode: "560001",
  phone: "9876543210",
};

function formData(entries: Record<string, string | string[]>) {
  const fd = new FormData();
  for (const [key, value] of Object.entries(entries)) {
    for (const v of Array.isArray(value) ? value : [value]) fd.append(key, v);
  }
  return fd;
}

function mockListing(overrides: { price: number; sellerTier: string; isProMember: boolean }) {
  mockDb.listing.findMany.mockResolvedValue([
    {
      id: "l1",
      price: overrides.price,
      seller: { sellerTier: overrides.sellerTier, isProMember: overrides.isProMember },
      product: { name: "Air Jordan 1 Retro" },
    },
  ]);
  mockDb.address.create.mockResolvedValue({ id: "addr1" });
  mockDb.order.create.mockImplementation(({ data }: { data: Record<string, unknown> }) =>
    Promise.resolve({ id: "order1", ...data })
  );
  mockDb.listing.updateMany.mockResolvedValue({ count: 1 });
}

// getCurrentUser() loads the signed-in user from the database, so "signing
// in" means a session *and* a matching, active user row.
function signInAs(s: { user: { id: string } & Record<string, unknown> } | null) {
  mockAuth.mockResolvedValue(s);
  mockDb.user.findUnique.mockResolvedValue(s ? { ...s.user, archivedAt: null } : null);
}

beforeEach(() => {
  vi.clearAllMocks();
  mockDb.$transaction.mockImplementation(async (arg: unknown) => {
    if (typeof arg === "function") return (arg as (tx: typeof mockDb) => unknown)(mockDb);
    return Promise.all(arg as Promise<unknown>[]);
  });
});

describe("submitOrder", () => {
  it("requires login", async () => {
    signInAs(null);
    const result = await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));
    expect(result.error).toMatch(/logged in/i);
  });

  it("rejects an empty cart", async () => {
    signInAs(session);
    const result = await submitOrder({}, formData({ ...SHIPPING_FIELDS }));
    expect(result.error).toMatch(/cart is empty/i);
  });

  it("requires all shipping fields", async () => {
    signInAs(session);
    const result = await submitOrder({}, formData({ listingId: "l1", fullName: "Aditya" }));
    expect(result.error).toMatch(/shipping fields/i);
  });

  it("rejects when a listing is no longer active", async () => {
    signInAs(session);
    mockDb.listing.findMany.mockResolvedValue([]); // requested 1, got 0 back
    const result = await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));
    expect(result.error).toMatch(/no longer available/i);
  });

  it("applies the seller's tier commission with no pro discount", async () => {
    signInAs(session);
    mockListing({ price: toPaise(5000), sellerTier: "BRONZE", isProMember: false });

    const result = await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));

    expect(result.success).toBe(true);
    expect(mockDb.order.create).toHaveBeenCalledWith(
      expect.objectContaining({ data: expect.objectContaining({ commissionRate: 0.1 }) })
    );
  });

  it("discounts commission for pro members, clamped to a 2% floor", async () => {
    signInAs(session);
    mockListing({ price: toPaise(5000), sellerTier: "PLATINUM", isProMember: true });

    await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));

    // PLATINUM base commission 0.08 minus a 0.02 pro discount = 0.06, above the 0.02 floor.
    expect(mockDb.order.create).toHaveBeenCalledWith(
      expect.objectContaining({ data: expect.objectContaining({ commissionRate: 0.06 }) })
    );
  });

  it("charges insurance above the price threshold when opted in", async () => {
    // 1.5% of ₹20,000 = ₹300 = 30,000 paise.
    signInAs(session);
    mockListing({ price: toPaise(20000), sellerTier: "BRONZE", isProMember: false });

    await submitOrder({}, formData({ listingId: "l1", insuranceListingId: "l1", ...SHIPPING_FIELDS }));

    expect(mockDb.order.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({ insuranceOpted: true, insuranceFee: 30_000 }),
      })
    );
  });

  it("skips insurance below the price threshold even if opted in", async () => {
    signInAs(session);
    mockListing({ price: toPaise(5000), sellerTier: "BRONZE", isProMember: false });

    await submitOrder({}, formData({ listingId: "l1", insuranceListingId: "l1", ...SHIPPING_FIELDS }));

    expect(mockDb.order.create).toHaveBeenCalledWith(
      expect.objectContaining({ data: expect.objectContaining({ insuranceOpted: false, insuranceFee: 0 }) })
    );
  });

  it("returns a friendly error and skips order creation when a listing is claimed mid-checkout", async () => {
    signInAs(session);
    mockListing({ price: toPaise(5000), sellerTier: "BRONZE", isProMember: false });
    mockDb.listing.updateMany.mockResolvedValue({ count: 0 }); // someone else bought it first

    const result = await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));

    expect(result.error).toMatch(/purchased by someone else/i);
    expect(mockDb.order.create).not.toHaveBeenCalled();
  });

  it("emails an order confirmation to the buyer when the order succeeds", async () => {
    signInAs({ user: { ...session.user, name: "Aditya", email: "buyer@flexvault.in" } });
    mockListing({ price: toPaise(5000), sellerTier: "BRONZE", isProMember: false });

    await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));

    expect(sendEmail).toHaveBeenCalledWith(
      expect.objectContaining({ to: "buyer@flexvault.in", subject: expect.stringMatching(/order/i) })
    );
  });

  it("skips the email when the buyer has no email on file", async () => {
    signInAs(session); // session.user.email === ""
    mockListing({ price: toPaise(5000), sellerTier: "BRONZE", isProMember: false });

    await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));

    expect(sendEmail).not.toHaveBeenCalled();
  });
});
