import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { auth } from "@/lib/auth";
import { sendEmail } from "@/lib/email";
import { updateTag } from "next/cache";
import { submitOrder } from "../checkout";
import { refreshLowestAsk } from "@/lib/business/lowest-ask";
import { toPaise } from "@/lib/money";
import { rateLimitAction } from "@/lib/rate-limit";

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
      findUniqueOrThrow: vi.fn(),
      update: vi.fn(),
    },
    address: {
      create: vi.fn(),
    },
    order: {
      create: vi.fn(),
    },
    pricePoint: {
      create: vi.fn(),
    },
    $transaction: vi.fn(),
  },
}));

vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/business/lowest-ask", () => ({ refreshLowestAsk: vi.fn() }));
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn(), updateTag: vi.fn() }));
vi.mock("@/lib/email", () => ({ sendEmail: vi.fn() }));
vi.mock("@/lib/rate-limit", () => ({ rateLimitAction: vi.fn() }));

// after() is queued, not run, so tests can check the email waits for it.
const { afterTasks } = vi.hoisted(() => ({ afterTasks: [] as Array<() => unknown> }));
vi.mock("next/server", async (importOriginal) => ({
  ...(await importOriginal<typeof import("next/server")>()),
  after: (task: () => unknown) => void afterTasks.push(task),
}));
async function runAfterTasks() {
  for (const task of afterTasks.splice(0)) await task();
}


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

function mockListing(overrides: {
  price: number;
  sellerTier: string;
  isProMember: boolean;
  listingType?: "FIXED" | "AUCTION" | "PREORDER";
  sellerId?: string;
  sellerArchived?: boolean;
  productArchived?: boolean;
  quantityAfterClaim?: number;
}) {
  mockDb.listing.findMany.mockResolvedValue([
    {
      id: "l1",
      productId: "p1",
      price: overrides.price,
      listingType: overrides.listingType ?? "FIXED",
      sellerId: overrides.sellerId ?? "seller1",
      seller: {
        sellerTier: overrides.sellerTier,
        isProMember: overrides.isProMember,
        archivedAt: overrides.sellerArchived ? new Date() : null,
      },
      product: { name: "Air Jordan 1 Retro", archivedAt: overrides.productArchived ? new Date() : null },
    },
  ]);
  mockDb.address.create.mockResolvedValue({ id: "addr1" });
  mockDb.order.create.mockImplementation(({ data }: { data: Record<string, unknown> }) =>
    Promise.resolve({ id: "order1", ...data })
  );
  mockDb.listing.updateMany.mockResolvedValue({ count: 1 });
  // Stock left after this checkout's decrement; 0 by default (single-unit listing).
  mockDb.listing.findUniqueOrThrow.mockResolvedValue({ quantity: overrides.quantityAfterClaim ?? 0 });
}

const fixed = { price: toPaise(5000), sellerTier: "BRONZE", isProMember: false };

// getCurrentUser() loads the signed-in user from the database, so "signing
// in" means a session *and* a matching, active user row.
function signInAs(s: { user: { id: string } & Record<string, unknown> } | null) {
  mockAuth.mockResolvedValue(s);
  // Verified unless the test says otherwise (emailVerified: null).
  mockDb.user.findUnique.mockResolvedValue(s ? { emailVerified: new Date("2026-11-01T00:00:00.000Z"), ...s.user, archivedAt: null } : null);
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(rateLimitAction).mockResolvedValue(null);
  afterTasks.length = 0;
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

  it("refuses a user who hasn't verified their email", async () => {
    signInAs({ user: { ...session.user, emailVerified: null } });
    const result = await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));
    expect(result.error).toMatch(/verify your email/i);
    expect(mockDb.listing.findMany).not.toHaveBeenCalled();
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });

  it("is rate limited per user and IP before touching the database", async () => {
    signInAs(session);
    vi.mocked(rateLimitAction).mockResolvedValue("Too many attempts. Please slow down and try again shortly.");

    const result = await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));

    expect(rateLimitAction).toHaveBeenCalledWith("checkout", 5, "1 m", { userId: session.user.id });
    expect(result.error).toMatch(/too many attempts/i);
    expect(mockDb.listing.findMany).not.toHaveBeenCalled();
    expect(mockDb.$transaction).not.toHaveBeenCalled();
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
    expect(mockDb.pricePoint.create).not.toHaveBeenCalled();
    expect(updateTag).not.toHaveBeenCalled();
  });

  it("records a market price point for every item sold, in the checkout transaction", async () => {
    signInAs(session);
    mockListing({ price: toPaise(5000), sellerTier: "BRONZE", isProMember: false });
    mockDb.listing.findMany.mockResolvedValue([
      ...(await mockDb.listing.findMany()),
      {
        id: "l2",
        productId: "p2",
        price: toPaise(12_500),
        listingType: "FIXED",
        sellerId: "seller2",
        seller: { sellerTier: "GOLD", isProMember: false, archivedAt: null },
        product: { name: "Rolex Submariner", archivedAt: null },
      },
    ]);
    mockDb.$transaction.mockImplementation(async (fn: (tx: typeof mockDb) => unknown) => {
      expect(mockDb.pricePoint.create).not.toHaveBeenCalled();
      return fn(mockDb);
    });

    const result = await submitOrder({}, formData({ listingId: ["l1", "l2"], ...SHIPPING_FIELDS }));

    expect(result.success).toBe(true);
    expect(mockDb.pricePoint.create).toHaveBeenCalledTimes(2);
    expect(mockDb.pricePoint.create).toHaveBeenCalledWith({ data: { productId: "p1", price: toPaise(5000) } });
    expect(mockDb.pricePoint.create).toHaveBeenCalledWith({ data: { productId: "p2", price: toPaise(12_500) } });
  });

  it("emails an order confirmation to the buyer when the order succeeds", async () => {
    signInAs({ user: { ...session.user, name: "Aditya", email: "buyer@flexvault.in" } });
    mockListing({ price: toPaise(5000), sellerTier: "BRONZE", isProMember: false });

    await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));

    // Stock, lowest ask and price history changed: expire the cached catalog.
    expect(updateTag).toHaveBeenCalledWith("catalog");
    // Sent from after(), once the response is done.
    expect(sendEmail).not.toHaveBeenCalled();
    await runAfterTasks();
    expect(sendEmail).toHaveBeenCalledWith(
      expect.objectContaining({ to: "buyer@flexvault.in", subject: expect.stringMatching(/order/i) })
    );
  });

  it("skips the email when the buyer has no email on file", async () => {
    signInAs(session); // session.user.email === ""
    mockListing({ price: toPaise(5000), sellerTier: "BRONZE", isProMember: false });

    await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));

    expect(sendEmail).not.toHaveBeenCalled();
    expect(afterTasks).toHaveLength(0);
  });
  it("only buys each listing once when the same id is sent twice", async () => {
    signInAs(session);
    mockListing(fixed);

    const result = await submitOrder({}, formData({ listingId: ["l1", "l1"], ...SHIPPING_FIELDS }));

    expect(result.success).toBe(true);
    expect(mockDb.listing.findMany).toHaveBeenCalledWith(
      expect.objectContaining({ where: { id: { in: ["l1"] }, status: "ACTIVE" } })
    );
    expect(mockDb.order.create).toHaveBeenCalledTimes(1);
  });

  it("refuses to sell an auction listing outright", async () => {
    signInAs(session);
    mockListing({ ...fixed, listingType: "AUCTION" });

    const result = await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));

    expect(result.error).toBe("Auction items can only be won by bidding.");
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });

  it("allows pre-order listings", async () => {
    signInAs(session);
    mockListing({ ...fixed, listingType: "PREORDER" });

    const result = await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));

    expect(result.success).toBe(true);
  });

  it("refuses to let a seller buy their own listing", async () => {
    signInAs(session);
    mockListing({ ...fixed, sellerId: "buyer1" });

    const result = await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));

    expect(result.error).toBe("You can't buy your own listing.");
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });

  it("refuses listings from an archived seller", async () => {
    signInAs(session);
    mockListing({ ...fixed, sellerArchived: true });

    const result = await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));

    expect(result.error).toMatch(/no longer available/i);
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });

  it("refuses listings for an archived product", async () => {
    signInAs(session);
    mockListing({ ...fixed, productArchived: true });

    const result = await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));

    expect(result.error).toMatch(/no longer available/i);
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });

  it("refuses an archived buyer whose session is still valid", async () => {
    mockAuth.mockResolvedValue(session);
    mockDb.user.findUnique.mockResolvedValue({ ...session.user, archivedAt: new Date() });

    const result = await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));

    expect(result.error).toMatch(/logged in/i);
    expect(mockDb.listing.findMany).not.toHaveBeenCalled();
  });

  it("takes one unit with a conditional decrement", async () => {
    signInAs(session);
    mockListing(fixed);

    await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));

    expect(mockDb.listing.updateMany).toHaveBeenCalledWith({
      where: { id: "l1", status: "ACTIVE", quantity: { gte: 1 } },
      data: { quantity: { decrement: 1 } },
    });
  });

  it("keeps a listing ACTIVE when stock goes from 2 to 1", async () => {
    signInAs(session);
    mockListing({ ...fixed, quantityAfterClaim: 1 });

    const result = await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));

    expect(result.success).toBe(true);
    expect(mockDb.listing.update).not.toHaveBeenCalled();
    expect(mockDb.order.create).toHaveBeenCalledTimes(1);
  });

  it("marks a listing SOLD when stock goes from 1 to 0", async () => {
    signInAs(session);
    mockListing({ ...fixed, quantityAfterClaim: 0 });

    const result = await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }));

    expect(result.success).toBe(true);
    expect(mockDb.listing.update).toHaveBeenCalledWith({ where: { id: "l1" }, data: { status: "SOLD" } });
    // Sold out: the product's lowest ask moves, inside the checkout transaction.
    expect(refreshLowestAsk).toHaveBeenCalledWith("p1", mockDb);
  });

  it("leaves the lowest ask alone while units remain", async () => {
    signInAs(session);
    mockListing({ ...fixed, quantityAfterClaim: 2 });

    expect((await submitOrder({}, formData({ listingId: "l1", ...SHIPPING_FIELDS }))).success).toBe(true);
    expect(refreshLowestAsk).not.toHaveBeenCalled();
  });
});
