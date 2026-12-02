import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { Prisma } from "@prisma/client";
import { auth } from "@/lib/auth";
import { rateLimitAction } from "@/lib/rate-limit";
import { sendEmail } from "@/lib/email";
import { updateTag } from "next/cache";
import { placeBid } from "../bids";
import { toPaise } from "@/lib/money";

// `auth` is typed for both its RSC and middleware-wrapper overloads; the mock
// only needs to stand in for the no-args `() => Promise<Session | null>` form
// actions actually call.
const mockAuth = auth as unknown as Mock;

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    user: { findUnique: vi.fn() },
    listing: { findUnique: vi.fn() },
    bid: { updateMany: vi.fn(), create: vi.fn() },
    $transaction: vi.fn(),
  },
}));

vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn(), updateTag: vi.fn() }));
vi.mock("@/lib/rate-limit", () => ({ rateLimitAction: vi.fn() }));
vi.mock("@/lib/email", () => ({ sendEmail: vi.fn() }));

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
  user: { id: "bidder1", role: "BUYER" as const, sellerTier: "BRONZE", isProMember: false, name: "", email: "" },
};

function formData(entries: Record<string, string>) {
  const fd = new FormData();
  for (const [key, value] of Object.entries(entries)) fd.set(key, value);
  return fd;
}

function mockActiveAuction(overrides: {
  price: number;
  topBid?: number;
  auctionEndsAt?: Date | null;
  previousBidder?: { id: string; name: string | null; email: string | null };
}) {
  mockDb.listing.findUnique.mockResolvedValue({
    sellerId: "seller1",
    listingType: "AUCTION",
    status: "ACTIVE",
    price: overrides.price,
    auctionEndsAt: overrides.auctionEndsAt ?? null,
    product: { name: "Air Jordan 1 Retro", slug: "air-jordan-1-retro" },
    bids:
      overrides.topBid !== undefined
        ? [
            {
              amount: overrides.topBid,
              bidderId: overrides.previousBidder?.id ?? "previous-bidder",
              bidder: overrides.previousBidder ?? { id: "previous-bidder", name: "Priya", email: "priya@flexvault.in" },
            },
          ]
        : [],
  });
}

// getCurrentUser() loads the signed-in user from the database, so "signing
// in" means a session *and* a matching, active user row.
function signInAs(s: { user: { id: string } & Record<string, unknown> } | null) {
  mockAuth.mockResolvedValue(s);
  // Verified unless the test says otherwise (emailVerified: null).
  mockDb.user.findUnique.mockResolvedValue(s ? { emailVerified: new Date("2026-11-01T00:00:00.000Z"), ...s.user, archivedAt: null } : null);
}

beforeEach(() => {
  vi.clearAllMocks();
  afterTasks.length = 0;
  vi.mocked(rateLimitAction).mockResolvedValue(null);
  mockDb.$transaction.mockImplementation(async (arg: unknown) => {
    if (typeof arg === "function") return (arg as (tx: typeof mockDb) => unknown)(mockDb);
    return Promise.all(arg as Promise<unknown>[]);
  });
});

describe("placeBid", () => {
  it("requires login", async () => {
    signInAs(null);
    const result = await placeBid({}, formData({ listingId: "l1", amount: "100" }));
    expect(result.error).toMatch(/log in/i);
  });

  it("refuses a user who hasn't verified their email", async () => {
    signInAs({ user: { ...session.user, emailVerified: null } });
    const result = await placeBid({}, formData({ listingId: "l1", amount: "1100" }));
    expect(result.error).toMatch(/verify your email/i);
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });

  it("is rate limited per user and IP before touching the database", async () => {
    signInAs(session);
    vi.mocked(rateLimitAction).mockResolvedValue("Too many attempts. Please slow down and try again shortly.");

    const result = await placeBid({}, formData({ listingId: "l1", amount: "100" }));

    expect(rateLimitAction).toHaveBeenCalledWith("place-bid", 10, "10 s", { userId: "bidder1" });
    expect(result.error).toMatch(/too many attempts/i);
    expect(mockDb.listing.findUnique).not.toHaveBeenCalled();
  });

  it("rejects a non-positive or non-numeric amount", async () => {
    signInAs(session);
    const result = await placeBid({}, formData({ listingId: "l1", amount: "0" }));
    expect(result.error).toMatch(/valid bid amount/i);
  });

  it("rejects bidding on a listing that isn't an active auction", async () => {
    signInAs(session);
    mockDb.listing.findUnique.mockResolvedValue({
      listingType: "FIXED",
      status: "ACTIVE",
      price: toPaise(1000),
      auctionEndsAt: null,
      bids: [],
    });

    const result = await placeBid({}, formData({ listingId: "l1", amount: "900" }));
    expect(result.error).toMatch(/no longer active/i);
  });

  it("rejects bidding after the auction has ended", async () => {
    signInAs(session);
    mockActiveAuction({ price: toPaise(1000), auctionEndsAt: new Date(Date.now() - 1000) });

    const result = await placeBid({}, formData({ listingId: "l1", amount: "900" }));
    expect(result.error).toMatch(/auction has ended/i);
  });

  it("rejects a bid at or below the current top bid", async () => {
    signInAs(session);
    mockActiveAuction({ price: toPaise(1000), topBid: toPaise(1000) });

    const result = await placeBid({}, formData({ listingId: "l1", amount: "1000" }));
    expect(result.error).toMatch(/must be higher/i);
  });

  it("falls back to 80% of listing price as the floor when there are no bids yet", async () => {
    signInAs(session);
    mockActiveAuction({ price: toPaise(1000) }); // no bids -> floor is 800

    const result = await placeBid({}, formData({ listingId: "l1", amount: "800" }));
    expect(result.error).toBe("Bid must be higher than ₹800.");
  });

  it("places a winning bid and outbids the previous top bid inside a serializable transaction", async () => {
    signInAs(session);
    mockActiveAuction({ price: toPaise(1000), topBid: toPaise(1000) });
    mockDb.bid.updateMany.mockResolvedValue({ count: 1 });
    mockDb.bid.create.mockResolvedValue({ id: "bid1" });

    // A slug in the form is ignored: the product comes from the listing.
    const result = await placeBid({}, formData({ listingId: "l1", amount: "1100", productSlug: "some-other-product" }));

    expect(result.success).toBe(true);
    // The new top bid shows only on that product's (cached) page.
    expect(vi.mocked(updateTag).mock.calls).toEqual([["product:air-jordan-1-retro"]]);
    expect(mockDb.bid.updateMany).toHaveBeenCalledWith({
      where: { listingId: "l1", status: "ACTIVE" },
      data: { status: "OUTBID" },
    });
    expect(mockDb.bid.create).toHaveBeenCalledWith({
      data: { listingId: "l1", bidderId: "bidder1", amount: toPaise(1100), status: "ACTIVE" }, // the form sends rupees
    });
    expect(mockDb.$transaction).toHaveBeenCalledWith(
      expect.any(Function),
      expect.objectContaining({ isolationLevel: Prisma.TransactionIsolationLevel.Serializable })
    );
    // Sent from after(), once the response is done.
    expect(sendEmail).not.toHaveBeenCalled();
    await runAfterTasks();
    expect(sendEmail).toHaveBeenCalledWith(
      expect.objectContaining({ to: "priya@flexvault.in", subject: expect.stringMatching(/outbid/i) })
    );
    expect(vi.mocked(sendEmail).mock.calls[0][0].html).toContain("/product/air-jordan-1-retro");
  });

  it("doesn't email an outbid notice when the previous top bidder has no email on file", async () => {
    signInAs(session);
    mockActiveAuction({ price: toPaise(1000), topBid: toPaise(1000), previousBidder: { id: "previous-bidder", name: "Priya", email: null } });
    mockDb.bid.updateMany.mockResolvedValue({ count: 1 });
    mockDb.bid.create.mockResolvedValue({ id: "bid1" });

    await placeBid({}, formData({ listingId: "l1", amount: "1100" }));

    expect(sendEmail).not.toHaveBeenCalled();
    expect(afterTasks).toHaveLength(0);
  });

  it("doesn't email an outbid notice when the bidder is raising their own top bid", async () => {
    signInAs(session);
    mockActiveAuction({
      price: toPaise(1000),
      topBid: toPaise(1000),
      previousBidder: { id: "bidder1", name: "Same Bidder", email: "bidder1@flexvault.in" },
    });
    mockDb.bid.updateMany.mockResolvedValue({ count: 1 });
    mockDb.bid.create.mockResolvedValue({ id: "bid1" });

    await placeBid({}, formData({ listingId: "l1", amount: "1100" }));

    expect(sendEmail).not.toHaveBeenCalled();
    expect(afterTasks).toHaveLength(0);
  });

  it("surfaces a friendly error when two racing bids conflict at the database level", async () => {
    signInAs(session);
    mockDb.$transaction.mockRejectedValue(
      new Prisma.PrismaClientKnownRequestError("Transaction failed due to a write conflict", {
        code: "P2034",
        clientVersion: "test",
      })
    );

    const result = await placeBid({}, formData({ listingId: "l1", amount: "1100" }));

    expect(result.error).toMatch(/try again/i);
  });

  it("converts the rupees typed in the form to paise, including paise", async () => {
    signInAs(session);
    mockActiveAuction({ price: toPaise(1000), topBid: toPaise(1000) });

    const result = await placeBid({}, formData({ listingId: "l1", amount: "1000.50" }));

    expect(result.success).toBe(true);
    expect(mockDb.bid.create).toHaveBeenCalledWith({
      data: { listingId: "l1", bidderId: "bidder1", amount: 100_050, status: "ACTIVE" },
    });
  });

  it("rejects an amount too large for the money column before touching the database", async () => {
    signInAs(session);

    const result = await placeBid({}, formData({ listingId: "l1", amount: "30000000" })); // ₹3 crore

    expect(result.error).toMatch(/valid bid amount/i);
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });
});
