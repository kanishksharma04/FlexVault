import { describe, it, expect, vi, beforeEach } from "vitest";
import { Prisma } from "@prisma/client";
import { sendEmail } from "@/lib/email";
import { settleAuction, settleEndedAuctions } from "../auctions";
import { refreshLowestAsk } from "@/lib/business/lowest-ask";
import { toPaise } from "@/lib/money";

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    listing: { findUnique: vi.fn(), findMany: vi.fn(), update: vi.fn() },
    bid: { findMany: vi.fn(), update: vi.fn(), updateMany: vi.fn() },
    address: { findFirst: vi.fn() },
    order: { create: vi.fn() },
    pricePoint: { create: vi.fn() },
    $transaction: vi.fn(),
  },
}));

vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/business/lowest-ask", () => ({ refreshLowestAsk: vi.fn() }));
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


const NOW = new Date("2026-11-29T04:00:00.000Z");
const ENDED = new Date("2026-11-29T03:00:00.000Z");

function auction(overrides: Partial<{ status: string; listingType: string; auctionEndsAt: Date | null; sellerTier: string; isProMember: boolean }> = {}) {
  return {
    id: "auction1",
    productId: "product1",
    listingType: overrides.listingType ?? "AUCTION",
    status: overrides.status ?? "ACTIVE",
    auctionEndsAt: overrides.auctionEndsAt === undefined ? ENDED : overrides.auctionEndsAt,
    quantity: 1,
    seller: { sellerTier: overrides.sellerTier ?? "BRONZE", isProMember: overrides.isProMember ?? false },
    product: { name: "Hype Racer <GT>" },
  };
}

function bid(id: string, amount: number, bidderId: string, email: string | null = `${bidderId}@flexvault.in`) {
  return { id, amount, bidder: { id: bidderId, name: bidderId, email } };
}

beforeEach(() => {
  vi.clearAllMocks();
  afterTasks.length = 0;
  mockDb.$transaction.mockImplementation(async (fn: (tx: typeof mockDb) => unknown) => fn(mockDb));
  mockDb.order.create.mockResolvedValue({ id: "order1" });
  mockDb.address.findFirst.mockResolvedValue({ id: "addr-latest" });
});

describe("settleAuction", () => {
  it("runs in a Serializable transaction", async () => {
    mockDb.listing.findUnique.mockResolvedValue(auction());
    mockDb.bid.findMany.mockResolvedValue([]);

    await settleAuction("auction1", NOW);

    expect(mockDb.$transaction).toHaveBeenCalledWith(expect.any(Function), {
      isolationLevel: Prisma.TransactionIsolationLevel.Serializable,
    });
  });

  it("makes the highest bid the winner and creates their order", async () => {
    mockDb.listing.findUnique.mockResolvedValue(auction({ sellerTier: "GOLD", isProMember: true }));
    mockDb.bid.findMany.mockResolvedValue([bid("top", toPaise(15_000), "winner"), bid("b2", toPaise(14_000), "other")]);

    const result = await settleAuction("auction1", NOW);

    expect(result).toEqual({ outcome: "sold", orderId: "order1", winnerId: "winner", amount: toPaise(15_000) });
    // Highest amount first, earliest bid wins a tie.
    expect(mockDb.bid.findMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: { listingId: "auction1", status: { not: "RETRACTED" } },
        orderBy: [{ amount: "desc" }, { createdAt: "asc" }],
      })
    );
    expect(mockDb.bid.update).toHaveBeenCalledWith({ where: { id: "top" }, data: { status: "WON" } });
    expect(mockDb.order.create).toHaveBeenCalledWith({
      data: {
        buyerId: "winner",
        listingId: "auction1",
        price: toPaise(15_000),
        // GOLD 8.5% minus the 2% Pro discount, as in checkout.
        commissionRate: 0.065,
        insuranceOpted: false,
        insuranceFee: 0,
        addressId: "addr-latest",
        status: "PLACED",
        trackingEvents: [
          { status: "PLACED", label: "Auction won with a bid of ₹15,000; payment secured in escrow", at: NOW.toISOString() },
        ],
      },
      select: { id: true },
    });
    expect(mockDb.address.findFirst).toHaveBeenCalledWith({
      where: { userId: "winner" },
      orderBy: { createdAt: "desc" },
      select: { id: true },
    });
    expect(mockDb.listing.update).toHaveBeenCalledWith({
      where: { id: "auction1" },
      data: { status: "SOLD", quantity: 0 },
    });
    expect(refreshLowestAsk).toHaveBeenCalledWith("product1", mockDb);
    // The market records the sale at the winning bid, when the auction closed.
    expect(mockDb.pricePoint.create).toHaveBeenCalledWith({
      data: { productId: "product1", price: toPaise(15_000), recordedAt: ENDED },
    });
  });

  it("marks every other live bid LOST", async () => {
    mockDb.listing.findUnique.mockResolvedValue(auction());
    mockDb.bid.findMany.mockResolvedValue([bid("top", 300, "a"), bid("b2", 200, "b"), bid("b3", 100, "c")]);

    await settleAuction("auction1", NOW);

    expect(mockDb.bid.updateMany).toHaveBeenCalledWith({
      where: { listingId: "auction1", id: { not: "top" }, status: { not: "RETRACTED" } },
      data: { status: "LOST" },
    });
  });

  it("leaves the order without an address when the winner has none", async () => {
    mockDb.listing.findUnique.mockResolvedValue(auction());
    mockDb.bid.findMany.mockResolvedValue([bid("top", 300, "winner")]);
    mockDb.address.findFirst.mockResolvedValue(null);

    await settleAuction("auction1", NOW);

    expect(mockDb.order.create).toHaveBeenCalledWith(
      expect.objectContaining({ data: expect.objectContaining({ addressId: null }) })
    );
  });

  it("emails the winner after the transaction, asking for an address if needed", async () => {
    mockDb.listing.findUnique.mockResolvedValue(auction());
    mockDb.bid.findMany.mockResolvedValue([bid("top", toPaise(15_000), "winner")]);
    mockDb.address.findFirst.mockResolvedValue(null);

    await settleAuction("auction1", NOW);

    // Sent from after(), once the response is done.
    expect(sendEmail).not.toHaveBeenCalled();
    await runAfterTasks();
    expect(sendEmail).toHaveBeenCalledTimes(1);
    const message = vi.mocked(sendEmail).mock.calls[0][0];
    expect(message.to).toBe("winner@flexvault.in");
    expect(message.subject).toBe("You won the auction for Hype Racer <GT>");
    expect(message.html).toContain("Hype Racer &lt;GT&gt;");
    expect(message.html).toContain("Add a shipping address");
  });

  it("archives an ended auction with no bids", async () => {
    mockDb.listing.findUnique.mockResolvedValue(auction());
    mockDb.bid.findMany.mockResolvedValue([]);

    expect(await settleAuction("auction1", NOW)).toEqual({ outcome: "unsold" });

    expect(mockDb.listing.update).toHaveBeenCalledWith({ where: { id: "auction1" }, data: { status: "ARCHIVED" } });
    expect(refreshLowestAsk).toHaveBeenCalledWith("product1", mockDb);
    expect(mockDb.order.create).not.toHaveBeenCalled();
    expect(mockDb.bid.update).not.toHaveBeenCalled();
    expect(mockDb.pricePoint.create).not.toHaveBeenCalled();
    expect(sendEmail).not.toHaveBeenCalled();
    expect(afterTasks).toHaveLength(0);
  });

  it.each([
    ["already sold", auction({ status: "SOLD" })],
    ["already archived", auction({ status: "ARCHIVED" })],
    ["still running", auction({ auctionEndsAt: new Date("2026-11-29T05:00:00.000Z") })],
    ["without an end time", auction({ auctionEndsAt: null })],
    ["not an auction", auction({ listingType: "FIXED" })],
    ["missing", null],
  ])("is a no-op for a listing %s", async (_label, listing) => {
    mockDb.listing.findUnique.mockResolvedValue(listing);

    expect(await settleAuction("auction1", NOW)).toEqual({ outcome: "skipped" });

    expect(mockDb.bid.findMany).not.toHaveBeenCalled();
    expect(mockDb.bid.update).not.toHaveBeenCalled();
    expect(mockDb.bid.updateMany).not.toHaveBeenCalled();
    expect(mockDb.order.create).not.toHaveBeenCalled();
    expect(mockDb.listing.update).not.toHaveBeenCalled();
    expect(mockDb.pricePoint.create).not.toHaveBeenCalled();
    expect(sendEmail).not.toHaveBeenCalled();
    expect(afterTasks).toHaveLength(0);
  });

  it("retries a serialization conflict and then sees the auction settled", async () => {
    const conflict = new Prisma.PrismaClientKnownRequestError("conflict", { code: "P2034", clientVersion: "6" });
    mockDb.$transaction.mockRejectedValueOnce(conflict);
    mockDb.listing.findUnique.mockResolvedValue(auction({ status: "SOLD" }));

    expect(await settleAuction("auction1", NOW)).toEqual({ outcome: "skipped" });
    expect(mockDb.$transaction).toHaveBeenCalledTimes(2);
  });

  it("gives up after repeated conflicts", async () => {
    const conflict = new Prisma.PrismaClientKnownRequestError("conflict", { code: "P2034", clientVersion: "6" });
    mockDb.$transaction.mockRejectedValue(conflict);

    await expect(settleAuction("auction1", NOW)).rejects.toBe(conflict);
    expect(mockDb.$transaction).toHaveBeenCalledTimes(3);
  });
});

describe("settleEndedAuctions", () => {
  it("settles each ended auction and counts the outcomes", async () => {
    mockDb.listing.findMany.mockResolvedValue([{ id: "a1" }, { id: "a2" }, { id: "a3" }]);
    mockDb.listing.findUnique.mockImplementation(({ where }: { where: { id: string } }) =>
      Promise.resolve(where.id === "a3" ? auction({ status: "SOLD" }) : { ...auction(), id: where.id })
    );
    mockDb.bid.findMany.mockImplementation(({ where }: { where: { listingId: string } }) =>
      Promise.resolve(where.listingId === "a1" ? [bid("top", 300, "winner")] : [])
    );

    const summary = await settleEndedAuctions({ now: NOW });

    expect(summary).toEqual({ checked: 3, sold: 1, unsold: 1, failed: 0 });
    expect(mockDb.listing.findMany).toHaveBeenCalledWith({
      where: { listingType: "AUCTION", status: "ACTIVE", auctionEndsAt: { lte: NOW } },
      orderBy: { auctionEndsAt: "asc" },
      take: 100,
      select: { id: true },
    });
  });

  it("can be limited to one product, and keeps going after a failure", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    mockDb.listing.findMany.mockResolvedValue([{ id: "a1" }, { id: "a2" }]);
    mockDb.$transaction.mockRejectedValueOnce(new Error("db down"));
    mockDb.listing.findUnique.mockResolvedValue(auction());
    mockDb.bid.findMany.mockResolvedValue([]);

    const summary = await settleEndedAuctions({ productSlug: "hype-racer", limit: 10, now: NOW });

    expect(summary).toEqual({ checked: 2, sold: 0, unsold: 1, failed: 1 });
    expect(mockDb.listing.findMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({ product: { slug: "hype-racer" } }),
        take: 10,
      })
    );
  });
});
