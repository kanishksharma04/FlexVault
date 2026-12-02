import { Prisma } from "@prisma/client";
import { db } from "@/lib/db";
import { after } from "next/server";
import { sendEmail } from "@/lib/email";
import { auctionWonEmail } from "@/lib/email-templates";
import { commissionRateFor } from "@/lib/business/fees";
import { refreshLowestAsk } from "@/lib/business/lowest-ask";
import { formatINR } from "@/lib/money";
import { logger } from "@/lib/logger";

export type SettleResult =
  /** Not an ACTIVE auction past its end time (already settled, still running, or not an auction). */
  | { outcome: "skipped" }
  | { outcome: "sold"; orderId: string; winnerId: string; amount: number }
  | { outcome: "unsold" };

type Winner = { id: string; name: string | null; email: string | null };

type TxResult =
  | { outcome: "skipped" }
  | { outcome: "unsold" }
  | {
      outcome: "sold";
      orderId: string;
      amount: number;
      winner: Winner;
      hasAddress: boolean;
      productName: string;
    };

const MAX_ATTEMPTS = 3;

/**
 * Closes an auction whose end time has passed. In one Serializable
 * transaction: the highest bid (earliest wins a tie) becomes WON, every other
 * live bid LOST, the winner gets a PLACED order at their bid with the
 * seller's commission rate, and the listing is SOLD. With no bids the
 * listing is ARCHIVED.
 *
 * Safe to call repeatedly and concurrently (the cron and a product page view
 * can race): only a listing that is still ACTIVE and past its end is
 * settled, and a serialization conflict retries and then sees the settled
 * state.
 */
export async function settleAuction(listingId: string, now: Date = new Date()): Promise<SettleResult> {
  for (let attempt = 1; ; attempt++) {
    try {
      const result = await db.$transaction((tx) => settleInTransaction(tx, listingId, now), {
        isolationLevel: Prisma.TransactionIsolationLevel.Serializable,
      });

      if (result.outcome !== "sold") return result;

      if (result.winner.email) {
        const message = {
          to: result.winner.email,
          ...auctionWonEmail({
            winnerName: result.winner.name || "there",
            productName: result.productName,
            amount: result.amount,
            needsAddress: !result.hasAddress,
          }),
        };
        // Called from the cron route and the product page, both request scopes.
        after(() => sendEmail(message));
      }
      return { outcome: "sold", orderId: result.orderId, winnerId: result.winner.id, amount: result.amount };
    } catch (err) {
      const conflict = err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2034";
      if (!conflict || attempt >= MAX_ATTEMPTS) throw err;
      // A short random pause, so two settlers that collided don't retry in
      // lockstep and collide again.
      await new Promise((resolve) => setTimeout(resolve, 25 * attempt + Math.random() * 50));
    }
  }
}

async function settleInTransaction(tx: Prisma.TransactionClient, listingId: string, now: Date): Promise<TxResult> {
  const listing = await tx.listing.findUnique({
    where: { id: listingId },
    select: {
      id: true,
      productId: true,
      listingType: true,
      status: true,
      auctionEndsAt: true,
      quantity: true,
      seller: { select: { sellerTier: true, isProMember: true } },
      product: { select: { name: true } },
    },
  });
  if (
    !listing ||
    listing.listingType !== "AUCTION" ||
    listing.status !== "ACTIVE" ||
    !listing.auctionEndsAt ||
    listing.auctionEndsAt > now
  ) {
    return { outcome: "skipped" };
  }

  // Retracted bids neither win nor lose.
  const bids = await tx.bid.findMany({
    where: { listingId, status: { not: "RETRACTED" } },
    orderBy: [{ amount: "desc" }, { createdAt: "asc" }],
    select: { id: true, amount: true, bidder: { select: { id: true, name: true, email: true } } },
  });

  if (bids.length === 0) {
    await tx.listing.update({ where: { id: listingId }, data: { status: "ARCHIVED" } });
    await refreshLowestAsk(listing.productId, tx);
    return { outcome: "unsold" };
  }

  const [top] = bids;
  await tx.bid.update({ where: { id: top.id }, data: { status: "WON" } });
  await tx.bid.updateMany({
    where: { listingId, id: { not: top.id }, status: { not: "RETRACTED" } },
    data: { status: "LOST" },
  });

  // Ship to the address the winner used most recently; if they've never
  // checked out, the order waits for one (buyer orders page).
  const address = await tx.address.findFirst({
    where: { userId: top.bidder.id },
    orderBy: { createdAt: "desc" },
    select: { id: true },
  });

  const order = await tx.order.create({
    data: {
      buyerId: top.bidder.id,
      listingId,
      price: top.amount,
      commissionRate: commissionRateFor(listing.seller.sellerTier, listing.seller.isProMember),
      insuranceOpted: false,
      insuranceFee: 0,
      addressId: address?.id ?? null,
      status: "PLACED",
      trackingEvents: [
        {
          status: "PLACED",
          label: `Auction won with a bid of ${formatINR(top.amount)}; payment secured in escrow`,
          at: now.toISOString(),
        },
      ],
    },
    select: { id: true },
  });

  await tx.listing.update({
    where: { id: listingId },
    data: { status: "SOLD", quantity: Math.max(listing.quantity - 1, 0) },
  });
  await refreshLowestAsk(listing.productId, tx);

  // The sale happened when the auction closed, however late it's settled.
  await tx.pricePoint.create({
    data: { productId: listing.productId, price: top.amount, recordedAt: listing.auctionEndsAt },
  });

  return {
    outcome: "sold",
    orderId: order.id,
    amount: top.amount,
    winner: top.bidder,
    hasAddress: Boolean(address),
    productName: listing.product.name,
  };
}

export type SettleSummary = { checked: number; sold: number; unsold: number; failed: number };

/**
 * Settles every ended auction, optionally for one product (at most `limit`, so
 * one run stays well inside a function timeout). One failure doesn't stop
 * the rest; it's logged and counted.
 */
export async function settleEndedAuctions(
  options: { productSlug?: string; limit?: number; now?: Date } = {}
): Promise<SettleSummary> {
  const now = options.now ?? new Date();
  const due = await db.listing.findMany({
    where: {
      listingType: "AUCTION",
      status: "ACTIVE",
      auctionEndsAt: { lte: now },
      ...(options.productSlug ? { product: { slug: options.productSlug } } : {}),
    },
    orderBy: { auctionEndsAt: "asc" },
    take: options.limit ?? 100,
    select: { id: true },
  });

  const summary: SettleSummary = { checked: due.length, sold: 0, unsold: 0, failed: 0 };
  for (const { id } of due) {
    try {
      const result = await settleAuction(id, now);
      if (result.outcome === "sold") summary.sold++;
      if (result.outcome === "unsold") summary.unsold++;
    } catch (err) {
      summary.failed++;
      logger.error("Failed to settle auction", { listingId: id, error: err });
    }
  }
  return summary;
}
