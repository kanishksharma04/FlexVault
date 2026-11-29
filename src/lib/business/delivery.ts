import type { Prisma } from "@prisma/client";
import { SELLER_TIER_PAYOUT_DAYS } from "@/lib/business/constants";
import { netPayout } from "@/lib/business/fees";

const DAY_MS = 86_400_000;

/**
 * Everything that follows an order becoming DELIVERED, for every path that
 * gets it there (buyer confirmation, an admin status change, a dispute
 * resolved for the seller). Call it inside the same transaction that set the
 * status.
 *
 * Records the seller's payout: price minus commission, due after the
 * seller's tier payout period. An order delivered a second time (after a
 * dispute the seller won) keeps its original payout.
 */
export async function onOrderDelivered(tx: Prisma.TransactionClient, orderId: string, deliveredAt: Date = new Date()) {
  const order = await tx.order.findUniqueOrThrow({
    where: { id: orderId },
    select: {
      price: true,
      commissionRate: true,
      listing: { select: { sellerId: true, seller: { select: { sellerTier: true } } } },
    },
  });

  const payoutDays = SELLER_TIER_PAYOUT_DAYS[order.listing.seller.sellerTier];
  await tx.payout.upsert({
    where: { orderId },
    create: {
      orderId,
      sellerId: order.listing.sellerId,
      amount: netPayout(order.price, order.commissionRate),
      status: "PENDING",
      dueAt: new Date(deliveredAt.getTime() + payoutDays * DAY_MS),
    },
    update: {},
  });
}

/**
 * An order the buyer was refunded for (RETURNED) must not pay the seller.
 * Drops its payout if it hasn't been paid yet; a payout already PAID is left
 * for an admin to recover.
 */
export async function cancelPendingPayout(tx: Prisma.TransactionClient, orderId: string) {
  await tx.payout.deleteMany({ where: { orderId, status: "PENDING" } });
}
