import type { Prisma, SellerTier } from "@prisma/client";
import { SELLER_TIER_ORDER, SELLER_TIER_PAYOUT_DAYS } from "@/lib/business/constants";
import { netPayout } from "@/lib/business/fees";
import { tierForSalesCount } from "@/lib/business/tier";

const DAY_MS = 86_400_000;

/**
 * Everything that follows an order becoming DELIVERED, for every path that
 * gets it there (buyer confirmation, an admin status change, a dispute
 * resolved for the seller). Call it inside the same transaction that set the
 * status.
 *
 * Records the seller's payout: price minus commission, due after the
 * seller's tier payout period. An order delivered a second time (after a
 * dispute the seller won) keeps its original payout. Then promotes the
 * seller if their delivered sales have earned a higher tier.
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

  await promoteSellerIfEarned(tx, order.listing.sellerId);
}

/**
 * Moves the seller up to the tier their DELIVERED sales have earned, if that
 * is higher than their current one. Never demotes, so a tier an admin set by
 * hand stays. Returns the new tier, or null when nothing changed.
 *
 * Locks the seller's row first, so two deliveries committing at once can't
 * both count before either is visible and miss the threshold.
 */
export async function promoteSellerIfEarned(tx: Prisma.TransactionClient, sellerId: string): Promise<SellerTier | null> {
  const [seller] = await tx.$queryRaw<{ sellerTier: SellerTier }[]>`
    SELECT "sellerTier" FROM "User" WHERE "id" = ${sellerId} FOR UPDATE`;
  if (!seller) return null;

  const deliveredSales = await tx.order.count({ where: { status: "DELIVERED", listing: { sellerId } } });
  const earned = tierForSalesCount(deliveredSales);
  const rank = SELLER_TIER_ORDER.indexOf(earned);
  if (rank <= SELLER_TIER_ORDER.indexOf(seller.sellerTier)) return null;

  await tx.user.updateMany({
    where: { id: sellerId, sellerTier: { in: SELLER_TIER_ORDER.slice(0, rank) } },
    data: { sellerTier: earned },
  });
  return earned;
}

/**
 * An order the buyer was refunded for (RETURNED) must not pay the seller.
 * Drops its payout if it hasn't been paid yet; a payout already PAID is left
 * for an admin to recover.
 */
export async function cancelPendingPayout(tx: Prisma.TransactionClient, orderId: string) {
  await tx.payout.deleteMany({ where: { orderId, status: "PENDING" } });
}
