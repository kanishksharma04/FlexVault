import { db } from "@/lib/db";
import { netPayout } from "@/lib/business/fees";
import { istDay, istDayStart } from "@/lib/business/market";
import { REVERSED_ORDER_STATUSES } from "@/lib/business/order-status";

/** A seller's orders that count as sales: not cancelled, not returned. */
function countedSales(sellerId: string) {
  return { listing: { sellerId }, status: { notIn: [...REVERSED_ORDER_STATUSES] } };
}

export async function getSellerListings(sellerId: string) {
  return db.listing.findMany({
    where: { sellerId, archivedAt: null },
    orderBy: { createdAt: "desc" },
    include: {
      product: true,
      authenticationRecord: true,
      orders: true,
      bids: { orderBy: { amount: "desc" }, take: 1 },
    },
  });
}

export async function getSellerOrders(sellerId: string) {
  return db.order.findMany({
    where: { listing: { sellerId } },
    orderBy: { createdAt: "desc" },
    include: { listing: { include: { product: true } }, buyer: { select: { name: true } } },
  });
}

/** The seller's recorded payouts, newest first. Each comes from one delivered order. */
export async function getSellerPayouts(sellerId: string) {
  return db.payout.findMany({
    where: { sellerId },
    orderBy: { createdAt: "desc" },
    include: {
      order: {
        select: {
          price: true,
          commissionRate: true,
          status: true,
          listing: { select: { product: { select: { name: true } } } },
        },
      },
    },
  });
}

export async function getSellerStats(sellerId: string) {
  const [activeListings, pendingAuth, orders, listings] = await Promise.all([
    db.listing.count({ where: { sellerId, status: "ACTIVE", archivedAt: null } }),
    db.listing.count({ where: { sellerId, status: "PENDING_AUTH", archivedAt: null } }),
    // Cancelled and returned orders paid the seller nothing, so they're left
    // out of the sales count, revenue and payout.
    db.order.findMany({ where: countedSales(sellerId), select: { price: true, commissionRate: true, status: true } }),
    db.listing.count({ where: { sellerId, archivedAt: null } }),
  ]);

  const totalSales = orders.length;
  // What tier promotion counts (see promoteSellerIfEarned).
  const deliveredSales = orders.filter((o) => o.status === "DELIVERED").length;
  const grossRevenue = orders.reduce((sum, o) => sum + o.price, 0);
  // Integer paise; each order's payout is rounded to whole paise.
  const totalNetPayout = orders.reduce((sum, o) => sum + netPayout(o.price, o.commissionRate), 0);

  return {
    activeListings,
    pendingAuth,
    totalListings: listings,
    totalSales,
    deliveredSales,
    grossRevenue,
    netPayout: totalNetPayout,
  };
}

/**
 * Revenue per calendar day in India (IST), for the last `days` days including
 * today, oldest first. Cancelled and returned orders are left out.
 */
export async function getSellerSalesByDay(sellerId: string, days = 14) {
  const now = new Date();
  const orders = await db.order.findMany({
    where: { ...countedSales(sellerId), createdAt: { gte: istDayStart(now, days - 1) } },
    select: { createdAt: true, price: true },
  });

  const buckets = new Map<string, number>();
  for (let i = days - 1; i >= 0; i--) buckets.set(istDay(istDayStart(now, i)), 0);
  for (const o of orders) {
    const key = istDay(o.createdAt);
    if (buckets.has(key)) buckets.set(key, (buckets.get(key) ?? 0) + o.price);
  }
  return Array.from(buckets.entries()).map(([date, total]) => ({ date, total }));
}
