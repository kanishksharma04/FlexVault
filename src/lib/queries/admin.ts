import { db } from "@/lib/db";
import type { PageRequest } from "@/lib/paginate";
import { REVERSED_ORDER_STATUSES } from "@/lib/business/order-status";

export async function getAdminStats() {
  const [pendingAuth, activeListings, totalUsers, totalOrders, openDisputes, gmv] = await Promise.all([
    db.listing.count({ where: { status: "PENDING_AUTH", archivedAt: null } }),
    db.listing.count({ where: { status: "ACTIVE", archivedAt: null } }),
    db.user.count({ where: { archivedAt: null } }),
    db.order.count(),
    db.review.count({ where: { status: { in: ["OPEN", "UNDER_REVIEW"] } } }),
    // GMV counts what actually sold: cancelled and returned orders were never
    // paid out, so they're left out. Total Orders still counts every order,
    // to match the orders list it links to.
    db.order.aggregate({ where: { status: { notIn: [...REVERSED_ORDER_STATUSES] } }, _sum: { price: true } }),
  ]);

  return {
    pendingAuth,
    activeListings,
    totalUsers,
    totalOrders,
    openDisputes,
    gmv: gmv._sum.price ?? 0,
  };
}

/** One page of the pending authentication queue, oldest first, and how many are waiting in all. */
export async function getAuthQueue({ skip, take }: Pick<PageRequest, "skip" | "take">) {
  const where = { status: "PENDING" as const };
  const [total, entries] = await Promise.all([
    db.authenticationRecord.count({ where }),
    db.authenticationRecord.findMany({
      where,
      orderBy: [{ createdAt: "asc" }, { id: "asc" }],
      skip,
      take,
      include: {
        listing: {
          include: {
            product: true,
            seller: { select: { name: true, sellerTier: true } },
          },
        },
      },
    }),
  ]);
  return { total, entries };
}
