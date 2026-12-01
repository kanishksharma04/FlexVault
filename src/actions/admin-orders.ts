"use server";

import { revalidatePath } from "next/cache";
import { CATALOG_TAG, expireTags } from "@/lib/cache-tags";
import { db } from "@/lib/db";
import { assertAdmin } from "@/lib/auth-guards";
import { canTransition, isOrderStatus, trackingEvent } from "@/lib/business/order-status";
import { cancelPendingPayout, onOrderDelivered } from "@/lib/business/delivery";
import { refreshLowestAsk } from "@/lib/business/lowest-ask";
import type { DisputeStatus, OrderStatus, Prisma } from "@prisma/client";

const OPEN_DISPUTE_STATUSES: DisputeStatus[] = ["OPEN", "UNDER_REVIEW"];
const MAX_RESOLUTION_NOTE = 2000;

/** Thrown inside a transaction to roll it back with a message for the admin. */
class OrderActionError extends Error {}

export async function updateOrderStatus(orderId: string, status: OrderStatus) {
  if (!(await assertAdmin())) return { error: "Not authorized." };
  if (typeof orderId !== "string" || !orderId) return { error: "Order not found." };
  if (!isOrderStatus(status)) return { error: "Unknown order status." };

  try {
    await db.$transaction(async (tx) => {
      const order = await tx.order.findUnique({
        where: { id: orderId },
        select: {
          status: true,
          listingId: true,
          trackingEvents: true,
          reviews: { where: { status: { in: OPEN_DISPUTE_STATUSES } }, select: { id: true } },
        },
      });
      if (!order) throw new OrderActionError("Order not found.");
      if (!canTransition(order.status, status)) {
        throw new OrderActionError(`An order can't move from ${order.status} to ${status}.`);
      }
      if (order.status === "DISPUTED" && order.reviews.length > 0) {
        throw new OrderActionError("Resolve the open dispute to close this order.");
      }

      // Conditional on the status we read, so two admins changing the same
      // order at once can't both apply a transition from the same state.
      const { count } = await tx.order.updateMany({
        where: { id: orderId, status: order.status },
        data: {
          status,
          trackingEvents: [
            ...(order.trackingEvents as Prisma.InputJsonValue[]),
            trackingEvent(status, `Status updated to ${status} by admin`),
          ],
        },
      });
      if (count === 0) throw new OrderActionError("This order was changed by someone else. Refresh and try again.");

      if (status === "CANCELLED") await returnStock(tx, order.listingId);
      if (status === "DELIVERED") await onOrderDelivered(tx, orderId);
      if (status === "RETURNED") await cancelPendingPayout(tx, orderId);
    });
  } catch (err) {
    if (err instanceof OrderActionError) return { error: err.message };
    throw err;
  }

  revalidatePath("/dashboard/admin/orders");
  revalidatePath("/dashboard/admin/listings");
  revalidatePath("/dashboard/admin/payouts");
  if (status === "CANCELLED") expireTags(CATALOG_TAG); // the unit is back on sale
  return { success: true };
}

/** Puts the cancelled order's unit back on sale. */
async function returnStock(tx: Prisma.TransactionClient, listingId: string) {
  const listing = await tx.listing.findUnique({
    where: { id: listingId },
    select: { productId: true, status: true, quantity: true, archivedAt: true },
  });
  if (!listing) return;

  if (listing.status === "SOLD") {
    // Listings sold before quantity was tracked were marked SOLD without
    // being decremented, so their quantity already counts the unit coming
    // back. Today's sold-out listings sit at 0 and go back to 1.
    await tx.listing.updateMany({
      where: { id: listingId, status: "SOLD" },
      data: {
        quantity: Math.max(listing.quantity, 1),
        ...(listing.archivedAt ? {} : { status: "ACTIVE" }),
      },
    });
    await refreshLowestAsk(listing.productId, tx); // back on sale
    return;
  }

  // ACTIVE (other units still on sale) or taken down since: put the unit
  // back but don't relist something an admin or seller removed.
  await tx.listing.update({
    where: { id: listingId },
    data: { quantity: { increment: 1 } },
  });
}

export async function resolveDispute(reviewId: string, resolution: "RESOLVED_BUYER" | "RESOLVED_SELLER", note: string) {
  if (!(await assertAdmin())) return { error: "Not authorized." };
  if (typeof reviewId !== "string" || !reviewId) return { error: "Dispute not found." };
  if (resolution !== "RESOLVED_BUYER" && resolution !== "RESOLVED_SELLER") return { error: "Choose a resolution." };
  const resolutionNote = typeof note === "string" ? note.trim() : "";
  if (!resolutionNote) return { error: "Add a resolution note." };
  if (resolutionNote.length > MAX_RESOLUTION_NOTE) {
    return { error: `Keep the resolution note under ${MAX_RESOLUTION_NOTE} characters.` };
  }

  const orderStatus: OrderStatus = resolution === "RESOLVED_BUYER" ? "RETURNED" : "DELIVERED";

  try {
    await db.$transaction(async (tx) => {
      const review = await tx.review.findUnique({
        where: { id: reviewId },
        select: { status: true, orderId: true, order: { select: { status: true, trackingEvents: true } } },
      });
      if (!review) throw new OrderActionError("Dispute not found.");
      if (!OPEN_DISPUTE_STATUSES.includes(review.status)) {
        throw new OrderActionError("This dispute has already been resolved.");
      }
      if (review.order.status !== "DISPUTED" || !canTransition(review.order.status, orderStatus)) {
        throw new OrderActionError("Only disputed orders can be resolved.");
      }

      // Both writes are conditional on the state checked above, so a second
      // admin resolving the same dispute at the same time gets count 0 and
      // the whole transaction rolls back.
      const reviewUpdate = await tx.review.updateMany({
        where: { id: reviewId, status: { in: OPEN_DISPUTE_STATUSES } },
        data: {
          status: resolution,
          resolution: resolutionNote,
          refundIssued: resolution === "RESOLVED_BUYER",
          resolvedAt: new Date(),
        },
      });
      if (reviewUpdate.count === 0) throw new OrderActionError("This dispute has already been resolved.");

      const orderUpdate = await tx.order.updateMany({
        where: { id: review.orderId, status: "DISPUTED" },
        data: {
          status: orderStatus,
          trackingEvents: [
            ...(review.order.trackingEvents as Prisma.InputJsonValue[]),
            trackingEvent(
              orderStatus,
              resolution === "RESOLVED_BUYER" ? "Dispute resolved: buyer refunded" : "Dispute resolved: seller upheld"
            ),
          ],
        },
      });
      if (orderUpdate.count === 0) throw new OrderActionError("Only disputed orders can be resolved.");

      // Seller upheld: the order counts as delivered and the seller gets paid.
      // Buyer refunded: the seller's unpaid payout is dropped.
      if (orderStatus === "DELIVERED") await onOrderDelivered(tx, review.orderId);
      else await cancelPendingPayout(tx, review.orderId);
    });
  } catch (err) {
    if (err instanceof OrderActionError) return { error: err.message };
    throw err;
  }

  revalidatePath("/dashboard/admin/orders");
  return { success: true };
}
