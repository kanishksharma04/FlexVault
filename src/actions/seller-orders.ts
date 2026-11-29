"use server";

import { revalidatePath } from "next/cache";
import type { Prisma } from "@prisma/client";
import { requireRole } from "@/lib/auth-guards";
import { db } from "@/lib/db";
import { canTransition, trackingEvent } from "@/lib/business/order-status";

export type OrderActionResult = { error?: string; success?: boolean };

const TRACKING_NUMBER = /^[A-Za-z0-9-]{4,40}$/;

class SellerOrderError extends Error {}

/**
 * The seller of the listing hands an authenticated order to the courier.
 * Only their own orders, only from AUTHENTICATED, and only once the buyer has
 * given an address to ship to.
 */
export async function markShipped(orderId: string, trackingNumber?: string): Promise<OrderActionResult> {
  const seller = await requireRole("SELLER", "ADMIN");
  if (!seller) return { error: "Only sellers can ship orders." };
  if (typeof orderId !== "string" || !orderId) return { error: "Order not found." };

  const tracking = typeof trackingNumber === "string" ? trackingNumber.trim() : "";
  if (tracking && !TRACKING_NUMBER.test(tracking)) {
    return { error: "Tracking numbers are 4 to 40 letters, digits or dashes." };
  }

  try {
    await db.$transaction(async (tx) => {
      const order = await tx.order.findUnique({
        where: { id: orderId },
        select: { status: true, addressId: true, trackingEvents: true, listing: { select: { sellerId: true } } },
      });
      if (!order || order.listing.sellerId !== seller.id) throw new SellerOrderError("Order not found.");
      if (order.status !== "AUTHENTICATED" || !canTransition(order.status, "SHIPPED")) {
        throw new SellerOrderError("Only authenticated orders can be shipped.");
      }
      if (!order.addressId) throw new SellerOrderError("The buyer hasn't added a shipping address yet.");

      const { count } = await tx.order.updateMany({
        where: { id: orderId, status: "AUTHENTICATED" },
        data: {
          status: "SHIPPED",
          trackingEvents: [
            ...(order.trackingEvents as Prisma.InputJsonValue[]),
            trackingEvent("SHIPPED", tracking ? `Shipped by the seller, tracking number ${tracking}` : "Shipped by the seller"),
          ],
        },
      });
      if (count === 0) throw new SellerOrderError("This order was changed by someone else. Refresh and try again.");
    });
  } catch (err) {
    if (err instanceof SellerOrderError) return { error: err.message };
    throw err;
  }

  revalidatePath("/dashboard/seller/orders");
  revalidatePath("/dashboard/buyer/orders");
  return { success: true };
}
