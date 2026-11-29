"use server";

import { revalidatePath } from "next/cache";
import type { OrderStatus, Prisma } from "@prisma/client";
import { getCurrentUser } from "@/lib/auth-guards";
import { db } from "@/lib/db";
import { addressFromForm } from "@/lib/validations/address";
import { DISPUTE_WINDOW_DAYS } from "@/lib/business/constants";
import { onOrderDelivered } from "@/lib/business/delivery";
import { canTransition, deliveredAt, isDisputable, trackingEvent } from "@/lib/business/order-status";

export type OrderAddressState = { error?: string; success?: boolean };

// An address can still be added while the item hasn't left the seller.
const ADDRESSABLE_STATUSES: OrderStatus[] = ["PLACED", "AUTHENTICATED"];

class OrderAddressError extends Error {}

/**
 * Adds a shipping address to one of the buyer's own orders that has none
 * (an auction win by someone who never checked out). Only the address fields
 * are read from the form; the order id is bound by the page.
 */
export async function addOrderAddress(
  orderId: string,
  _prev: OrderAddressState,
  formData: FormData
): Promise<OrderAddressState> {
  const user = await getCurrentUser();
  if (!user) return { error: "Log in to update your order." };
  if (typeof orderId !== "string" || !orderId) return { error: "Order not found." };

  const parsed = addressFromForm(formData);
  if (!parsed.success) return { error: parsed.error.issues[0]?.message ?? "Check the address." };

  try {
    await db.$transaction(async (tx) => {
      const address = await tx.address.create({ data: { userId: user.id, ...parsed.data } });

      // Conditional on ownership and state, so a crafted id can't attach an
      // address to someone else's order or overwrite an existing one.
      const { count } = await tx.order.updateMany({
        where: { id: orderId, buyerId: user.id, addressId: null, status: { in: ADDRESSABLE_STATUSES } },
        data: { addressId: address.id },
      });
      if (count === 0) throw new OrderAddressError();
    });
  } catch (err) {
    if (err instanceof OrderAddressError) return { error: "This order can't take a new address." };
    throw err;
  }

  revalidatePath("/dashboard/buyer/orders");
  return { success: true };
}

export type BuyerOrderResult = { error?: string; success?: boolean };

const MIN_REASON = 10;
const MAX_REASON = 1000;

class BuyerOrderError extends Error {}

/**
 * The buyer confirms a shipped order arrived. Records the seller's payout in
 * the same transaction.
 */
export async function confirmDelivery(orderId: string): Promise<BuyerOrderResult> {
  const user = await getCurrentUser();
  if (!user) return { error: "Log in to update your order." };
  if (typeof orderId !== "string" || !orderId) return { error: "Order not found." };

  const now = new Date();
  try {
    await db.$transaction(async (tx) => {
      const order = await tx.order.findUnique({
        where: { id: orderId },
        select: { buyerId: true, status: true, trackingEvents: true },
      });
      if (!order || order.buyerId !== user.id) throw new BuyerOrderError("Order not found.");
      if (order.status !== "SHIPPED" || !canTransition(order.status, "DELIVERED")) {
        throw new BuyerOrderError("Only shipped orders can be confirmed as delivered.");
      }

      const { count } = await tx.order.updateMany({
        where: { id: orderId, buyerId: user.id, status: "SHIPPED" },
        data: {
          status: "DELIVERED",
          trackingEvents: [
            ...(order.trackingEvents as Prisma.InputJsonValue[]),
            trackingEvent("DELIVERED", "Delivery confirmed by the buyer", now),
          ],
        },
      });
      if (count === 0) throw new BuyerOrderError("This order was changed by someone else. Refresh and try again.");

      await onOrderDelivered(tx, orderId, now);
    });
  } catch (err) {
    if (err instanceof BuyerOrderError) return { error: err.message };
    throw err;
  }

  revalidatePath("/dashboard/buyer/orders");
  revalidatePath("/dashboard/seller/orders");
  revalidatePath("/dashboard/seller/payouts");
  return { success: true };
}

/**
 * The buyer reports a problem with a shipped order, or a delivered one
 * within DISPUTE_WINDOW_DAYS of delivery. Opens a review for the admins and
 * puts the order in DISPUTED, which also holds the seller's payout.
 */
export async function openDispute(orderId: string, reason: string): Promise<BuyerOrderResult> {
  const user = await getCurrentUser();
  if (!user) return { error: "Log in to update your order." };
  if (typeof orderId !== "string" || !orderId) return { error: "Order not found." };

  const text = typeof reason === "string" ? reason.trim() : "";
  if (text.length < MIN_REASON) return { error: `Describe the problem in at least ${MIN_REASON} characters.` };
  if (text.length > MAX_REASON) return { error: `Keep the description under ${MAX_REASON} characters.` };

  const now = new Date();
  try {
    await db.$transaction(async (tx) => {
      const order = await tx.order.findUnique({
        where: { id: orderId },
        select: { buyerId: true, status: true, trackingEvents: true, _count: { select: { reviews: true } } },
      });
      if (!order || order.buyerId !== user.id) throw new BuyerOrderError("Order not found.");
      // One dispute per order: after a ruling for the seller the order is
      // DELIVERED again, which must not reopen the window.
      if (order._count.reviews > 0) throw new BuyerOrderError("A dispute has already been raised for this order.");
      if (!canTransition(order.status, "DISPUTED")) {
        throw new BuyerOrderError("Only shipped or recently delivered orders can be disputed.");
      }
      if (!isDisputable(order.status, deliveredAt(order.trackingEvents), now)) {
        throw new BuyerOrderError(`Disputes must be opened within ${DISPUTE_WINDOW_DAYS} days of delivery.`);
      }

      const { count } = await tx.order.updateMany({
        where: { id: orderId, buyerId: user.id, status: order.status },
        data: {
          status: "DISPUTED",
          trackingEvents: [
            ...(order.trackingEvents as Prisma.InputJsonValue[]),
            trackingEvent("DISPUTED", "Dispute opened by the buyer", now),
          ],
        },
      });
      if (count === 0) throw new BuyerOrderError("This order was changed by someone else. Refresh and try again.");

      await tx.review.create({
        data: { orderId, raisedById: user.id, reason: text, status: "OPEN" },
      });
    });
  } catch (err) {
    if (err instanceof BuyerOrderError) return { error: err.message };
    throw err;
  }

  revalidatePath("/dashboard/buyer/orders");
  revalidatePath("/dashboard/admin/orders");
  return { success: true };
}
