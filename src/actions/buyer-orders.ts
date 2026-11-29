"use server";

import { revalidatePath } from "next/cache";
import type { OrderStatus } from "@prisma/client";
import { getCurrentUser } from "@/lib/auth-guards";
import { db } from "@/lib/db";
import { addressFromForm } from "@/lib/validations/address";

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
