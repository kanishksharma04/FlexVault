"use server";

import { revalidatePath } from "next/cache";
import { assertAdmin } from "@/lib/auth-guards";
import { db } from "@/lib/db";

export type PayoutActionResult = { error?: string; success?: boolean };

/**
 * An admin records that a pending payout was sent. Only while the order is
 * still DELIVERED: a disputed order's payout is on hold until it's resolved.
 */
export async function markPayoutPaid(payoutId: string): Promise<PayoutActionResult> {
  if (!(await assertAdmin())) return { error: "Not authorized." };
  if (typeof payoutId !== "string" || !payoutId) return { error: "Payout not found." };

  const { count } = await db.payout.updateMany({
    where: { id: payoutId, status: "PENDING", order: { status: "DELIVERED" } },
    data: { status: "PAID", paidAt: new Date() },
  });
  if (count === 0) {
    const payout = await db.payout.findUnique({
      where: { id: payoutId },
      select: { status: true, order: { select: { status: true } } },
    });
    if (!payout) return { error: "Payout not found." };
    if (payout.status === "PAID") return { error: "This payout has already been paid." };
    return { error: `This order is ${payout.order.status}, so its payout is on hold.` };
  }

  revalidatePath("/dashboard/admin/payouts");
  revalidatePath("/dashboard/seller/payouts");
  return { success: true };
}
