"use server";

import { revalidatePath } from "next/cache";
import { getCurrentUser, requireRole } from "@/lib/auth-guards";
import { db } from "@/lib/db";

export type MembershipResult = { success: true } | { error: string };

function revalidateMembershipPages() {
  revalidatePath("/pro");
  revalidatePath("/dashboard/seller/pro");
  revalidatePath("/dashboard/seller");
}

/**
 * Pro is a demo: upgrading is free and nothing is charged. Its perks
 * (mainly lower commission) are seller perks, so only sellers can upgrade.
 */
export async function upgradeToPro(): Promise<MembershipResult> {
  const seller = await requireRole("SELLER");
  if (!seller) return { error: "Pro is for sellers. Log in with a seller account to upgrade." };

  const { count } = await db.user.updateMany({ where: { id: seller.id, isProMember: false }, data: { isProMember: true } });
  if (count === 0) return { error: "You're already a Pro member." };

  revalidateMembershipPages();
  return { success: true };
}

/** Ends Pro membership. Anyone who has it can leave, including accounts made Pro before it was seller-only. */
export async function downgradeFromPro(): Promise<MembershipResult> {
  const user = await getCurrentUser();
  if (!user) return { error: "Log in to manage your membership." };

  const { count } = await db.user.updateMany({ where: { id: user.id, isProMember: true }, data: { isProMember: false } });
  if (count === 0) return { error: "You don't have a Pro membership." };

  revalidateMembershipPages();
  return { success: true };
}
