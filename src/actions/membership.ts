"use server";

import { revalidatePath } from "next/cache";
import { getCurrentUser } from "@/lib/auth-guards";
import { db } from "@/lib/db";

export async function upgradeToPro() {
  const user = await getCurrentUser();
  if (!user) return { error: "Log in to upgrade." };

  await db.user.update({ where: { id: user.id }, data: { isProMember: true } });
  revalidatePath("/dashboard/seller/pro");
  revalidatePath("/dashboard/buyer");
  return { success: true };
}
