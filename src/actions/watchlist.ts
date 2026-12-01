"use server";

import { revalidatePath } from "next/cache";
import { getCurrentUser } from "@/lib/auth-guards";
import { db } from "@/lib/db";

/**
 * Watch state isn't part of any cached page (product pages stream it in per
 * visitor), so there's no tag to expire; refresh the watchlist dashboard.
 */
export async function toggleWatchlist(productId: string) {
  const user = await getCurrentUser();
  if (!user) return { error: "Log in to save items to your watchlist." };

  const existing = await db.watchlistItem.findUnique({
    where: { userId_productId: { userId: user.id, productId } },
  });

  if (existing) {
    await db.watchlistItem.delete({ where: { id: existing.id } });
    revalidatePath("/dashboard/buyer/watchlist");
    return { watching: false };
  }

  await db.watchlistItem.create({ data: { userId: user.id, productId } });
  revalidatePath("/dashboard/buyer/watchlist");
  return { watching: true };
}
