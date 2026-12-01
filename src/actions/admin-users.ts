"use server";

import { revalidatePath } from "next/cache";
import { CATALOG_TAG, expireTags } from "@/lib/cache-tags";
import { db } from "@/lib/db";
import { assertAdmin } from "@/lib/auth-guards";
import { Role, SellerTier } from "@prisma/client";

export async function updateUser(id: string, data: { role?: Role; sellerTier?: SellerTier; isProMember?: boolean }) {
  const admin = await assertAdmin();
  if (!admin) return { error: "Not authorized." };
  if (data.role && !(Object.values(Role) as string[]).includes(data.role)) {
    return { error: "Invalid role." };
  }
  if (data.sellerTier && !(Object.values(SellerTier) as string[]).includes(data.sellerTier)) {
    return { error: "Invalid seller tier." };
  }
  if (admin.id === id && data.role && data.role !== "ADMIN") {
    return { error: "You cannot remove your own admin role." };
  }
  // Whitelist fields explicitly instead of forwarding `data` as-is — Prisma
  // only rejects unknown keys, not extra *valid* User fields (e.g.
  // passwordHash, email), so a crafted call could otherwise smuggle those in.
  await db.user.update({
    where: { id },
    data: {
      ...(data.role !== undefined ? { role: data.role } : {}),
      ...(data.sellerTier !== undefined ? { sellerTier: data.sellerTier } : {}),
      ...(data.isProMember !== undefined ? { isProMember: data.isProMember } : {}),
    },
  });
  revalidatePath("/dashboard/admin/users");
  if (data.sellerTier !== undefined) expireTags(CATALOG_TAG); // product pages show each seller's tier
  return { success: true };
}

export async function archiveUser(id: string) {
  const admin = await assertAdmin();
  if (!admin) return { error: "Not authorized." };
  if (admin.id === id) return { error: "You cannot archive your own account." };
  await db.user.update({ where: { id }, data: { archivedAt: new Date() } });
  revalidatePath("/dashboard/admin/users");
  return { success: true };
}
