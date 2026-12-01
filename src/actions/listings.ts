"use server";

import { revalidatePath } from "next/cache";
import { getCurrentUser } from "@/lib/auth-guards";
import { db } from "@/lib/db";
import { isPositivePaise } from "@/lib/money";
import { refreshLowestAsk } from "@/lib/business/lowest-ask";
import { CATALOG_TAG, expireTags } from "@/lib/cache-tags";

async function assertOwnsListing(listingId: string) {
  const user = await getCurrentUser();
  if (!user) return { user: null, listing: null };
  const listing = await db.listing.findUnique({ where: { id: listingId } });
  if (!listing || (listing.sellerId !== user.id && user.role !== "ADMIN")) {
    return { user, listing: null };
  }
  return { user, listing };
}

/** `data.price` is integer paise (callers convert the rupees a seller types with toPaise). */
export async function updateListing(listingId: string, data: { price?: number; quantity?: number }) {
  const { listing } = await assertOwnsListing(listingId);
  if (!listing) return { error: "Not authorized to edit this listing." };

  if (data.price !== undefined && !isPositivePaise(data.price)) {
    return { error: "Enter a valid price." };
  }
  if (
    data.quantity !== undefined &&
    (!Number.isFinite(data.quantity) || data.quantity <= 0 || data.quantity > 999)
  ) {
    return { error: "Enter a valid quantity." };
  }

  // Build the update payload field-by-field rather than forwarding `data`
  // as-is — Prisma only rejects unknown keys, not extra *valid* Listing
  // fields (e.g. status, sellerId), so passing the caller's object through
  // directly would let a crafted call smuggle in fields beyond price/quantity.
  await db.listing.update({
    where: { id: listingId },
    data: {
      ...(data.price !== undefined ? { price: data.price } : {}),
      ...(data.quantity !== undefined ? { quantity: data.quantity } : {}),
    },
  });
  await refreshLowestAsk(listing.productId);
  revalidatePath("/dashboard/seller/listings");
  expireTags(CATALOG_TAG); // prices and stock on product pages and cards
  return { success: true };
}

export async function archiveListing(listingId: string) {
  const { listing } = await assertOwnsListing(listingId);
  if (!listing) return { error: "Not authorized to archive this listing." };

  await db.listing.update({
    where: { id: listingId },
    data: { archivedAt: new Date(), status: "ARCHIVED" },
  });
  await refreshLowestAsk(listing.productId);
  revalidatePath("/dashboard/seller/listings");
  expireTags(CATALOG_TAG); // prices and stock on product pages and cards
  return { success: true };
}
