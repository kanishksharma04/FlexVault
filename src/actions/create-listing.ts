"use server";

import { revalidatePath } from "next/cache";
import { VERIFY_EMAIL_FIRST, requireRole } from "@/lib/auth-guards";
import { db } from "@/lib/db";
import { toPaise } from "@/lib/money";
import { refreshLowestAsk } from "@/lib/business/lowest-ask";
import { createListingSchema } from "@/lib/validations/listing";
import { rateLimitAction } from "@/lib/rate-limit";

export type CreateListingState = {
  error?: string;
  success?: boolean;
  listingId?: string;
};

export async function createListing(_prev: CreateListingState, formData: FormData): Promise<CreateListingState> {
  const seller = await requireRole("SELLER", "ADMIN");
  if (!seller) return { error: "You must be logged in as a seller to list an item." };
  if (!seller.emailVerified) return { error: VERIFY_EMAIL_FIRST };

  const limitError = await rateLimitAction("create-listing", 10, "1 m", { userId: seller.id });
  if (limitError) return { error: limitError };

  // The sell form takes rupees; the listing stores integer paise. Blank or
  // non-numeric input becomes NaN/0 and fails the schema's price check.
  const rawPrice = String(formData.get("price") ?? "").trim();
  const rawQuantity = String(formData.get("quantity") ?? "").trim();
  const parsed = createListingSchema.safeParse({
    productId: String(formData.get("productId") ?? ""),
    price: rawPrice ? toPaise(Number(rawPrice)) : Number.NaN,
    quantity: rawQuantity ? Number(rawQuantity) : 1,
    condition: String(formData.get("condition") ?? "NEW"),
    listingType: String(formData.get("listingType") ?? "FIXED"),
    size: String(formData.get("size") ?? ""),
    photos: formData.getAll("photoUrl").map(String).filter(Boolean),
  });
  if (!parsed.success) return { error: parsed.error.issues[0]?.message ?? "Check the listing details." };
  const { productId, price, quantity, condition, listingType, size, photos } = parsed.data;

  const product = await db.product.findUnique({ where: { id: productId }, select: { archivedAt: true } });
  if (!product || product.archivedAt) return { error: "Product not found." };

  const auctionEndsAt = listingType === "AUCTION" ? new Date(Date.now() + 5 * 86_400_000) : null;
  const preorderShipsAt = listingType === "PREORDER" ? new Date(Date.now() + 21 * 86_400_000) : null;

  // One nested write: the listing and its authentication record are created
  // together or not at all, so the queue never has a listing it can't review.
  const listing = await db.listing.create({
    data: {
      sellerId: seller.id,
      productId,
      price,
      quantity,
      condition,
      listingType,
      size,
      status: "PENDING_AUTH",
      auctionEndsAt,
      preorderShipsAt,
      authenticationRecord: {
        create: { status: "PENDING", inspectionPhotos: photos },
      },
    },
    select: { id: true },
  });
  // New listings wait for authentication (PENDING_AUTH), so this changes
  // nothing today; it keeps the column right if that ever changes.
  await refreshLowestAsk(productId);

  revalidatePath("/dashboard/seller/listings");
  return { success: true, listingId: listing.id };
}
