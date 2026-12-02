"use server";

import { revalidatePath } from "next/cache";
import { CATALOG_TAG, expireTags } from "@/lib/cache-tags";
import { VERIFY_EMAIL_FIRST, getCurrentUser } from "@/lib/auth-guards";
import { db } from "@/lib/db";
import { rateLimitAction } from "@/lib/rate-limit";
import { after } from "next/server";
import { sendEmail } from "@/lib/email";
import { orderConfirmationEmail } from "@/lib/email-templates";
import { commissionRateFor, insuranceFee as insuranceFeeFor, isInsurable } from "@/lib/business/fees";
import { refreshLowestAsk } from "@/lib/business/lowest-ask";

export type CheckoutState = {
  error?: string;
  success?: boolean;
  orderIds?: string[];
};

class ListingUnavailableError extends Error {}

export async function submitOrder(_prev: CheckoutState, formData: FormData): Promise<CheckoutState> {
  const user = await getCurrentUser();
  if (!user) return { error: "You must be logged in to check out." };
  if (!user.emailVerified) return { error: VERIFY_EMAIL_FIRST };

  const limitError = await rateLimitAction("checkout", 5, "1 m", { userId: user.id });
  if (limitError) return { error: limitError };

  // Deduped: a repeated id must not buy (or be charged for) the same item twice.
  const listingIds = [...new Set(formData.getAll("listingId").map(String).filter(Boolean))];
  if (listingIds.length === 0) return { error: "Your cart is empty." };

  const insuranceListingIds = new Set(formData.getAll("insuranceListingId").map(String));

  const fullName = String(formData.get("fullName") ?? "").trim();
  const line1 = String(formData.get("line1") ?? "").trim();
  const line2 = String(formData.get("line2") ?? "").trim();
  const city = String(formData.get("city") ?? "").trim();
  const state = String(formData.get("state") ?? "").trim();
  const pincode = String(formData.get("pincode") ?? "").trim();
  const phone = String(formData.get("phone") ?? "").trim();

  if (!fullName || !line1 || !city || !state || !pincode || !phone) {
    return { error: "Fill in all required shipping fields." };
  }
  if (!/^\d{6}$/.test(pincode)) {
    return { error: "Enter a valid 6-digit pincode." };
  }
  if (!/^[6-9]\d{9}$/.test(phone)) {
    return { error: "Enter a valid 10-digit phone number." };
  }

  const listings = await db.listing.findMany({
    where: { id: { in: listingIds }, status: "ACTIVE" },
    include: { seller: true, product: true },
  });

  if (listings.length !== listingIds.length) {
    return { error: "One or more items in your cart are no longer available." };
  }
  for (const listing of listings) {
    // Auctions are won by bidding; a crafted request must not buy one outright.
    if (listing.listingType !== "FIXED" && listing.listingType !== "PREORDER") {
      return { error: "Auction items can only be won by bidding." };
    }
    if (listing.sellerId === user.id) {
      return { error: "You can't buy your own listing." };
    }
    if (listing.seller.archivedAt || listing.product.archivedAt) {
      return { error: "One or more items in your cart are no longer available." };
    }
  }

  const orderIds = await db.$transaction(async (tx) => {
    const address = await tx.address.create({
      data: { userId: user.id, fullName, line1, line2: line2 || null, city, state, pincode, phone },
    });

    const ids: string[] = [];

    for (const listing of listings) {
      const commissionRate = commissionRateFor(listing.seller.sellerTier, listing.seller.isProMember);

      // Prices are integer paise; the fee is rounded to whole paise.
      const insuranceOpted = isInsurable(listing.price) && insuranceListingIds.has(listing.id);
      const insuranceFee = insuranceOpted ? insuranceFeeFor(listing.price) : 0;

      // Take one unit with a conditional update, so concurrent checkouts
      // can't oversell: once stock hits 0 the WHERE matches nothing.
      const claimed = await tx.listing.updateMany({
        where: { id: listing.id, status: "ACTIVE", quantity: { gte: 1 } },
        data: { quantity: { decrement: 1 } },
      });
      if (claimed.count === 0) throw new ListingUnavailableError();

      // This transaction now holds the row lock, so the read is current.
      // Only the last unit sells the listing out.
      const { quantity } = await tx.listing.findUniqueOrThrow({
        where: { id: listing.id },
        select: { quantity: true },
      });
      if (quantity === 0) {
        await tx.listing.update({ where: { id: listing.id }, data: { status: "SOLD" } });
        await refreshLowestAsk(listing.productId, tx);
      }

      const order = await tx.order.create({
        data: {
          buyerId: user.id,
          listingId: listing.id,
          price: listing.price,
          commissionRate,
          insuranceOpted,
          insuranceFee,
          addressId: address.id,
          status: "PLACED",
          trackingEvents: [
            { status: "PLACED", label: "Order placed & payment secured in escrow", at: new Date().toISOString() },
          ],
        },
      });

      // Every sale moves the market price (market page, product charts).
      await tx.pricePoint.create({ data: { productId: listing.productId, price: listing.price } });

      ids.push(order.id);
    }

    return ids;
  }).catch((err) => {
    if (err instanceof ListingUnavailableError) return null;
    throw err;
  });

  if (!orderIds) {
    return { error: "One or more items in your cart were just purchased by someone else." };
  }

  if (user.email) {
    const total = listings.reduce((sum, listing) => {
      const insuranceOpted = isInsurable(listing.price) && insuranceListingIds.has(listing.id);
      return sum + listing.price + (insuranceOpted ? insuranceFeeFor(listing.price) : 0);
    }, 0);

    const message = {
      to: user.email,
      ...orderConfirmationEmail({
        buyerName: user.name || "there",
        items: listings.map((listing) => ({ productName: listing.product.name, price: listing.price })),
        total,
      }),
    };
    after(() => sendEmail(message));
  }

  revalidatePath("/dashboard/buyer");
  // Stock, lowest asks and the price history changed on every product bought.
  expireTags(CATALOG_TAG);
  return { success: true, orderIds };
}
