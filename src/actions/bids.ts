"use server";

import { expireTags, productTag } from "@/lib/cache-tags";
import { Prisma } from "@prisma/client";
import { VERIFY_EMAIL_FIRST, getCurrentUser } from "@/lib/auth-guards";
import { db } from "@/lib/db";
import { rateLimitAction } from "@/lib/rate-limit";
import { after } from "next/server";
import { sendEmail } from "@/lib/email";
import { outbidEmail } from "@/lib/email-templates";
import { openingBidFloor } from "@/lib/business/fees";
import { formatINR, isPositivePaise, toPaise } from "@/lib/money";

export type PlaceBidState = {
  error?: string;
  success?: boolean;
};

type OutbidNotice = { email: string; name: string } | null;

export async function placeBid(_prev: PlaceBidState, formData: FormData): Promise<PlaceBidState> {
  const user = await getCurrentUser();
  if (!user) return { error: "Log in to place a bid." };
  if (!user.emailVerified) return { error: VERIFY_EMAIL_FIRST };

  const limitError = await rateLimitAction("place-bid", 10, "10 s", { userId: user.id });
  if (limitError) return { error: limitError };

  const listingId = String(formData.get("listingId") ?? "");
  // The form takes rupees; everything past this point is integer paise.
  const amount = toPaise(Number(formData.get("amount")));

  if (!listingId || !isPositivePaise(amount)) {
    return { error: "Enter a valid bid amount." };
  }

  // The top-bid check and the write both happen inside one Serializable
  // transaction, so two bids racing to beat the same current top can't both
  // succeed — Postgres aborts the loser with a serialization failure (P2034)
  // instead of silently accepting two "highest" bids.
  type Outcome =
    | { success: true; outbidNotice: OutbidNotice; productName: string; productSlug: string }
    | { success: false; error: string };

  let outcome: Outcome;
  try {
    outcome = await db.$transaction(
      async (tx): Promise<Outcome> => {
        const listing = await tx.listing.findUnique({
          where: { id: listingId },
          include: {
            bids: {
              orderBy: { amount: "desc" },
              take: 1,
              include: { bidder: { select: { id: true, name: true, email: true } } },
            },
            product: { select: { name: true, slug: true } },
          },
        });

        if (!listing || listing.listingType !== "AUCTION" || listing.status !== "ACTIVE") {
          return { success: false, error: "This auction is no longer active." };
        }
        if (listing.sellerId === user.id) {
          return { success: false, error: "You cannot bid on your own listing." };
        }
        if (listing.auctionEndsAt && listing.auctionEndsAt < new Date()) {
          return { success: false, error: "This auction has ended." };
        }

        const previousTop = listing.bids[0] ?? null;
        const currentTop = previousTop?.amount ?? openingBidFloor(listing.price);
        if (amount <= currentTop) {
          return { success: false, error: `Bid must be higher than ${formatINR(currentTop)}.` };
        }

        await tx.bid.updateMany({
          where: { listingId, status: "ACTIVE" },
          data: { status: "OUTBID" },
        });
        await tx.bid.create({
          data: { listingId, bidderId: user.id, amount, status: "ACTIVE" },
        });

        // The previous top bidder (if any, and if it isn't this same bidder
        // raising their own bid) gets notified they've been outbid.
        const outbidNotice: OutbidNotice =
          previousTop && previousTop.bidderId !== user.id && previousTop.bidder.email
            ? { email: previousTop.bidder.email, name: previousTop.bidder.name || "there" }
            : null;

        return { success: true, outbidNotice, productName: listing.product.name, productSlug: listing.product.slug };
      },
      { isolationLevel: Prisma.TransactionIsolationLevel.Serializable }
    );
  } catch (err) {
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2034") {
      return { error: "Someone else bid at the same moment — please try again." };
    }
    throw err;
  }

  if (!outcome.success) return { error: outcome.error };

  // The new top bid shows on the product page (and nowhere else that's cached).
  expireTags(productTag(outcome.productSlug));
  if (outcome.outbidNotice) {
    const message = {
      to: outcome.outbidNotice.email,
      ...outbidEmail({ bidderName: outcome.outbidNotice.name, productName: outcome.productName, newTopBid: amount, productSlug: outcome.productSlug }),
    };
    after(() => sendEmail(message));
  }
  return { success: true };
}
