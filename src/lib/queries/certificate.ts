import { cache } from "react";
import { db } from "@/lib/db";

/**
 * What the public verification page may show about a listing's certificate,
 * or null when the listing doesn't exist or wasn't approved. Only public
 * fields are selected: no emails, prices, notes or inspection photos.
 * Memoized per request: the page and its metadata both read it.
 */
export const getCertificateForVerification = cache(async function getCertificateForVerification(listingId: string) {
  if (!listingId || listingId.length > 64) return null;

  const listing = await db.listing.findUnique({
    where: { id: listingId },
    select: {
      id: true,
      condition: true,
      product: { select: { name: true, brand: true, slug: true, images: true } },
      seller: { select: { name: true, sellerTier: true } },
      authenticationRecord: { select: { status: true, certificateHash: true, reviewedAt: true } },
    },
  });
  const record = listing?.authenticationRecord;
  if (!listing || !record || record.status !== "APPROVED" || !record.certificateHash) return null;

  return {
    listingId: listing.id,
    condition: listing.condition,
    product: listing.product,
    seller: listing.seller,
    certificateHash: record.certificateHash,
    approvedAt: record.reviewedAt,
  };
});
