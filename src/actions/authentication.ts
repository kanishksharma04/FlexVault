"use server";

import { revalidatePath } from "next/cache";
import { CATALOG_TAG, expireTags } from "@/lib/cache-tags";
import { requireRole } from "@/lib/auth-guards";
import { db } from "@/lib/db";
import { generateCertificateHash } from "@/lib/business/certificate";
import { refreshLowestAsk } from "@/lib/business/lowest-ask";
import { after } from "next/server";
import { sendEmail } from "@/lib/email";
import { authenticationDecisionEmail } from "@/lib/email-templates";

export async function reviewAuthentication(
  recordId: string,
  decision: "APPROVED" | "REJECTED",
  notes: string
) {
  const reviewer = await requireRole("ADMIN", "AUTHENTICATOR");
  if (!reviewer) return { error: "Not authorized." };
  if (decision === "REJECTED" && !notes.trim()) {
    return { error: "A reason is required to reject a listing." };
  }

  // The PENDING check and the decision are one conditional UPDATE inside a
  // single transaction, so two reviewers acting at once can't both decide:
  // the second UPDATE waits on the row lock, then matches no PENDING row.
  const reviewed = await db.$transaction(async (tx) => {
    const record = await tx.authenticationRecord.findUnique({
      where: { id: recordId },
      select: {
        listingId: true,
        listing: {
          select: {
            productId: true,
            seller: { select: { email: true, name: true } },
            product: { select: { name: true } },
          },
        },
      },
    });
    if (!record) return null;

    const { count } = await tx.authenticationRecord.updateMany({
      where: { id: recordId, status: "PENDING" },
      data: {
        status: decision,
        notes,
        authenticatorId: reviewer.id,
        reviewedAt: new Date(),
        certificateHash: decision === "APPROVED" ? generateCertificateHash(record.listingId) : null,
      },
    });
    if (count === 0) return null;

    await tx.listing.update({
      where: { id: record.listingId },
      data: { status: decision === "APPROVED" ? "ACTIVE" : "REJECTED" },
    });
    await refreshLowestAsk(record.listing.productId, tx);
    return record;
  });

  if (!reviewed) return { error: "This item has already been reviewed." };

  // Only after the transaction has committed, so a rolled-back review never
  // emails the seller.
  if (reviewed.listing.seller.email) {
    const message = {
      to: reviewed.listing.seller.email,
      ...authenticationDecisionEmail({
        sellerName: reviewed.listing.seller.name || "there",
        productName: reviewed.listing.product.name,
        decision,
        notes,
      }),
    };
    after(() => sendEmail(message));
  }

  revalidatePath("/dashboard/admin/authentication");
  revalidatePath("/dashboard/admin");
  // An approved listing goes on sale (and a certificate preview appears).
  expireTags(CATALOG_TAG);
  return { success: true };
}
