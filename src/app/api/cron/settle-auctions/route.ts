import { NextResponse, type NextRequest } from "next/server";
import { settleEndedAuctions } from "@/lib/business/auctions";
import { isCronAuthorized } from "@/lib/cron-auth";
import { logger } from "@/lib/logger";
import { CATALOG_TAG, revalidateTags } from "@/lib/cache-tags";

/**
 * Runs on every call (reading the Authorization header keeps it out of the
 * prerender), so each call settles whatever has ended since the last one.
 *
 * Vercel Cron calls this daily (see vercel.json) with
 * `Authorization: Bearer $CRON_SECRET`; anyone else gets 401 (see
 * isCronAuthorized). Settling is idempotent, so a duplicate delivery is
 * harmless.
 */
export async function GET(request: NextRequest) {
  if (!isCronAuthorized(request.headers.get("authorization"))) {
    // Never log the header itself: it may be a near-miss of the real secret.
    logger.warn("Cron call refused", { job: "settle-auctions", cronConfigured: Boolean(process.env.CRON_SECRET) });
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const summary = await settleEndedAuctions();
  // Settled auctions leave the product pages and listing counts.
  if (summary.sold + summary.unsold > 0) revalidateTags([CATALOG_TAG]);
  logger.info("Cron job finished", { job: "settle-auctions", ...summary });
  return NextResponse.json(summary);
}
