import { NextResponse, type NextRequest } from "next/server";
import { recomputeTrendScores } from "@/lib/business/trend-job";
import { isCronAuthorized } from "@/lib/cron-auth";
import { logger } from "@/lib/logger";
import { CATALOG_TAG, HYPE_TICKER_TAG, revalidateTags } from "@/lib/cache-tags";

/**
 * Runs on every call (reading the Authorization header keeps it out of the
 * prerender), so each call writes a new score for every product.
 *
 * Vercel Cron calls this daily (see vercel.json) with
 * `Authorization: Bearer $CRON_SECRET`; anyone else gets 401 (see
 * isCronAuthorized). Admins can also run it from /dashboard/admin/trends.
 */
export async function GET(request: NextRequest) {
  if (!isCronAuthorized(request.headers.get("authorization"))) {
    // Never log the header itself: it may be a near-miss of the real secret.
    logger.warn("Cron call refused", { job: "recompute-trends", cronConfigured: Boolean(process.env.CRON_SECRET) });
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const summary = await recomputeTrendScores();
  revalidateTags([CATALOG_TAG, HYPE_TICKER_TAG]);
  logger.info("Cron job finished", { job: "recompute-trends", ...summary });
  return NextResponse.json(summary);
}
