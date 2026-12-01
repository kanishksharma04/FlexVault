import { revalidateTag } from "next/cache";
import { NextResponse, type NextRequest } from "next/server";
import { recomputeTrendScores } from "@/lib/business/trend-job";
import { isCronAuthorized } from "@/lib/cron-auth";
import { HYPE_TICKER_TAG } from "@/lib/queries/trend";

// Never cache: each call writes a new score for every product.
export const dynamic = "force-dynamic";

/**
 * Vercel Cron calls this daily (see vercel.json) with
 * `Authorization: Bearer $CRON_SECRET`; anyone else gets 401 (see
 * isCronAuthorized). Admins can also run it from /dashboard/admin/trends.
 */
export async function GET(request: NextRequest) {
  if (!isCronAuthorized(request.headers.get("authorization"))) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const summary = await recomputeTrendScores();
  revalidateTag(HYPE_TICKER_TAG, "max");
  return NextResponse.json(summary);
}
