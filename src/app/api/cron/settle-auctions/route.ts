import { NextResponse, type NextRequest } from "next/server";
import { settleEndedAuctions } from "@/lib/business/auctions";
import { isCronAuthorized } from "@/lib/cron-auth";

// Never cache: each call settles whatever has ended since the last one.
export const dynamic = "force-dynamic";

/**
 * Vercel Cron calls this daily (see vercel.json) with
 * `Authorization: Bearer $CRON_SECRET`; anyone else gets 401 (see
 * isCronAuthorized). Settling is idempotent, so a duplicate delivery is
 * harmless.
 */
export async function GET(request: NextRequest) {
  if (!isCronAuthorized(request.headers.get("authorization"))) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const summary = await settleEndedAuctions();
  return NextResponse.json(summary);
}
