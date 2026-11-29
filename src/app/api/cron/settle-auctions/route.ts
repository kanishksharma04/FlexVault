import { timingSafeEqual } from "node:crypto";
import { NextResponse, type NextRequest } from "next/server";
import { settleEndedAuctions } from "@/lib/business/auctions";

// Never cache: each call settles whatever has ended since the last one.
export const dynamic = "force-dynamic";

/**
 * Vercel Cron calls this daily (see vercel.json) with
 * `Authorization: Bearer $CRON_SECRET`. Anyone else gets 401, and so does
 * everyone when CRON_SECRET isn't set, so a missing secret can't leave the
 * endpoint open. Settling is idempotent, so a duplicate delivery is harmless.
 */
export async function GET(request: NextRequest) {
  if (!isAuthorized(request.headers.get("authorization"))) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const summary = await settleEndedAuctions();
  return NextResponse.json(summary);
}

function isAuthorized(header: string | null): boolean {
  const secret = process.env.CRON_SECRET;
  if (!secret || !header) return false;
  const expected = Buffer.from(`Bearer ${secret}`);
  const actual = Buffer.from(header);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}
