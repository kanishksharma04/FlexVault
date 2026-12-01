import { timingSafeEqual } from "node:crypto";

/**
 * Vercel Cron calls the /api/cron routes with `Authorization: Bearer
 * $CRON_SECRET`. Anything else is refused, and so is everything when
 * CRON_SECRET isn't set, so a missing secret can't leave a job open.
 */
export function isCronAuthorized(header: string | null): boolean {
  const secret = process.env.CRON_SECRET;
  if (!secret || !header) return false;
  const expected = Buffer.from(`Bearer ${secret}`);
  const actual = Buffer.from(header);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}
