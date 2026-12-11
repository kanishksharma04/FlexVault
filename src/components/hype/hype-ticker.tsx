import { connection } from "next/server";
import { getCachedHypeTicker } from "@/lib/queries/trend";
import { HypeTickerMarquee } from "./hype-ticker-marquee";

export async function HypeTicker() {
  // The ticker is live data in the root layout. Without this, `next build`
  // ran its query while trying to prerender every page (hitting the
  // production database on each deploy, and failing noisily without one)
  // before the page went dynamic anyway. Wait for a real request instead
  // (this has to stay outside the cached function, which can't call it).
  await connection();
  const entries = await getCachedHypeTicker(18);
  if (entries.length === 0) return null;
  return <HypeTickerMarquee entries={entries} />;
}
