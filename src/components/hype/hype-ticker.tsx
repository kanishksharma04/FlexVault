import { getCachedHypeTicker } from "@/lib/queries/cached";
import { HypeTickerMarquee } from "./hype-ticker-marquee";

/**
 * The site-wide marquee. It reads the shared, minute-long cached copy, so it
 * prerenders into every page's static shell and costs no query per visit.
 */
export async function HypeTicker() {
  const entries = await getCachedHypeTicker(18);
  if (entries.length === 0) return null;
  return <HypeTickerMarquee entries={entries} />;
}
