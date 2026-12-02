import { startupWarnings } from "@/lib/startup-checks";

// Called once when a server instance starts, before it handles requests.
// Node runtime only, so the proxy's edge instance doesn't repeat the warnings,
// and not while `next build` prerenders pages.
export function register() {
  if (process.env.NEXT_RUNTIME !== "nodejs" || process.env.NEXT_PHASE === "phase-production-build") return;
  for (const warning of startupWarnings()) console.warn(warning);
}
