import type { Instrumentation } from "next";
import { logger } from "@/lib/logger";
import { sentryOptions } from "@/lib/sentry";
import { startupWarnings } from "@/lib/startup-checks";

// Called once when a server instance starts (Node and edge), before it
// handles requests.
export async function register() {
  // Optional error tracking: nothing is loaded without SENTRY_DSN.
  const options = sentryOptions(process.env.SENTRY_DSN);
  if (options) {
    const Sentry = await import("@sentry/nextjs");
    Sentry.init(options);
  }

  // Node only, so the proxy's edge instance doesn't repeat the warnings, and
  // not while `next build` prerenders pages.
  if (process.env.NEXT_RUNTIME !== "nodejs" || process.env.NEXT_PHASE === "phase-production-build") return;
  for (const warning of startupWarnings()) logger.warn(warning);
}

// Server errors from rendering, route handlers, Server Actions and the proxy.
// Next.js already prints them; this forwards them to Sentry when it's on.
export const onRequestError: Instrumentation.onRequestError = async (error, request, context) => {
  if (!process.env.SENTRY_DSN) return;
  const { captureRequestError } = await import("@sentry/nextjs");
  captureRequestError(error, request, context);
};
