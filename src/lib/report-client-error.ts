import { logger } from "@/lib/logger";

/**
 * For errors an error boundary caught: React stops them reaching the global
 * handlers, so Sentry wouldn't see them otherwise. Logs a structured line and,
 * when Sentry is on, reports the error.
 */
export function reportClientError(error: Error & { digest?: string }, boundary: string) {
  logger.error("Error boundary caught an error", { boundary, error });
  if (!process.env.NEXT_PUBLIC_SENTRY_DSN) return;
  import("@sentry/nextjs")
    .then((Sentry) => Sentry.captureException(error, { tags: { boundary } }))
    .catch(() => {});
}
