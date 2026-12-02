// Checks run once when a server instance starts (see src/instrumentation.ts).

export const UPSTASH_MISSING_WARNING =
  "[startup] UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN are not set: rate limiting is OFF " +
  "for login, signup, password reset, bids, checkout, listings, uploads, search and contact. " +
  "Connect an Upstash Redis database to enable it.";

/** Returns the warnings that apply to this environment (names only, never values). */
export function startupWarnings(env: Record<string, string | undefined> = process.env) {
  const warnings: string[] = [];
  if (env.NODE_ENV === "production" && !(env.UPSTASH_REDIS_REST_URL && env.UPSTASH_REDIS_REST_TOKEN)) {
    warnings.push(UPSTASH_MISSING_WARNING);
  }
  return warnings;
}
