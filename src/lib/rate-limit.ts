import { Ratelimit } from "@upstash/ratelimit";
import { Redis } from "@upstash/redis";
import type { NextRequest } from "next/server";
import { headers } from "next/headers";

// No Redis credentials until a database is connected (e.g. via the Vercel
// Storage tab or Upstash console) — skip limiting rather than crash routes
// that work fine without it in local dev and CI.
const redis =
  process.env.UPSTASH_REDIS_REST_URL && process.env.UPSTASH_REDIS_REST_TOKEN
    ? new Redis({ url: process.env.UPSTASH_REDIS_REST_URL, token: process.env.UPSTASH_REDIS_REST_TOKEN })
    : null;

const limiters = new Map<string, Ratelimit>();

function getLimiter(name: string, requests: number, window: Window) {
  if (!redis) return null;
  let limiter = limiters.get(name);
  if (!limiter) {
    limiter = new Ratelimit({
      redis,
      limiter: Ratelimit.slidingWindow(requests, window),
      prefix: `ratelimit:${name}`,
    });
    limiters.set(name, limiter);
  }
  return limiter;
}

function clientIpFromHeaders(reqHeaders: Headers) {
  return (
    reqHeaders.get("x-forwarded-for")?.split(",")[0]?.trim() ?? reqHeaders.get("x-real-ip") ?? "unknown"
  );
}

type Window = `${number} ${"s" | "m"}`;

/**
 * Who a request is counted against: always the client IP, and the user too
 * when one is logged in. Keying by user id as well stops a logged-in user
 * from dodging the limit by rotating IPs; keying by IP as well stops one
 * client from spreading requests over many accounts.
 */
export function rateLimitKeys(reqHeaders: Headers, userId?: string | null) {
  const keys = [`ip:${clientIpFromHeaders(reqHeaders)}`];
  if (userId) keys.push(`user:${userId}`);
  return keys;
}

// Every key must be under the limit; any one over it rejects the request.
async function limitAll(limiter: Ratelimit, keys: string[]) {
  const results = await Promise.all(keys.map((key) => limiter.limit(key)));
  return results.find((r) => !r.success) ?? results[0];
}

/**
 * Returns null when the request is allowed, or a 429 response when the limit
 * for `name` has been exceeded for this IP (or, with `userId`, this user).
 * No-op (always allows) until UPSTASH_REDIS_REST_URL/TOKEN are set.
 */
export async function rateLimit(
  req: NextRequest,
  name: string,
  requests: number,
  window: Window,
  options: { userId?: string | null } = {}
) {
  const limiter = getLimiter(name, requests, window);
  if (!limiter) return null;

  const { success, limit, remaining, reset } = await limitAll(limiter, rateLimitKeys(req.headers, options.userId));
  if (success) return null;

  return Response.json(
    { error: "Too many requests. Please slow down." },
    {
      status: 429,
      headers: {
        "X-RateLimit-Limit": String(limit),
        "X-RateLimit-Remaining": String(remaining),
        "X-RateLimit-Reset": String(reset),
      },
    }
  );
}

/**
 * Same limiting as `rateLimit`, but for use in Server Actions and other
 * request-scoped contexts that don't have a `NextRequest` (e.g. `next-auth`'s
 * `authorize` callback). Pass `userId` when the caller is logged in so the
 * limit follows the account as well as the IP. Returns an error message when
 * the limit for `name` has been exceeded, or null when the request is allowed.
 */
export async function rateLimitAction(
  name: string,
  requests: number,
  window: Window,
  options: { userId?: string | null } = {}
) {
  const limiter = getLimiter(name, requests, window);
  if (!limiter) return null;

  const { success } = await limitAll(limiter, rateLimitKeys(await headers(), options.userId));
  if (success) return null;

  return "Too many attempts. Please slow down and try again shortly.";
}

/** True when rate limiting is active (Upstash credentials are configured). */
export function rateLimitingEnabled() {
  return redis !== null;
}
