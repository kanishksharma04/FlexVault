import { describe, it, expect, vi, beforeEach } from "vitest";
import type { NextRequest } from "next/server";

// A fake sliding window: each key gets `requests` hits, shared across calls.
const { hits, requestHeaders } = vi.hoisted(() => ({
  hits: new Map<string, number>(),
  requestHeaders: { current: new Headers() },
}));

vi.mock("@upstash/redis", () => ({ Redis: class {} }));
vi.mock("@upstash/ratelimit", () => {
  class Ratelimit {
    private max: number;
    private prefix: string;
    constructor(opts: { limiter: { max: number }; prefix: string }) {
      this.max = opts.limiter.max;
      this.prefix = opts.prefix;
    }
    async limit(key: string) {
      const id = `${this.prefix}:${key}`;
      const count = (hits.get(id) ?? 0) + 1;
      hits.set(id, count);
      return { success: count <= this.max, limit: this.max, remaining: Math.max(0, this.max - count), reset: 0 };
    }
    static slidingWindow(max: number) {
      return { max };
    }
  }
  return { Ratelimit };
});
vi.mock("next/headers", () => ({ headers: async () => requestHeaders.current }));

async function loadWithRedis(configured: boolean) {
  vi.resetModules();
  vi.stubEnv("UPSTASH_REDIS_REST_URL", configured ? "https://redis.example" : "");
  vi.stubEnv("UPSTASH_REDIS_REST_TOKEN", configured ? "token" : "");
  return import("../rate-limit");
}

function fromIp(ip: string) {
  requestHeaders.current = new Headers({ "x-forwarded-for": `${ip}, 10.0.0.1` });
}

beforeEach(() => {
  hits.clear();
  vi.unstubAllEnvs();
});

describe("rateLimitKeys", () => {
  it("keys by the first forwarded IP, and by user id when logged in", async () => {
    const { rateLimitKeys } = await loadWithRedis(false);
    const h = new Headers({ "x-forwarded-for": "203.0.113.7, 10.0.0.1" });
    expect(rateLimitKeys(h)).toEqual(["ip:203.0.113.7"]);
    expect(rateLimitKeys(h, "user1")).toEqual(["ip:203.0.113.7", "user:user1"]);
    expect(rateLimitKeys(new Headers({ "x-real-ip": "198.51.100.2" }), null)).toEqual(["ip:198.51.100.2"]);
  });
});

describe("rateLimitAction", () => {
  it("allows everything when Upstash isn't configured", async () => {
    const { rateLimitAction, rateLimitingEnabled } = await loadWithRedis(false);
    expect(rateLimitingEnabled()).toBe(false);
    fromIp("203.0.113.7");
    for (let i = 0; i < 20; i++) expect(await rateLimitAction("place-bid", 2, "10 s", { userId: "u1" })).toBeNull();
    expect(hits.size).toBe(0);
  });

  it("follows a logged-in user across IPs", async () => {
    const { rateLimitAction } = await loadWithRedis(true);
    fromIp("203.0.113.1");
    expect(await rateLimitAction("place-bid", 2, "10 s", { userId: "u1" })).toBeNull();
    fromIp("203.0.113.2");
    expect(await rateLimitAction("place-bid", 2, "10 s", { userId: "u1" })).toBeNull();
    fromIp("203.0.113.3");
    expect(await rateLimitAction("place-bid", 2, "10 s", { userId: "u1" })).toMatch(/too many attempts/i);

    // A different user on a fresh IP is unaffected.
    fromIp("203.0.113.4");
    expect(await rateLimitAction("place-bid", 2, "10 s", { userId: "u2" })).toBeNull();
  });

  it("still limits one IP spread over several accounts", async () => {
    const { rateLimitAction } = await loadWithRedis(true);
    fromIp("203.0.113.9");
    expect(await rateLimitAction("checkout", 2, "1 m", { userId: "a" })).toBeNull();
    expect(await rateLimitAction("checkout", 2, "1 m", { userId: "b" })).toBeNull();
    expect(await rateLimitAction("checkout", 2, "1 m", { userId: "c" })).toMatch(/too many attempts/i);
  });

  it("keeps separate counts per action name", async () => {
    const { rateLimitAction } = await loadWithRedis(true);
    fromIp("203.0.113.5");
    expect(await rateLimitAction("place-bid", 1, "10 s", { userId: "u1" })).toBeNull();
    expect(await rateLimitAction("checkout", 1, "1 m", { userId: "u1" })).toBeNull();
    expect(await rateLimitAction("place-bid", 1, "10 s", { userId: "u1" })).not.toBeNull();
  });
});

describe("rateLimit (route handlers)", () => {
  it("returns a 429 once the user's limit is used up, whatever the IP", async () => {
    const { rateLimit } = await loadWithRedis(true);
    const req = (ip: string) => ({ headers: new Headers({ "x-forwarded-for": ip }) }) as unknown as NextRequest;

    expect(await rateLimit(req("203.0.113.1"), "uploads", 1, "1 m", { userId: "u1" })).toBeNull();
    const limited = await rateLimit(req("203.0.113.2"), "uploads", 1, "1 m", { userId: "u1" });
    expect(limited?.status).toBe(429);
    expect(limited?.headers.get("X-RateLimit-Limit")).toBe("1");
  });
});
