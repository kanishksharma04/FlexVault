import { describe, it, expect, vi, afterEach } from "vitest";
import { startupWarnings, UPSTASH_MISSING_WARNING } from "../startup-checks";

describe("startupWarnings", () => {
  it("warns in production when either Upstash variable is missing", () => {
    expect(startupWarnings({ NODE_ENV: "production" })).toEqual([UPSTASH_MISSING_WARNING]);
    expect(startupWarnings({ NODE_ENV: "production", UPSTASH_REDIS_REST_URL: "https://x" })).toEqual([
      UPSTASH_MISSING_WARNING,
    ]);
  });

  it("is quiet once both are set, and outside production", () => {
    expect(
      startupWarnings({ NODE_ENV: "production", UPSTASH_REDIS_REST_URL: "https://x", UPSTASH_REDIS_REST_TOKEN: "t" })
    ).toEqual([]);
    expect(startupWarnings({ NODE_ENV: "development" })).toEqual([]);
    expect(startupWarnings({ NODE_ENV: "test" })).toEqual([]);
  });

  it("names the variables but never prints values", () => {
    expect(UPSTASH_MISSING_WARNING).toContain("UPSTASH_REDIS_REST_URL");
    expect(UPSTASH_MISSING_WARNING).toContain("UPSTASH_REDIS_REST_TOKEN");
  });
});

describe("register (instrumentation)", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  async function runRegister(env: Record<string, string>) {
    vi.resetModules();
    vi.stubEnv("UPSTASH_REDIS_REST_URL", "");
    vi.stubEnv("UPSTASH_REDIS_REST_TOKEN", "");
    for (const [k, v] of Object.entries(env)) vi.stubEnv(k, v);
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const { register } = await import("@/instrumentation");
    await register();
    return warn;
  }

  it("logs the warning once on a production Node server", async () => {
    const warn = await runRegister({ NODE_ENV: "production", NEXT_RUNTIME: "nodejs", NEXT_PHASE: "phase-production-server" });
    expect(warn).toHaveBeenCalledTimes(1);
    expect(JSON.parse(warn.mock.calls[0][0] as string)).toEqual({ level: "warn", msg: UPSTASH_MISSING_WARNING });
  });

  it("stays quiet in the edge runtime and during next build", async () => {
    expect(await runRegister({ NODE_ENV: "production", NEXT_RUNTIME: "edge" })).not.toHaveBeenCalled();
    expect(
      await runRegister({ NODE_ENV: "production", NEXT_RUNTIME: "nodejs", NEXT_PHASE: "phase-production-build" })
    ).not.toHaveBeenCalled();
  });
});
