import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

const { Sentry } = vi.hoisted(() => ({
  Sentry: { init: vi.fn(), captureRequestError: vi.fn(), captureException: vi.fn() },
}));
vi.mock("@sentry/nextjs", () => Sentry);

const DSN = "https://abc@o1.ingest.sentry.io/2";
const requestInfo = { path: "/checkout", method: "POST", headers: {} };
const context = { routerKind: "App Router", routePath: "/checkout", routeType: "action", renderSource: undefined, revalidateReason: undefined } as const;

async function load(env: Record<string, string>) {
  vi.resetModules();
  vi.stubEnv("SENTRY_DSN", "");
  vi.stubEnv("NEXT_PUBLIC_SENTRY_DSN", "");
  vi.stubEnv("NEXT_RUNTIME", "nodejs");
  vi.stubEnv("NEXT_PHASE", "phase-production-server");
  for (const [k, v] of Object.entries(env)) vi.stubEnv(k, v);
  vi.spyOn(console, "warn").mockImplementation(() => {});
  return import("@/instrumentation");
}

beforeEach(() => vi.clearAllMocks());
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("server instrumentation", () => {
  it("does nothing with Sentry when SENTRY_DSN is unset", async () => {
    const { register, onRequestError } = await load({});
    await register();
    await onRequestError(new Error("x"), requestInfo, context as never);
    expect(Sentry.init).not.toHaveBeenCalled();
    expect(Sentry.captureRequestError).not.toHaveBeenCalled();
  });

  it("starts Sentry and forwards request errors when SENTRY_DSN is set", async () => {
    const { register, onRequestError } = await load({ SENTRY_DSN: DSN });
    await register();
    expect(Sentry.init).toHaveBeenCalledWith(expect.objectContaining({ dsn: DSN, sendDefaultPii: false, tracesSampleRate: 0 }));

    const err = new Error("boom");
    await onRequestError(err, requestInfo, context as never);
    expect(Sentry.captureRequestError).toHaveBeenCalledWith(err, requestInfo, context);
  });

  it("starts Sentry in the edge runtime too (the proxy)", async () => {
    const { register } = await load({ SENTRY_DSN: DSN, NEXT_RUNTIME: "edge" });
    await register();
    expect(Sentry.init).toHaveBeenCalledOnce();
  });
});

describe("client instrumentation", () => {
  it("doesn't load Sentry in the browser without a DSN", async () => {
    await load({});
    await import("@/instrumentation-client");
    await new Promise((r) => setTimeout(r, 0));
    expect(Sentry.init).not.toHaveBeenCalled();
  });

  it("starts Sentry in the browser with the build-time DSN", async () => {
    await load({ NEXT_PUBLIC_SENTRY_DSN: DSN });
    await import("@/instrumentation-client");
    await vi.waitFor(() => expect(Sentry.init).toHaveBeenCalledWith(expect.objectContaining({ dsn: DSN })));
  });
});

describe("reportClientError", () => {
  it("logs a structured line and reports to Sentry only when it's on", async () => {
    await load({});
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    const { reportClientError } = await import("../report-client-error");
    const err = Object.assign(new Error("render failed"), { digest: "d1" });

    reportClientError(err, "app/error");
    expect(JSON.parse(error.mock.calls[0][0] as string)).toMatchObject({
      level: "error",
      msg: "Error boundary caught an error",
      context: { boundary: "app/error", error: { message: "render failed", digest: "d1" } },
    });
    await new Promise((r) => setTimeout(r, 0));
    expect(Sentry.captureException).not.toHaveBeenCalled();

    vi.stubEnv("NEXT_PUBLIC_SENTRY_DSN", DSN);
    reportClientError(err, "app/error");
    await vi.waitFor(() => expect(Sentry.captureException).toHaveBeenCalledWith(err, { tags: { boundary: "app/error" } }));
  });
});
