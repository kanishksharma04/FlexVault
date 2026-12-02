import { describe, it, expect } from "vitest";
import type { ErrorEvent } from "@sentry/nextjs";
import { scrubEvent, sentryOptions } from "../sentry";
import { sentryIngestOrigin } from "../security-headers";

const DSN = "https://abc123@o4501.ingest.us.sentry.io/4502";

describe("sentryOptions", () => {
  it("is off (null) without a DSN", () => {
    expect(sentryOptions(undefined)).toBeNull();
    expect(sentryOptions("")).toBeNull();
  });

  it("reports errors only, without default PII, through the scrubber", () => {
    expect(sentryOptions(DSN)).toMatchObject({ dsn: DSN, tracesSampleRate: 0, sendDefaultPii: false, beforeSend: scrubEvent });
  });
});

describe("sentryIngestOrigin", () => {
  it("is the DSN's https origin, or null", () => {
    expect(sentryIngestOrigin(DSN)).toBe("https://o4501.ingest.us.sentry.io");
    expect(sentryIngestOrigin(undefined)).toBeNull();
    expect(sentryIngestOrigin("not a dsn")).toBeNull();
    expect(sentryIngestOrigin("http://abc@sentry.local/1")).toBeNull();
  });
});

describe("scrubEvent", () => {
  it("strips cookies, auth headers, IPs, form bodies, query strings and user details", () => {
    const event = scrubEvent({
      type: undefined,
      message: "checkout failed for asha@flexvault.in",
      request: {
        url: "https://flex-vault.vercel.app/reset-password?token=secret123",
        query_string: "token=secret123",
        cookies: { "authjs.session-token": "abc" },
        data: { password: "hunter22", line1: "12 MG Road" },
        headers: { cookie: "a=b", Authorization: "Bearer x", "x-forwarded-for": "1.2.3.4", "user-agent": "UA" },
      },
      user: { id: "u1", email: "asha@flexvault.in", ip_address: "1.2.3.4" },
      extra: { token: "tok", orderId: "o1" },
      contexts: { checkout: { address: { city: "Pune" }, step: 2 } },
      exception: { values: [{ type: "Error", value: "no stock for asha@flexvault.in" }] },
      breadcrumbs: [{ message: "fetch asha@flexvault.in", data: { password: "x", url: "/api" } }],
    } as ErrorEvent);

    expect(event.request).toEqual({ url: "https://flex-vault.vercel.app/reset-password", headers: { "user-agent": "UA" } });
    expect(event.user).toEqual({ id: "u1" });
    expect(event.extra).toEqual({ token: "[redacted]", orderId: "o1" });
    expect(event.contexts).toEqual({ checkout: { address: "[redacted]", step: 2 } });
    expect(event.message).toBe("checkout failed for as***@flexvault.in");
    expect(event.exception?.values?.[0].value).toBe("no stock for as***@flexvault.in");
    expect(event.breadcrumbs?.[0]).toEqual({ message: "fetch as***@flexvault.in", data: { password: "[redacted]", url: "/api" } });
    expect(JSON.stringify(event)).not.toMatch(/secret123|hunter22|12 MG Road|Bearer|1\.2\.3\.4|authjs/);
  });

  it("drops an anonymous user entirely", () => {
    expect(scrubEvent({ type: undefined, user: { ip_address: "1.2.3.4" } } as ErrorEvent).user).toEqual({});
  });
});
