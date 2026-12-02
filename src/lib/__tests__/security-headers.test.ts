import { describe, it, expect } from "vitest";
import { buildContentSecurityPolicy, securityHeaders } from "../security-headers";

function directives(csp: string) {
  return Object.fromEntries(
    csp.split("; ").map((d) => {
      const [name, ...values] = d.split(" ");
      return [name, values];
    })
  );
}

describe("buildContentSecurityPolicy", () => {
  const prod = directives(buildContentSecurityPolicy({ isDev: false, upgradeInsecureRequests: true }));

  it("forbids framing and plugins", () => {
    expect(prod["frame-ancestors"]).toEqual(["'none'"]);
    expect(prod["object-src"]).toEqual(["'none'"]);
    expect(prod["base-uri"]).toEqual(["'self'"]);
  });

  it("allows only this origin's scripts plus inline (theme script, RSC payload), and no eval in production", () => {
    expect(prod["script-src"]).toEqual(["'self'", "'unsafe-inline'"]);
    expect(prod["default-src"]).toEqual(["'self'"]);
  });

  it("allows eval only in development", () => {
    const dev = directives(buildContentSecurityPolicy({ isDev: true, upgradeInsecureRequests: false }));
    expect(dev["script-src"]).toContain("'unsafe-eval'");
  });

  it("lets Google sign-in redirect and Google avatars load", () => {
    expect(prod["form-action"]).toEqual(["'self'", "https://accounts.google.com"]);
    expect(prod["img-src"]).toEqual(expect.arrayContaining(["'self'", "data:", "blob:", "https://lh3.googleusercontent.com"]));
  });

  it("upgrades insecure requests only when asked (never on http://localhost)", () => {
    expect("upgrade-insecure-requests" in prod).toBe(true);
    const local = directives(buildContentSecurityPolicy({ isDev: false, upgradeInsecureRequests: false }));
    expect("upgrade-insecure-requests" in local).toBe(false);
  });
});

describe("securityHeaders", () => {
  it("sends CSP, frame, HSTS and the existing hardening headers", () => {
    const headers = Object.fromEntries(
      securityHeaders({ isDev: false, upgradeInsecureRequests: true }).map((h) => [h.key, h.value])
    );
    expect(headers["Content-Security-Policy"]).toContain("frame-ancestors 'none'");
    expect(headers["X-Frame-Options"]).toBe("DENY");
    expect(headers["Strict-Transport-Security"]).toBe("max-age=63072000; includeSubDomains");
    expect(headers["X-Content-Type-Options"]).toBe("nosniff");
    expect(headers["Referrer-Policy"]).toBe("strict-origin-when-cross-origin");
    expect(headers["Permissions-Policy"]).toContain("camera=()");
  });
});

describe("error reporting origin", () => {
  it("lets the browser reach Sentry only when it's configured", () => {
    const off = directives(buildContentSecurityPolicy({ isDev: false, upgradeInsecureRequests: true }));
    expect(off["connect-src"]).toEqual(["'self'"]);
    const on = directives(
      buildContentSecurityPolicy({ isDev: false, upgradeInsecureRequests: true, errorReportingOrigin: "https://o1.ingest.sentry.io" })
    );
    expect(on["connect-src"]).toEqual(["'self'", "https://o1.ingest.sentry.io"]);
  });
});
