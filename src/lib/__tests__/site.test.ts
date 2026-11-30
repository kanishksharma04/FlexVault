import { describe, it, expect } from "vitest";
import { siteUrlFrom } from "../site";

describe("siteUrlFrom", () => {
  it("defaults to the Vercel deployment", () => {
    expect(siteUrlFrom(undefined)).toBe("https://flex-vault.vercel.app");
    expect(siteUrlFrom("  ")).toBe("https://flex-vault.vercel.app");
  });

  it("uses the configured origin, without a trailing slash or path", () => {
    expect(siteUrlFrom("https://flexvault.example/")).toBe("https://flexvault.example");
    expect(siteUrlFrom("http://localhost:3000/some/path")).toBe("http://localhost:3000");
  });

  it("falls back on a value that isn't an http(s) URL", () => {
    expect(siteUrlFrom("flexvault.example")).toBe("https://flex-vault.vercel.app");
    expect(siteUrlFrom("javascript:alert(1)")).toBe("https://flex-vault.vercel.app");
  });
});
