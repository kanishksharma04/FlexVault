import { describe, it, expect, vi, afterEach } from "vitest";
import { navigateAfterSignIn, safeCallbackPath } from "../safe-redirect";

describe("safeCallbackPath", () => {
  it.each([
    ["/dashboard/seller", "/dashboard/seller"],
    ["/checkout?step=2#pay", "/checkout?step=2#pay"],
    ["/", "/"],
    ["/dashboard/../checkout", "/checkout"],
  ])("keeps the on-site path %s", (input, expected) => {
    expect(safeCallbackPath(input)).toBe(expected);
  });

  it.each([
    [null],
    [undefined],
    [""],
    ["dashboard"],
    ["https://evil.example/phish"],
    ["//evil.example"],
    ["/\\evil.example"],
    ["/\t/evil.example"],
    ["/\n/evil.example"],
    ["javascript:alert(1)"],
  ])("falls back to the home page for %j", (input) => {
    expect(safeCallbackPath(input)).toBe("/");
  });

  it("uses the given fallback", () => {
    expect(safeCallbackPath("//evil.example", "/dashboard/buyer")).toBe("/dashboard/buyer");
  });
});

describe("navigateAfterSignIn", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("does a full page load", () => {
    const assign = vi.fn();
    vi.stubGlobal("window", { location: { assign } });
    navigateAfterSignIn("/dashboard/seller");
    expect(assign).toHaveBeenCalledWith("/dashboard/seller");
  });
});
