import { describe, it, expect, vi, afterEach } from "vitest";
import { isCronAuthorized } from "../cron-auth";

afterEach(() => vi.unstubAllEnvs());

describe("isCronAuthorized", () => {
  it("accepts exactly `Bearer $CRON_SECRET`", () => {
    vi.stubEnv("CRON_SECRET", "s3cret-value-1234");
    expect(isCronAuthorized("Bearer s3cret-value-1234")).toBe(true);
    expect(isCronAuthorized("Bearer s3cret-value-123")).toBe(false);
    expect(isCronAuthorized("s3cret-value-1234")).toBe(false);
    expect(isCronAuthorized(null)).toBe(false);
  });

  it("refuses everything when CRON_SECRET isn't set", () => {
    vi.stubEnv("CRON_SECRET", "");
    expect(isCronAuthorized("Bearer ")).toBe(false);
    expect(isCronAuthorized("Bearer undefined")).toBe(false);
  });
});
