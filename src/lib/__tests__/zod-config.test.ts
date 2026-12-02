import { describe, it, expect, vi } from "vitest";
import { z } from "zod";

describe("zod-config", () => {
  it("turns off Zod's eval probe so the CSP never reports it", async () => {
    const fn = vi.spyOn(globalThis, "Function");
    await import("../zod-config");
    expect(z.config().jitless).toBe(true);
    z.object({ a: z.string() }).parse({ a: "x" });
    expect(fn).not.toHaveBeenCalled();
    fn.mockRestore();
  });
});
