// @vitest-environment node
import { describe, it, expect, vi, beforeEach } from "vitest";

const { getOgCard } = vi.hoisted(() => ({ getOgCard: vi.fn() }));
vi.mock("@/lib/queries/og", () => ({ getOgCard }));
// Rendering the PNG isn't what's under test; just record what would be drawn.
vi.mock("next/og", () => ({
  ImageResponse: class extends Response {
    constructor(_element: unknown, init: { headers?: Record<string, string> }) {
      super("png", { headers: { "content-type": "image/png", ...init.headers } });
    }
  },
}));

import { GET } from "../route";

const call = (kind: string, slug: string) => GET(new Request("http://localhost/og"), { params: Promise.resolve({ kind, slug }) });

beforeEach(() => getOgCard.mockReset());

describe("GET /og/[kind]/[slug]", () => {
  it("404s for an unknown kind without looking anything up", async () => {
    const res = await call("user", "admin");
    expect(res.status).toBe(404);
    expect(getOgCard).not.toHaveBeenCalled();
  });

  it("404s when there's no such record", async () => {
    getOgCard.mockResolvedValue(null);
    expect((await call("product", "missing")).status).toBe(404);
  });

  it("draws the card for a known record, with a short cache lifetime", async () => {
    getOgCard.mockResolvedValue({ eyebrow: "Nike", title: "Air Max 1", subtitle: "Sneakers" });
    const res = await call("product", "air%20max");
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("image/png");
    expect(res.headers.get("cache-control")).toContain("max-age=3600");
    expect(getOgCard).toHaveBeenCalledWith("product", "air max");
  });
});
