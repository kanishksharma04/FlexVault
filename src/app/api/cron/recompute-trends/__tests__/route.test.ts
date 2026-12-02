import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { NextRequest } from "next/server";
import { recomputeTrendScores } from "@/lib/business/trend-job";
import { revalidateTag } from "next/cache";
import { GET } from "../route";

vi.mock("@/lib/business/trend-job", () => ({ recomputeTrendScores: vi.fn() }));
vi.mock("next/cache", () => ({ revalidateTag: vi.fn(), updateTag: vi.fn() }));

const SECRET = "test-cron-secret-0123456789abcdef";

function request(authorization?: string) {
  return new NextRequest("http://localhost/api/cron/recompute-trends", {
    headers: authorization ? { authorization } : {},
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.stubEnv("CRON_SECRET", SECRET);
  vi.mocked(recomputeTrendScores).mockResolvedValue({ products: 42, computedAt: "2026-12-01T00:00:00.000Z" });
});

afterEach(() => vi.unstubAllEnvs());

describe("GET /api/cron/recompute-trends", () => {
  it("recomputes trend scores for Vercel Cron's bearer token, then refreshes the ticker", async () => {
    const res = await GET(request(`Bearer ${SECRET}`));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ products: 42, computedAt: "2026-12-01T00:00:00.000Z" });
    expect(recomputeTrendScores).toHaveBeenCalledTimes(1);
    expect(revalidateTag).toHaveBeenCalledWith("catalog", "max");
    expect(revalidateTag).toHaveBeenCalledWith("hype-ticker", "max");
  });

  it.each([
    ["no header", undefined],
    ["a wrong secret", "Bearer not-the-secret"],
    ["the secret without Bearer", SECRET],
    ["a longer header", `Bearer ${SECRET}x`],
  ])("rejects %s", async (_label, header) => {
    const res = await GET(request(header));
    expect(res.status).toBe(401);
    expect(recomputeTrendScores).not.toHaveBeenCalled();
  });

  it("rejects everything when CRON_SECRET isn't set", async () => {
    vi.stubEnv("CRON_SECRET", "");
    expect((await GET(request("Bearer "))).status).toBe(401);
    expect((await GET(request("Bearer undefined"))).status).toBe(401);
    expect(recomputeTrendScores).not.toHaveBeenCalled();
    expect(revalidateTag).not.toHaveBeenCalled();
  });

  it("logs a JSON summary line when the job runs", async () => {
    const info = vi.spyOn(console, "info").mockImplementation(() => {});
    await GET(request(`Bearer ${SECRET}`));
    const entry = JSON.parse(info.mock.calls[0][0] as string);
    expect(entry).toMatchObject({ level: "info", msg: "Cron job finished", context: { job: "recompute-trends" } });
    info.mockRestore();
  });

  it("logs a refused call without the Authorization header it sent", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    await GET(request("Bearer wrong-but-close-secret"));
    const line = warn.mock.calls[0][0] as string;
    expect(JSON.parse(line)).toEqual({ level: "warn", msg: "Cron call refused", context: { job: "recompute-trends", cronConfigured: true } });
    expect(line).not.toContain("wrong-but-close");
    warn.mockRestore();
  });
});
