import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { NextRequest } from "next/server";
import { revalidateTag } from "next/cache";
import { settleEndedAuctions } from "@/lib/business/auctions";
import { GET } from "../route";

vi.mock("@/lib/business/auctions", () => ({ settleEndedAuctions: vi.fn() }));
vi.mock("next/cache", () => ({ revalidateTag: vi.fn(), updateTag: vi.fn() }));

const SECRET = "test-cron-secret-0123456789abcdef";

function request(authorization?: string) {
  return new NextRequest("http://localhost/api/cron/settle-auctions", {
    headers: authorization ? { authorization } : {},
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.stubEnv("CRON_SECRET", SECRET);
  vi.mocked(settleEndedAuctions).mockResolvedValue({ checked: 2, sold: 1, unsold: 1, failed: 0 });
});

afterEach(() => vi.unstubAllEnvs());

describe("GET /api/cron/settle-auctions", () => {
  it("settles ended auctions for Vercel Cron's bearer token", async () => {
    const res = await GET(request(`Bearer ${SECRET}`));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ checked: 2, sold: 1, unsold: 1, failed: 0 });
    expect(settleEndedAuctions).toHaveBeenCalledTimes(1);
    // Settled auctions leave the cached product pages and cards.
    expect(revalidateTag).toHaveBeenCalledWith("catalog", "max");
  });

  it("leaves the cache alone when nothing was due", async () => {
    vi.mocked(settleEndedAuctions).mockResolvedValue({ checked: 0, sold: 0, unsold: 0, failed: 0 });
    expect((await GET(request(`Bearer ${SECRET}`))).status).toBe(200);
    expect(revalidateTag).not.toHaveBeenCalled();
  });

  it.each([
    ["no header", undefined],
    ["a wrong secret", "Bearer not-the-secret"],
    ["the secret without Bearer", SECRET],
    ["a longer header", `Bearer ${SECRET}x`],
  ])("rejects %s", async (_label, header) => {
    const res = await GET(request(header));
    expect(res.status).toBe(401);
    expect(settleEndedAuctions).not.toHaveBeenCalled();
  });

  it("rejects everything when CRON_SECRET isn't set", async () => {
    vi.stubEnv("CRON_SECRET", "");
    expect((await GET(request("Bearer "))).status).toBe(401);
    expect((await GET(request("Bearer undefined"))).status).toBe(401);
    expect(settleEndedAuctions).not.toHaveBeenCalled();
  });

  it("logs a JSON summary line when the job runs", async () => {
    const info = vi.spyOn(console, "info").mockImplementation(() => {});
    await GET(request(`Bearer ${SECRET}`));
    const entry = JSON.parse(info.mock.calls[0][0] as string);
    expect(entry).toMatchObject({ level: "info", msg: "Cron job finished", context: { job: "settle-auctions" } });
    info.mockRestore();
  });

  it("logs a refused call without the Authorization header it sent", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    await GET(request("Bearer wrong-but-close-secret"));
    const line = warn.mock.calls[0][0] as string;
    expect(JSON.parse(line)).toEqual({ level: "warn", msg: "Cron call refused", context: { job: "settle-auctions", cronConfigured: true } });
    expect(line).not.toContain("wrong-but-close");
    warn.mockRestore();
  });
});
