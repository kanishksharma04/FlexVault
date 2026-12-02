// @vitest-environment node
import { describe, it, expect, vi, beforeEach } from "vitest";
import { NextRequest } from "next/server";
import { getCurrentUser } from "@/lib/auth-guards";
import { rateLimit } from "@/lib/rate-limit";
import { uploadAdapter } from "@/lib/uploads";
import { POST } from "../route";

vi.mock("@/lib/auth-guards", () => ({ getCurrentUser: vi.fn() }));
vi.mock("@/lib/rate-limit", () => ({ rateLimit: vi.fn() }));
vi.mock("@/lib/uploads", () => ({ uploadAdapter: { save: vi.fn() } }));

const PNG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0]);

function upload() {
  const form = new FormData();
  form.append("files", new File([PNG], "photo.png", { type: "image/png" }));
  return POST(new NextRequest("http://localhost/api/uploads", { method: "POST", body: form }));
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(rateLimit).mockResolvedValue(null);
  vi.mocked(uploadAdapter.save).mockResolvedValue("/uploads/x.png");
});

describe("POST /api/uploads", () => {
  it("rejects anonymous uploads before rate limiting or reading the body", async () => {
    vi.mocked(getCurrentUser).mockResolvedValue(null);
    const res = await upload();
    expect(res.status).toBe(401);
    expect(rateLimit).not.toHaveBeenCalled();
    expect(uploadAdapter.save).not.toHaveBeenCalled();
  });

  it("rate limits by the uploader's user id as well as IP", async () => {
    vi.mocked(getCurrentUser).mockResolvedValue({ id: "seller1" } as Awaited<ReturnType<typeof getCurrentUser>>);
    vi.mocked(rateLimit).mockResolvedValue(Response.json({ error: "Too many requests." }, { status: 429 }));

    const res = await upload();

    expect(rateLimit).toHaveBeenCalledWith(expect.anything(), "uploads", 20, "1 m", { userId: "seller1" });
    expect(res.status).toBe(429);
    expect(uploadAdapter.save).not.toHaveBeenCalled();
  });

  it("saves a real image for a logged-in user", async () => {
    vi.mocked(getCurrentUser).mockResolvedValue({ id: "seller1" } as Awaited<ReturnType<typeof getCurrentUser>>);
    const res = await upload();
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ urls: ["/uploads/x.png"] });
  });
});
