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

const JPEG = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 0x10, 0x4a, 0x46, 0x49, 0x46, 0, 1]);
const WEBP = new Uint8Array([0x52, 0x49, 0x46, 0x46, 0, 0, 0, 0, 0x57, 0x45, 0x42, 0x50]);
const png = () => new File([PNG], "photo.png", { type: "image/png" });

function upload(files: File[] = [png()]) {
  const form = new FormData();
  for (const f of files) form.append("files", f);
  return POST(new NextRequest("http://localhost/api/uploads", { method: "POST", body: form }));
}

const signedIn = () =>
  vi.mocked(getCurrentUser).mockResolvedValue({ id: "seller1" } as Awaited<ReturnType<typeof getCurrentUser>>);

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

  it("accepts JPEG, PNG and WebP, saving each one", async () => {
    signedIn();
    vi.mocked(uploadAdapter.save).mockImplementation(async (f: File) => `/uploads/${f.name}`);
    const res = await upload([
      new File([JPEG], "a.jpg", { type: "image/jpeg" }),
      png(),
      new File([WEBP], "c.webp", { type: "image/webp" }),
    ]);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ urls: ["/uploads/a.jpg", "/uploads/photo.png", "/uploads/c.webp"] });
  });

  it("rejects a request with no files", async () => {
    signedIn();
    const res = await upload([]);
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "No files provided" });
  });

  it("rejects a type it doesn't take (SVG, GIF, PDF)", async () => {
    signedIn();
    for (const [name, type] of [["x.svg", "image/svg+xml"], ["x.gif", "image/gif"], ["x.pdf", "application/pdf"]]) {
      const res = await upload([new File([PNG], name, { type })]);
      expect(res.status).toBe(400);
      expect((await res.json()).error).toMatch(/unsupported file type/i);
    }
    expect(uploadAdapter.save).not.toHaveBeenCalled();
  });

  it("rejects a file over 8 MB", async () => {
    signedIn();
    const big = new Uint8Array(8 * 1024 * 1024 + 1);
    big.set(PNG);
    const res = await upload([new File([big], "big.png", { type: "image/png" })]);
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "File too large (max 8MB)" });
    expect(uploadAdapter.save).not.toHaveBeenCalled();
  });

  it("accepts a file of exactly 8 MB", async () => {
    signedIn();
    const max = new Uint8Array(8 * 1024 * 1024);
    max.set(PNG);
    expect((await upload([new File([max], "max.png", { type: "image/png" })])).status).toBe(200);
  });

  it("checks the bytes, not the claimed type: HTML labelled as PNG is refused", async () => {
    signedIn();
    const fake = new File(["<script>alert(1)</script>"], "evil.png", { type: "image/png" });
    const res = await upload([fake]);
    expect(res.status).toBe(400);
    expect((await res.json()).error).toMatch(/does not match an allowed image type/);
    expect(uploadAdapter.save).not.toHaveBeenCalled();
  });

  it("saves nothing when any file in the batch is bad", async () => {
    signedIn();
    const res = await upload([png(), new File(["not an image"], "b.jpg", { type: "image/jpeg" })]);
    expect(res.status).toBe(400);
    expect(uploadAdapter.save).not.toHaveBeenCalled();
  });
});
