import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import path from "node:path";

const { writeFile, mkdir, put } = vi.hoisted(() => ({ writeFile: vi.fn(), mkdir: vi.fn(), put: vi.fn() }));
vi.mock("fs/promises", () => ({ writeFile, mkdir, default: { writeFile, mkdir } }));
vi.mock("@vercel/blob", () => ({ put }));

const UUID = "3f2b8c1e-4d5a-4b6c-8d7e-9f0a1b2c3d4e";

async function load(blobToken: string) {
  vi.resetModules();
  vi.stubEnv("BLOB_READ_WRITE_TOKEN", blobToken);
  return import("../uploads");
}

beforeEach(() => vi.clearAllMocks());
afterEach(() => vi.unstubAllEnvs());

describe("isOwnUploadUrl without Blob (local disk)", () => {
  it("accepts only /uploads/<uuid>.<ext>", async () => {
    const { isOwnUploadUrl } = await load("");
    expect(isOwnUploadUrl(`/uploads/${UUID}.jpg`)).toBe(true);
    for (const url of [
      `/uploads/${UUID}.jpg?x=1`,
      `/uploads/../${UUID}.jpg`,
      "/uploads/not-a-uuid.jpg",
      `/images/${UUID}.jpg`,
      `https://abc.public.blob.vercel-storage.com/uploads/${UUID}.jpg`,
      "data:image/png;base64,AAAA",
    ]) expect(isOwnUploadUrl(url), url).toBe(false);
  });
});

describe("isOwnUploadUrl with Blob", () => {
  it("accepts only our Blob store's /uploads/<uuid>.<ext>", async () => {
    const { isOwnUploadUrl } = await load("token");
    expect(isOwnUploadUrl(`https://abc123.public.blob.vercel-storage.com/uploads/${UUID}.webp`)).toBe(true);
    for (const url of [
      `/uploads/${UUID}.jpg`, // local paths are only valid without Blob
      `http://abc123.public.blob.vercel-storage.com/uploads/${UUID}.webp`,
      `https://public.blob.vercel-storage.com/uploads/${UUID}.webp`,
      `https://abc123.public.blob.vercel-storage.com.evil.com/uploads/${UUID}.webp`,
      `https://abc123.public.blob.vercel-storage.com:8443/uploads/${UUID}.webp`,
      `https://user:pw@abc123.public.blob.vercel-storage.com/uploads/${UUID}.webp`,
      `https://abc123.public.blob.vercel-storage.com/uploads/${UUID}.webp?download=1`,
      `https://abc123.public.blob.vercel-storage.com/uploads/${UUID}.webp#x`,
      `https://abc123.public.blob.vercel-storage.com/other/${UUID}.webp`,
      "not a url",
    ]) expect(isOwnUploadUrl(url), url).toBe(false);
  });
});

describe("uploadAdapter", () => {
  it("saves to public/uploads under a random name, keeping only a safe extension", async () => {
    const { uploadAdapter } = await load("");
    const url = await uploadAdapter.save(new File(["x"], "photo.PNG"));
    expect(url).toMatch(new RegExp("^/uploads/[0-9a-f-]{36}\\.PNG$"));
    expect(writeFile).toHaveBeenCalledWith(path.join(process.cwd(), "public", url), expect.any(Buffer));

    // A path in the client's file name can't escape the uploads folder.
    const sneaky = await uploadAdapter.save(new File(["x"], "a.jpg/../../../etc/passwd"));
    expect(sneaky).toMatch(new RegExp("^/uploads/[0-9a-f-]{36}\\.jpg$"));
    const odd = await uploadAdapter.save(new File(["x"], "photo_without_extension"));
    expect(odd).toMatch(/\.jpg$/);
  });

  it("uses Vercel Blob when a token is set", async () => {
    put.mockResolvedValue({ url: `https://abc.public.blob.vercel-storage.com/uploads/${UUID}.webp` });
    const { uploadAdapter } = await load("token");
    const file = new File(["x"], "p.webp", { type: "image/webp" });
    expect(await uploadAdapter.save(file)).toBe(`https://abc.public.blob.vercel-storage.com/uploads/${UUID}.webp`);
    expect(put).toHaveBeenCalledWith(expect.stringMatching(/^uploads\/[0-9a-f-]{36}\.webp$/), file, {
      access: "public",
      contentType: "image/webp",
    });
    expect(writeFile).not.toHaveBeenCalled();
  });
});
