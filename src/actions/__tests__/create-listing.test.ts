import { describe, it, expect, vi, beforeEach, afterEach, type Mock } from "vitest";
import { auth } from "@/lib/auth";
import { createListing } from "../create-listing";
import { refreshLowestAsk } from "@/lib/business/lowest-ask";
import { isOwnUploadUrl } from "@/lib/uploads";
import { toPaise } from "@/lib/money";
import { MAX_LISTING_PRICE_INR } from "@/lib/business/constants";
import { rateLimitAction } from "@/lib/rate-limit";

// `auth` is typed for both its RSC and middleware-wrapper overloads; the mock
// only needs to stand in for the no-args `() => Promise<Session | null>` form
// actions actually call.
const mockAuth = auth as unknown as Mock;

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    user: { findUnique: vi.fn() },
    product: { findUnique: vi.fn() },
    listing: { create: vi.fn() },
    authenticationRecord: { create: vi.fn() },
  },
}));

vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/business/lowest-ask", () => ({ refreshLowestAsk: vi.fn() }));
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));
vi.mock("@/lib/rate-limit", () => ({ rateLimitAction: vi.fn() }));

const seller = {
  user: { id: "seller1", role: "SELLER" as const, sellerTier: "BRONZE", isProMember: false, name: "", email: "" },
};

const PHOTO = "/uploads/3f2b8c1e-4d5a-4b6c-8d7e-9f0a1b2c3d4e.jpg";
const PHOTO_2 = "/uploads/0a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d.png";
const BLOB_PHOTO = "https://abc123store.public.blob.vercel-storage.com/uploads/3f2b8c1e-4d5a-4b6c-8d7e-9f0a1b2c3d4e.webp";

function signInAs(s: { user: { id: string } & Record<string, unknown> } | null) {
  mockAuth.mockResolvedValue(s);
  // Verified unless the test says otherwise (emailVerified: null).
  mockDb.user.findUnique.mockResolvedValue(s ? { emailVerified: new Date("2026-11-01T00:00:00.000Z"), ...s.user, archivedAt: null } : null);
}

function formData(overrides: Record<string, string | string[] | undefined> = {}) {
  const entries: Record<string, string | string[] | undefined> = {
    productId: "prod1",
    price: "12999",
    quantity: "1",
    condition: "NEW",
    listingType: "FIXED",
    size: "UK9",
    photoUrl: [PHOTO],
    ...overrides,
  };
  const fd = new FormData();
  for (const [key, value] of Object.entries(entries)) {
    if (value === undefined) continue;
    for (const v of Array.isArray(value) ? value : [value]) fd.append(key, v);
  }
  return fd;
}

function uploadPath(i: number) {
  return `/uploads/00000000-0000-4000-8000-${String(i).padStart(12, "0")}.jpg`;
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(rateLimitAction).mockResolvedValue(null);
  vi.stubEnv("BLOB_READ_WRITE_TOKEN", "");
  signInAs(seller);
  mockDb.product.findUnique.mockResolvedValue({ archivedAt: null });
  mockDb.listing.create.mockResolvedValue({ id: "listing1" });
});

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("createListing", () => {
  it("requires a seller or admin", async () => {
    signInAs({ user: { ...seller.user, role: "BUYER" } });
    const result = await createListing({}, formData());
    expect(result.error).toMatch(/seller/i);
    expect(mockDb.listing.create).not.toHaveBeenCalled();
  });

  it("refuses a seller who hasn't verified their email", async () => {
    signInAs({ user: { ...seller.user, emailVerified: null } });
    const result = await createListing({}, formData());
    expect(result.error).toMatch(/verify your email/i);
    expect(mockDb.listing.create).not.toHaveBeenCalled();
  });

  it("is rate limited per user and IP before touching the database", async () => {
    vi.mocked(rateLimitAction).mockResolvedValue("Too many attempts. Please slow down and try again shortly.");
    const result = await createListing({}, formData());
    expect(rateLimitAction).toHaveBeenCalledWith("create-listing", 10, "1 m", { userId: "seller1" });
    expect(result.error).toMatch(/too many attempts/i);
    expect(mockDb.product.findUnique).not.toHaveBeenCalled();
    expect(mockDb.listing.create).not.toHaveBeenCalled();
  });

  it("creates the listing and its authentication record in one nested write", async () => {
    const result = await createListing({}, formData({ photoUrl: [PHOTO, PHOTO_2] }));

    expect(result).toEqual({ success: true, listingId: "listing1" });
    expect(mockDb.listing.create).toHaveBeenCalledTimes(1);
    expect(refreshLowestAsk).toHaveBeenCalledWith("prod1");
    expect(mockDb.authenticationRecord.create).not.toHaveBeenCalled();
    expect(mockDb.listing.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          sellerId: "seller1",
          productId: "prod1",
          price: toPaise(12_999),
          quantity: 1,
          condition: "NEW",
          listingType: "FIXED",
          size: "UK9",
          status: "PENDING_AUTH",
          authenticationRecord: {
            create: { status: "PENDING", inspectionPhotos: [PHOTO, PHOTO_2] },
          },
        }),
      })
    );
  });

  it("stores a blank size as null and defaults a missing quantity to 1", async () => {
    await createListing({}, formData({ size: "   ", quantity: undefined }));
    expect(mockDb.listing.create).toHaveBeenCalledWith(
      expect.objectContaining({ data: expect.objectContaining({ size: null, quantity: 1 }) })
    );
  });

  describe("photos", () => {
    it("requires at least one photo", async () => {
      const result = await createListing({}, formData({ photoUrl: [] }));
      expect(result.error).toMatch(/at least one/i);
    });

    it.each([
      ["an external host", "https://evil.example.com/uploads/3f2b8c1e-4d5a-4b6c-8d7e-9f0a1b2c3d4e.jpg"],
      ["a non-uuid upload name", "/uploads/photo.jpg"],
      ["path traversal", "/uploads/../secrets/3f2b8c1e-4d5a-4b6c-8d7e-9f0a1b2c3d4e.jpg"],
      ["a data URL", "data:image/png;base64,AAAA"],
      ["a protocol-relative URL", "//evil.example.com/uploads/3f2b8c1e-4d5a-4b6c-8d7e-9f0a1b2c3d4e.jpg"],
    ])("rejects %s", async (_label, url) => {
      const result = await createListing({}, formData({ photoUrl: [PHOTO, url] }));
      expect(result.error).toMatch(/uploaded through FlexVault/i);
      expect(mockDb.listing.create).not.toHaveBeenCalled();
    });

    it("allows 8 photos and rejects 9", async () => {
      const eight = Array.from({ length: 8 }, (_, i) => uploadPath(i));
      expect((await createListing({}, formData({ photoUrl: eight }))).success).toBe(true);

      const nine = Array.from({ length: 9 }, (_, i) => uploadPath(i));
      const result = await createListing({}, formData({ photoUrl: nine }));
      expect(result.error).toMatch(/at most 8/i);
    });

    it("rejects the same photo twice", async () => {
      const result = await createListing({}, formData({ photoUrl: [PHOTO, PHOTO] }));
      expect(result.error).toMatch(/only be added once/i);
    });

    it("accepts Blob URLs only when Blob storage is configured", async () => {
      expect((await createListing({}, formData({ photoUrl: [BLOB_PHOTO] }))).error).toMatch(/uploaded through/i);

      vi.stubEnv("BLOB_READ_WRITE_TOKEN", "vercel_blob_rw_abc123store_secret");
      expect((await createListing({}, formData({ photoUrl: [BLOB_PHOTO] }))).success).toBe(true);
      // Local paths point at nothing once uploads go to Blob.
      expect((await createListing({}, formData({ photoUrl: [PHOTO] }))).error).toMatch(/uploaded through/i);
    });
  });

  describe("price", () => {
    it("stores rupees as paise", async () => {
      await createListing({}, formData({ price: "1499.50" }));
      expect(mockDb.listing.create).toHaveBeenCalledWith(
        expect.objectContaining({ data: expect.objectContaining({ price: 149_950 }) })
      );
    });

    it.each([["0"], ["0.99"], ["-5"], [""], ["abc"], ["Infinity"]])("rejects %j", async (price) => {
      const result = await createListing({}, formData({ price }));
      expect(result.error).toMatch(/price/i);
      expect(mockDb.listing.create).not.toHaveBeenCalled();
    });

    it("accepts exactly ₹1 and ₹1 crore, and rejects anything above", async () => {
      expect((await createListing({}, formData({ price: "1" }))).success).toBe(true);
      expect((await createListing({}, formData({ price: String(MAX_LISTING_PRICE_INR) }))).success).toBe(true);
      expect(mockDb.listing.create).toHaveBeenLastCalledWith(
        expect.objectContaining({ data: expect.objectContaining({ price: toPaise(MAX_LISTING_PRICE_INR) }) })
      );

      const result = await createListing({}, formData({ price: String(MAX_LISTING_PRICE_INR + 1) }));
      expect(result.error).toMatch(/price between/i);
    });
  });

  describe("quantity, size and enums", () => {
    it.each([["0"], ["1000"], ["1.5"], ["-1"], ["many"]])("rejects quantity %j", async (quantity) => {
      const result = await createListing({}, formData({ quantity }));
      expect(result.error).toMatch(/quantity/i);
    });

    it("accepts quantity 999", async () => {
      await createListing({}, formData({ quantity: "999" }));
      expect(mockDb.listing.create).toHaveBeenCalledWith(
        expect.objectContaining({ data: expect.objectContaining({ quantity: 999 }) })
      );
    });

    it("rejects a size over 20 characters", async () => {
      const result = await createListing({}, formData({ size: "x".repeat(21) }));
      expect(result.error).toMatch(/size/i);
    });

    it("rejects an unknown condition", async () => {
      const result = await createListing({}, formData({ condition: "MINT" }));
      expect(result.error).toMatch(/condition/i);
    });

    it("rejects an unknown listing type", async () => {
      const result = await createListing({}, formData({ listingType: "RAFFLE" }));
      expect(result.error).toMatch(/listing type/i);
    });

    it("sets an auction end date for auctions", async () => {
      await createListing({}, formData({ listingType: "AUCTION" }));
      const { data } = mockDb.listing.create.mock.calls[0][0];
      expect(data.auctionEndsAt).toBeInstanceOf(Date);
      expect(data.preorderShipsAt).toBeNull();
    });
  });

  describe("product", () => {
    it("requires a product id", async () => {
      const result = await createListing({}, formData({ productId: "" }));
      expect(result.error).toMatch(/select a product/i);
      expect(mockDb.product.findUnique).not.toHaveBeenCalled();
    });

    it("rejects a product that does not exist", async () => {
      mockDb.product.findUnique.mockResolvedValue(null);
      const result = await createListing({}, formData());
      expect(result.error).toMatch(/product not found/i);
      expect(mockDb.listing.create).not.toHaveBeenCalled();
    });

    it("rejects an archived product", async () => {
      mockDb.product.findUnique.mockResolvedValue({ archivedAt: new Date() });
      const result = await createListing({}, formData());
      expect(result.error).toMatch(/product not found/i);
      expect(mockDb.listing.create).not.toHaveBeenCalled();
    });
  });
});

describe("isOwnUploadUrl", () => {
  afterEach(() => vi.unstubAllEnvs());

  it("accepts local upload paths when Blob is not configured", () => {
    vi.stubEnv("BLOB_READ_WRITE_TOKEN", "");
    expect(isOwnUploadUrl(PHOTO)).toBe(true);
    expect(isOwnUploadUrl(BLOB_PHOTO)).toBe(false);
  });

  it("accepts only clean https Blob URLs under /uploads when Blob is configured", () => {
    vi.stubEnv("BLOB_READ_WRITE_TOKEN", "vercel_blob_rw_abc123store_secret");
    expect(isOwnUploadUrl(BLOB_PHOTO)).toBe(true);
    expect(isOwnUploadUrl(BLOB_PHOTO.replace("https:", "http:"))).toBe(false);
    expect(isOwnUploadUrl(`${BLOB_PHOTO}?x=1`)).toBe(false);
    expect(isOwnUploadUrl(BLOB_PHOTO.replace("/uploads/", "/other/"))).toBe(false);
    expect(isOwnUploadUrl("https://public.blob.vercel-storage.com.evil.com/uploads/3f2b8c1e-4d5a-4b6c-8d7e-9f0a1b2c3d4e.jpg")).toBe(false);
    expect(isOwnUploadUrl("https://evil.com/.public.blob.vercel-storage.com/uploads/3f2b8c1e-4d5a-4b6c-8d7e-9f0a1b2c3d4e.jpg")).toBe(false);
    expect(isOwnUploadUrl("not a url")).toBe(false);
  });
});
