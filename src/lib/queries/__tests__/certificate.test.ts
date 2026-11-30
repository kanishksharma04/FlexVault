import { describe, it, expect, vi, beforeEach } from "vitest";
import { getCertificateForVerification } from "../certificate";

const { mockDb } = vi.hoisted(() => ({ mockDb: { listing: { findUnique: vi.fn() } } }));
vi.mock("@/lib/db", () => ({ db: mockDb }));

const APPROVED_AT = new Date("2026-11-20T10:00:00.000Z");

function listing(record: Partial<{ status: string; certificateHash: string | null; reviewedAt: Date | null }> | null) {
  return {
    id: "listing1",
    condition: "NEW",
    product: { name: "Air Jordan 1", brand: "Nike", slug: "air-jordan-1", images: ["https://img.example/aj1.jpg"] },
    seller: { name: "Rohan Kicks", sellerTier: "SILVER" },
    authenticationRecord: record && { status: "APPROVED", certificateHash: "abc123", reviewedAt: APPROVED_AT, ...record },
  };
}

beforeEach(() => vi.clearAllMocks());

describe("getCertificateForVerification", () => {
  it("returns the public details of an approved certificate", async () => {
    mockDb.listing.findUnique.mockResolvedValue(listing({}));

    expect(await getCertificateForVerification("listing1")).toEqual({
      listingId: "listing1",
      condition: "NEW",
      product: { name: "Air Jordan 1", brand: "Nike", slug: "air-jordan-1", images: ["https://img.example/aj1.jpg"] },
      seller: { name: "Rohan Kicks", sellerTier: "SILVER" },
      certificateHash: "abc123",
      approvedAt: APPROVED_AT,
    });
  });

  it("selects no private fields", async () => {
    mockDb.listing.findUnique.mockResolvedValue(listing({}));
    await getCertificateForVerification("listing1");

    const { select } = mockDb.listing.findUnique.mock.calls[0][0];
    expect(select.seller).toEqual({ select: { name: true, sellerTier: true } });
    expect(select.authenticationRecord).toEqual({ select: { status: true, certificateHash: true, reviewedAt: true } });
    expect(Object.keys(select)).toEqual(["id", "condition", "product", "seller", "authenticationRecord"]);
  });

  it.each([
    ["an unknown listing", null],
    ["a listing never sent for authentication", listing(null)],
    ["a pending authentication", listing({ status: "PENDING", certificateHash: null })],
    ["a rejected authentication", listing({ status: "REJECTED" })],
    ["an approval without a hash", listing({ certificateHash: null })],
  ])("returns nothing for %s", async (_label, row) => {
    mockDb.listing.findUnique.mockResolvedValue(row);
    expect(await getCertificateForVerification("listing1")).toBeNull();
  });

  it("doesn't query for an implausible id", async () => {
    expect(await getCertificateForVerification("x".repeat(65))).toBeNull();
    expect(await getCertificateForVerification("")).toBeNull();
    expect(mockDb.listing.findUnique).not.toHaveBeenCalled();
  });
});
