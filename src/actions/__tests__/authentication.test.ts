import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { auth } from "@/lib/auth";
import { sendEmail } from "@/lib/email";
import { reviewAuthentication } from "../authentication";

const mockAuth = auth as unknown as Mock;

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    user: { findUnique: vi.fn() },
    authenticationRecord: { findUnique: vi.fn(), update: vi.fn() },
    listing: { update: vi.fn() },
  },
}));

vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));
vi.mock("@/lib/email", () => ({ sendEmail: vi.fn() }));

const admin = { user: { id: "admin1", role: "ADMIN" as const, sellerTier: "BRONZE", isProMember: false, name: "", email: "" } };
const buyer = { user: { id: "buyer1", role: "BUYER" as const, sellerTier: "BRONZE", isProMember: false, name: "", email: "" } };

function mockPendingRecord(overrides: { sellerEmail: string | null; sellerName: string | null; productName: string }) {
  mockDb.authenticationRecord.findUnique.mockResolvedValue({
    id: "rec1",
    status: "PENDING",
    listingId: "listing1",
    listing: {
      seller: { email: overrides.sellerEmail, name: overrides.sellerName },
      product: { name: overrides.productName },
    },
  });
}

// getCurrentUser() loads the signed-in user from the database, so "signing
// in" means a session *and* a matching, active user row.
function signInAs(s: { user: { id: string } & Record<string, unknown> } | null) {
  mockAuth.mockResolvedValue(s);
  mockDb.user.findUnique.mockResolvedValue(s ? { ...s.user, archivedAt: null } : null);
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe("reviewAuthentication", () => {
  it("blocks buyers from reviewing listings", async () => {
    signInAs(buyer);
    const result = await reviewAuthentication("rec1", "APPROVED", "");
    expect(result.error).toMatch(/not authorized/i);
    expect(mockDb.authenticationRecord.findUnique).not.toHaveBeenCalled();
  });

  it("requires a reason to reject", async () => {
    signInAs(admin);
    const result = await reviewAuthentication("rec1", "REJECTED", "   ");
    expect(result.error).toMatch(/reason is required/i);
  });

  it("refuses to re-review a record that's already been decided", async () => {
    signInAs(admin);
    mockDb.authenticationRecord.findUnique.mockResolvedValue({ id: "rec1", status: "APPROVED" });

    const result = await reviewAuthentication("rec1", "APPROVED", "");

    expect(result.error).toMatch(/already been reviewed/i);
    expect(mockDb.authenticationRecord.update).not.toHaveBeenCalled();
  });

  it("approves a listing and emails the seller", async () => {
    signInAs(admin);
    mockPendingRecord({ sellerEmail: "seller@flexvault.in", sellerName: "Rohan", productName: "Air Jordan 1 Retro" });

    const result = await reviewAuthentication("rec1", "APPROVED", "Looks authentic.");

    expect(result.success).toBe(true);
    expect(mockDb.listing.update).toHaveBeenCalledWith({ where: { id: "listing1" }, data: { status: "ACTIVE" } });
    expect(sendEmail).toHaveBeenCalledWith(
      expect.objectContaining({ to: "seller@flexvault.in", subject: expect.stringMatching(/passed authentication/i) })
    );
  });

  it("rejects a listing and emails the seller with the reason", async () => {
    signInAs(admin);
    mockPendingRecord({ sellerEmail: "seller@flexvault.in", sellerName: "Rohan", productName: "Air Jordan 1 Retro" });

    const result = await reviewAuthentication("rec1", "REJECTED", "Stitching doesn't match reference pairs.");

    expect(result.success).toBe(true);
    expect(mockDb.listing.update).toHaveBeenCalledWith({ where: { id: "listing1" }, data: { status: "REJECTED" } });
    expect(sendEmail).toHaveBeenCalledWith(
      expect.objectContaining({ to: "seller@flexvault.in", subject: expect.stringMatching(/rejected/i) })
    );
  });

  it("skips the email when the seller has no email on file", async () => {
    signInAs(admin);
    mockPendingRecord({ sellerEmail: null, sellerName: "Rohan", productName: "Air Jordan 1 Retro" });

    await reviewAuthentication("rec1", "APPROVED", "");

    expect(sendEmail).not.toHaveBeenCalled();
  });
});
