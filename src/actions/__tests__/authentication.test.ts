import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { auth } from "@/lib/auth";
import { sendEmail } from "@/lib/email";
import { updateTag } from "next/cache";
import { reviewAuthentication } from "../authentication";
import { refreshLowestAsk } from "@/lib/business/lowest-ask";

const mockAuth = auth as unknown as Mock;

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    user: { findUnique: vi.fn() },
    authenticationRecord: { findUnique: vi.fn(), updateMany: vi.fn() },
    listing: { update: vi.fn() },
    $transaction: vi.fn(),
  },
}));

vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/business/lowest-ask", () => ({ refreshLowestAsk: vi.fn() }));
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn(), updateTag: vi.fn() }));
vi.mock("@/lib/email", () => ({ sendEmail: vi.fn() }));

// after() is queued, not run, so tests can check the email waits for it.
const { afterTasks } = vi.hoisted(() => ({ afterTasks: [] as Array<() => unknown> }));
vi.mock("next/server", async (importOriginal) => ({
  ...(await importOriginal<typeof import("next/server")>()),
  after: (task: () => unknown) => void afterTasks.push(task),
}));
async function runAfterTasks() {
  for (const task of afterTasks.splice(0)) await task();
}


const admin = { user: { id: "admin1", role: "ADMIN" as const, sellerTier: "BRONZE", isProMember: false, name: "", email: "" } };
const buyer = { user: { id: "buyer1", role: "BUYER" as const, sellerTier: "BRONZE", isProMember: false, name: "", email: "" } };

function mockPendingRecord(overrides: { sellerEmail: string | null; sellerName: string | null; productName: string }) {
  mockDb.authenticationRecord.findUnique.mockResolvedValue({
    listingId: "listing1",
    listing: {
      productId: "product1",
      seller: { email: overrides.sellerEmail, name: overrides.sellerName },
      product: { name: overrides.productName },
    },
  });
  mockDb.authenticationRecord.updateMany.mockResolvedValue({ count: 1 });
}

// getCurrentUser() loads the signed-in user from the database, so "signing
// in" means a session *and* a matching, active user row.
function signInAs(s: { user: { id: string } & Record<string, unknown> } | null) {
  mockAuth.mockResolvedValue(s);
  mockDb.user.findUnique.mockResolvedValue(s ? { ...s.user, archivedAt: null } : null);
}

beforeEach(() => {
  vi.clearAllMocks();
  afterTasks.length = 0;
  // Run the interactive transaction callback against the same mocks.
  mockDb.$transaction.mockImplementation(async (fn: (tx: typeof mockDb) => unknown) => fn(mockDb));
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

  it("blocks an archived reviewer whose token still says ADMIN", async () => {
    mockAuth.mockResolvedValue(admin);
    mockDb.user.findUnique.mockResolvedValue({ ...admin.user, archivedAt: new Date() });

    const result = await reviewAuthentication("rec1", "APPROVED", "");

    expect(result.error).toMatch(/not authorized/i);
    expect(mockDb.$transaction).not.toHaveBeenCalled();
  });

  it("only decides a record that is still PENDING, in one transaction", async () => {
    signInAs(admin);
    mockPendingRecord({ sellerEmail: null, sellerName: "Rohan", productName: "Air Jordan 1 Retro" });

    await reviewAuthentication("rec1", "APPROVED", "");

    expect(mockDb.$transaction).toHaveBeenCalledTimes(1);
    expect(mockDb.authenticationRecord.updateMany).toHaveBeenCalledWith({
      where: { id: "rec1", status: "PENDING" },
      data: expect.objectContaining({ status: "APPROVED", authenticatorId: "admin1" }),
    });
  });

  it("refuses when the conditional update matches nothing (another reviewer got there first)", async () => {
    signInAs(admin);
    mockPendingRecord({ sellerEmail: "seller@flexvault.in", sellerName: "Rohan", productName: "Air Jordan 1 Retro" });
    mockDb.authenticationRecord.updateMany.mockResolvedValue({ count: 0 });

    const result = await reviewAuthentication("rec1", "REJECTED", "Fake.");

    expect(result.error).toBe("This item has already been reviewed.");
    expect(mockDb.listing.update).not.toHaveBeenCalled();
    expect(sendEmail).not.toHaveBeenCalled();
    expect(afterTasks).toHaveLength(0);
  });

  it("refuses when the record doesn't exist", async () => {
    signInAs(admin);
    mockDb.authenticationRecord.findUnique.mockResolvedValue(null);

    const result = await reviewAuthentication("missing", "APPROVED", "");

    expect(result.error).toBe("This item has already been reviewed.");
    expect(mockDb.authenticationRecord.updateMany).not.toHaveBeenCalled();
    expect(mockDb.listing.update).not.toHaveBeenCalled();
  });

  it("doesn't email the seller if the transaction fails", async () => {
    signInAs(admin);
    mockPendingRecord({ sellerEmail: "seller@flexvault.in", sellerName: "Rohan", productName: "Air Jordan 1 Retro" });
    mockDb.listing.update.mockRejectedValueOnce(new Error("connection lost"));

    await expect(reviewAuthentication("rec1", "APPROVED", "")).rejects.toThrow("connection lost");
    expect(sendEmail).not.toHaveBeenCalled();
    expect(updateTag).not.toHaveBeenCalled();
    expect(afterTasks).toHaveLength(0);
  });

  it("approves a listing and emails the seller", async () => {
    signInAs(admin);
    mockPendingRecord({ sellerEmail: "seller@flexvault.in", sellerName: "Rohan", productName: "Air Jordan 1 Retro" });

    const result = await reviewAuthentication("rec1", "APPROVED", "Looks authentic.");

    expect(result.success).toBe(true);
    expect(mockDb.listing.update).toHaveBeenCalledWith({ where: { id: "listing1" }, data: { status: "ACTIVE" } });
    // Now on sale: refresh the product's lowest ask in the same transaction,
    // and expire the cached catalog so the listing shows.
    expect(refreshLowestAsk).toHaveBeenCalledWith("product1", mockDb);
    expect(updateTag).toHaveBeenCalledWith("catalog");
    // Sent from after(), once the response is done.
    expect(sendEmail).not.toHaveBeenCalled();
    await runAfterTasks();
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
    // Sent from after(), once the response is done.
    expect(sendEmail).not.toHaveBeenCalled();
    await runAfterTasks();
    expect(sendEmail).toHaveBeenCalledWith(
      expect.objectContaining({ to: "seller@flexvault.in", subject: expect.stringMatching(/rejected/i) })
    );
  });

  it("skips the email when the seller has no email on file", async () => {
    signInAs(admin);
    mockPendingRecord({ sellerEmail: null, sellerName: "Rohan", productName: "Air Jordan 1 Retro" });

    await reviewAuthentication("rec1", "APPROVED", "");

    expect(sendEmail).not.toHaveBeenCalled();
    expect(afterTasks).toHaveLength(0);
  });
});
