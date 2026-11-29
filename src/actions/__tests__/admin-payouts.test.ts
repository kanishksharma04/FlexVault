import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { auth } from "@/lib/auth";
import { markPayoutPaid } from "../admin-payouts";

const mockAuth = auth as unknown as Mock;

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    user: { findUnique: vi.fn() },
    payout: { updateMany: vi.fn(), findUnique: vi.fn() },
  },
}));

vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));

function signInWithRole(role: string) {
  const user = { id: "admin1", role, sellerTier: "BRONZE", isProMember: false, name: "", email: "" };
  mockAuth.mockResolvedValue({ user });
  mockDb.user.findUnique.mockResolvedValue({ ...user, archivedAt: null });
}

beforeEach(() => {
  vi.clearAllMocks();
  signInWithRole("ADMIN");
  mockDb.payout.updateMany.mockResolvedValue({ count: 1 });
});

describe("markPayoutPaid", () => {
  it.each(["SELLER", "BUYER", "AUTHENTICATOR"])("rejects a %s", async (role) => {
    signInWithRole(role);
    expect(await markPayoutPaid("payout1")).toEqual({ error: "Not authorized." });
    expect(mockDb.payout.updateMany).not.toHaveBeenCalled();
  });

  it("marks a pending payout on a delivered order as paid", async () => {
    expect(await markPayoutPaid("payout1")).toEqual({ success: true });
    expect(mockDb.payout.updateMany).toHaveBeenCalledWith({
      where: { id: "payout1", status: "PENDING", order: { status: "DELIVERED" } },
      data: { status: "PAID", paidAt: expect.any(Date) },
    });
  });

  it("reports a missing payout", async () => {
    mockDb.payout.updateMany.mockResolvedValue({ count: 0 });
    mockDb.payout.findUnique.mockResolvedValue(null);
    expect(await markPayoutPaid("payout1")).toEqual({ error: "Payout not found." });
  });

  it("doesn't pay twice", async () => {
    mockDb.payout.updateMany.mockResolvedValue({ count: 0 });
    mockDb.payout.findUnique.mockResolvedValue({ status: "PAID", order: { status: "DELIVERED" } });
    expect((await markPayoutPaid("payout1")).error).toMatch(/already been paid/i);
  });

  it("holds the payout while the order is disputed", async () => {
    mockDb.payout.updateMany.mockResolvedValue({ count: 0 });
    mockDb.payout.findUnique.mockResolvedValue({ status: "PENDING", order: { status: "DISPUTED" } });
    expect((await markPayoutPaid("payout1")).error).toMatch(/DISPUTED, so its payout is on hold/);
  });
});
