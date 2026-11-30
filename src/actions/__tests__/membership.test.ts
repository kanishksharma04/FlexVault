import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { auth } from "@/lib/auth";
import { revalidatePath } from "next/cache";
import { downgradeFromPro, upgradeToPro } from "../membership";

const mockAuth = auth as unknown as Mock;

const { mockDb } = vi.hoisted(() => ({
  mockDb: { user: { findUnique: vi.fn(), updateMany: vi.fn() } },
}));
vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));

function signInAs(role: string | null, isProMember = false) {
  mockAuth.mockResolvedValue(role ? { user: { id: "user1" } } : null);
  mockDb.user.findUnique.mockResolvedValue(
    role ? { id: "user1", name: "", email: "", role, sellerTier: "BRONZE", isProMember, emailVerified: new Date(), archivedAt: null } : null
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  mockDb.user.updateMany.mockResolvedValue({ count: 1 });
});

describe("upgradeToPro", () => {
  it("upgrades a seller, writing only the Pro flag", async () => {
    signInAs("SELLER");

    expect(await upgradeToPro()).toEqual({ success: true });
    expect(mockDb.user.updateMany).toHaveBeenCalledWith({ where: { id: "user1", isProMember: false }, data: { isProMember: true } });
    expect(revalidatePath).toHaveBeenCalledWith("/dashboard/seller/pro");
  });

  it.each([["BUYER"], ["ADMIN"], ["AUTHENTICATOR"]])("refuses a %s", async (role) => {
    signInAs(role);
    expect(await upgradeToPro()).toEqual({ error: expect.stringMatching(/pro is for sellers/i) });
    expect(mockDb.user.updateMany).not.toHaveBeenCalled();
  });

  it("refuses a signed-out visitor", async () => {
    signInAs(null);
    expect("error" in (await upgradeToPro())).toBe(true);
    expect(mockDb.user.updateMany).not.toHaveBeenCalled();
  });

  it("reports a seller who is already Pro", async () => {
    signInAs("SELLER", true);
    mockDb.user.updateMany.mockResolvedValue({ count: 0 });
    expect(await upgradeToPro()).toEqual({ error: "You're already a Pro member." });
  });
});

describe("downgradeFromPro", () => {
  it.each([["SELLER"], ["BUYER"]])("lets a Pro %s cancel", async (role) => {
    signInAs(role, true);

    expect(await downgradeFromPro()).toEqual({ success: true });
    expect(mockDb.user.updateMany).toHaveBeenCalledWith({ where: { id: "user1", isProMember: true }, data: { isProMember: false } });
  });

  it("reports a user who isn't Pro", async () => {
    signInAs("SELLER");
    mockDb.user.updateMany.mockResolvedValue({ count: 0 });
    expect(await downgradeFromPro()).toEqual({ error: "You don't have a Pro membership." });
  });

  it("refuses a signed-out visitor", async () => {
    signInAs(null);
    expect(await downgradeFromPro()).toEqual({ error: "Log in to manage your membership." });
    expect(mockDb.user.updateMany).not.toHaveBeenCalled();
  });
});
