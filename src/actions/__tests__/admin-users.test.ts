import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { auth } from "@/lib/auth";
import { updateUser, archiveUser } from "../admin-users";

const mockAuth = auth as unknown as Mock;

const { mockDb } = vi.hoisted(() => ({
  mockDb: { user: { findUnique: vi.fn(), update: vi.fn() } },
}));

vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn(), updateTag: vi.fn() }));

// The JWT still says ADMIN in every case; only the database row changes.
const adminToken = {
  user: { id: "admin1", role: "ADMIN" as const, sellerTier: "BRONZE", isProMember: false, name: "", email: "" },
};

function dbRow(overrides: Partial<{ role: string; archivedAt: Date | null }> = {}) {
  return { id: "admin1", name: "", email: "", role: "ADMIN", sellerTier: "BRONZE", isProMember: false, archivedAt: null, ...overrides };
}

beforeEach(() => {
  vi.clearAllMocks();
  mockAuth.mockResolvedValue(adminToken);
});

describe("admin user actions", () => {
  it("lets an active admin change another user's role", async () => {
    mockDb.user.findUnique.mockResolvedValue(dbRow());

    const result = await updateUser("user2", { role: "SELLER" });

    expect(result).toEqual({ success: true });
    expect(mockDb.user.update).toHaveBeenCalledWith({ where: { id: "user2" }, data: { role: "SELLER" } });
  });

  it("rejects an admin who has since been demoted", async () => {
    mockDb.user.findUnique.mockResolvedValue(dbRow({ role: "BUYER" }));

    expect(await updateUser("user2", { role: "ADMIN" })).toEqual({ error: "Not authorized." });
    expect(await archiveUser("user2")).toEqual({ error: "Not authorized." });
    expect(mockDb.user.update).not.toHaveBeenCalled();
  });

  it("rejects an admin whose account has been archived", async () => {
    mockDb.user.findUnique.mockResolvedValue(dbRow({ archivedAt: new Date() }));

    expect(await archiveUser("user2")).toEqual({ error: "Not authorized." });
    expect(mockDb.user.update).not.toHaveBeenCalled();
  });

  it("still stops an admin from removing their own admin role", async () => {
    mockDb.user.findUnique.mockResolvedValue(dbRow());

    expect(await updateUser("admin1", { role: "BUYER" })).toEqual({ error: "You cannot remove your own admin role." });
    expect(mockDb.user.update).not.toHaveBeenCalled();
  });
});
