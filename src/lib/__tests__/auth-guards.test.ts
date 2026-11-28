import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { auth } from "@/lib/auth";
import { redirect } from "next/navigation";
import { getCurrentUser, requireRole, assertAdmin, requirePageRole } from "../auth-guards";

const mockAuth = auth as unknown as Mock;

const { mockDb } = vi.hoisted(() => ({
  mockDb: { user: { findUnique: vi.fn() } },
}));

vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }));
// Like the real redirect(), stop execution by throwing.
vi.mock("next/navigation", () => ({
  redirect: vi.fn((url: string) => {
    throw new Error(`REDIRECT:${url}`);
  }),
}));

// What the (possibly stale) JWT claims vs. what the database says now.
function session(role: string) {
  return { user: { id: "u1", role, sellerTier: "BRONZE", isProMember: false, name: "Asha", email: "asha@example.com" } };
}
function dbUser(overrides: Partial<{ role: string; archivedAt: Date | null }> = {}) {
  return {
    id: "u1",
    name: "Asha",
    email: "asha@example.com",
    role: "BUYER",
    sellerTier: "BRONZE",
    isProMember: false,
    archivedAt: null,
    ...overrides,
  };
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe("getCurrentUser", () => {
  it("returns null without a session, without touching the database", async () => {
    mockAuth.mockResolvedValue(null);
    expect(await getCurrentUser()).toBeNull();
    expect(mockDb.user.findUnique).not.toHaveBeenCalled();
  });

  it("loads the user from the database by the session's user id", async () => {
    mockAuth.mockResolvedValue(session("BUYER"));
    mockDb.user.findUnique.mockResolvedValue(dbUser({ role: "SELLER" }));

    const user = await getCurrentUser();

    expect(mockDb.user.findUnique).toHaveBeenCalledWith(expect.objectContaining({ where: { id: "u1" } }));
    expect(user?.role).toBe("SELLER");
  });

  it("returns null when the user no longer exists", async () => {
    mockAuth.mockResolvedValue(session("BUYER"));
    mockDb.user.findUnique.mockResolvedValue(null);
    expect(await getCurrentUser()).toBeNull();
  });

  it("rejects an archived user even though their token is still valid", async () => {
    mockAuth.mockResolvedValue(session("ADMIN"));
    mockDb.user.findUnique.mockResolvedValue(dbUser({ role: "ADMIN", archivedAt: new Date() }));
    expect(await getCurrentUser()).toBeNull();
    expect(await assertAdmin()).toBeNull();
  });
});

describe("requireRole / assertAdmin", () => {
  it("rejects a user demoted from ADMIN whose token still says ADMIN", async () => {
    mockAuth.mockResolvedValue(session("ADMIN"));
    mockDb.user.findUnique.mockResolvedValue(dbUser({ role: "BUYER" }));

    expect(await assertAdmin()).toBeNull();
    expect(await requireRole("ADMIN", "AUTHENTICATOR")).toBeNull();
  });

  it("allows a user whose database role matches", async () => {
    mockAuth.mockResolvedValue(session("BUYER"));
    mockDb.user.findUnique.mockResolvedValue(dbUser({ role: "AUTHENTICATOR" }));

    expect((await requireRole("ADMIN", "AUTHENTICATOR"))?.id).toBe("u1");
  });

  it("allows an active admin", async () => {
    mockAuth.mockResolvedValue(session("ADMIN"));
    mockDb.user.findUnique.mockResolvedValue(dbUser({ role: "ADMIN" }));

    expect((await assertAdmin())?.role).toBe("ADMIN");
  });
});

describe("requirePageRole", () => {
  it("returns the user when their database role is allowed", async () => {
    mockAuth.mockResolvedValue(session("AUTHENTICATOR"));
    mockDb.user.findUnique.mockResolvedValue(dbUser({ role: "AUTHENTICATOR" }));
    await expect(requirePageRole("ADMIN", "AUTHENTICATOR")).resolves.toMatchObject({ role: "AUTHENTICATOR" });
    expect(redirect).not.toHaveBeenCalled();
  });

  it("sends an authenticator away from an admin-only page", async () => {
    mockAuth.mockResolvedValue(session("AUTHENTICATOR"));
    mockDb.user.findUnique.mockResolvedValue(dbUser({ role: "AUTHENTICATOR" }));
    await expect(requirePageRole("ADMIN")).rejects.toThrow("REDIRECT:/");
  });

  it("trusts the database over a stale ADMIN token", async () => {
    mockAuth.mockResolvedValue(session("ADMIN"));
    mockDb.user.findUnique.mockResolvedValue(dbUser({ role: "AUTHENTICATOR" }));
    await expect(requirePageRole("ADMIN")).rejects.toThrow("REDIRECT:/");
  });

  it("sends signed-out and archived users to login", async () => {
    mockAuth.mockResolvedValue(null);
    await expect(requirePageRole("ADMIN")).rejects.toThrow("REDIRECT:/login");

    mockAuth.mockResolvedValue(session("ADMIN"));
    mockDb.user.findUnique.mockResolvedValue(dbUser({ role: "ADMIN", archivedAt: new Date() }));
    await expect(requirePageRole("ADMIN")).rejects.toThrow("REDIRECT:/login");
  });
});
