import { describe, it, expect, vi, beforeEach } from "vitest";

// Just the parts of the config passed to NextAuth() that these tests read.
type CapturedConfig = {
  session: unknown;
  callbacks: { jwt: (params: Record<string, unknown>) => Promise<unknown> };
};

const { mockDb, captured } = vi.hoisted(() => ({
  mockDb: { user: { findUnique: vi.fn() } },
  captured: { config: undefined as unknown as CapturedConfig },
}));

vi.mock("next-auth", () => ({
  default: (config: CapturedConfig) => {
    captured.config = config;
    return { handlers: {}, auth: vi.fn(), signIn: vi.fn(), signOut: vi.fn() };
  },
}));
vi.mock("next-auth/providers/credentials", () => ({ default: (c: unknown) => c }));
vi.mock("next-auth/providers/google", () => ({ default: (c: unknown) => c }));
vi.mock("@auth/prisma-adapter", () => ({ PrismaAdapter: () => ({}) }));
vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/rate-limit", () => ({ rateLimitAction: vi.fn() }));

await import("../auth");
const { authConfig } = await import("../auth.config");

const jwt = (params: Record<string, unknown>) => captured.config.callbacks.jwt(params);
const staleToken = () => ({ id: "u1", role: "ADMIN", sellerTier: "BRONZE", isProMember: false });

beforeEach(() => {
  vi.clearAllMocks();
});

describe("Auth.js config", () => {
  it("keeps sessions for 7 days, shared with the edge proxy's config", () => {
    expect(captured.config.session).toEqual({ strategy: "jwt", maxAge: 7 * 24 * 60 * 60 });
    expect(authConfig.session.maxAge).toBe(7 * 24 * 60 * 60);
  });
});

describe("jwt callback", () => {
  it("uses the freshly authorized user at sign-in without re-querying", async () => {
    const token = await jwt({
      token: {},
      user: { id: "u1", role: "SELLER", sellerTier: "GOLD", isProMember: true },
    });
    expect(token).toMatchObject({ id: "u1", role: "SELLER", sellerTier: "GOLD", isProMember: true });
    expect(mockDb.user.findUnique).not.toHaveBeenCalled();
  });

  it("refreshes role, tier and Pro status from the database on later requests", async () => {
    mockDb.user.findUnique.mockResolvedValue({ role: "BUYER", sellerTier: "SILVER", isProMember: true, archivedAt: null });

    const token = await jwt({ token: staleToken() });

    expect(mockDb.user.findUnique).toHaveBeenCalledWith(expect.objectContaining({ where: { id: "u1" } }));
    expect(token).toMatchObject({ id: "u1", role: "BUYER", sellerTier: "SILVER", isProMember: true });
  });

  it("ends the session when the user has been archived", async () => {
    mockDb.user.findUnique.mockResolvedValue({ role: "ADMIN", sellerTier: "BRONZE", isProMember: false, archivedAt: new Date() });
    expect(await jwt({ token: staleToken() })).toBeNull();
  });

  it("ends the session when the user no longer exists", async () => {
    mockDb.user.findUnique.mockResolvedValue(null);
    expect(await jwt({ token: staleToken() })).toBeNull();
  });
});
