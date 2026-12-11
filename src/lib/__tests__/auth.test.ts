import { describe, it, expect, vi, beforeEach } from "vitest";

// Just the parts of the config passed to NextAuth() that these tests read.
type CapturedConfig = {
  session: unknown;
  callbacks: { jwt: (params: Record<string, unknown>) => Promise<unknown> };
  events: { signIn: (message: Record<string, unknown>) => Promise<void> };
};

const { mockDb, captured } = vi.hoisted(() => ({
  mockDb: { user: { findUnique: vi.fn(), updateMany: vi.fn() } },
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
    mockDb.user.findUnique.mockResolvedValue({ role: "BUYER", sellerTier: "SILVER", isProMember: true, archivedAt: null, sessionVersion: 0 });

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

describe("sessions after a password reset", () => {
  const dbUser = (sessionVersion: number) => ({
    role: "BUYER", sellerTier: "BRONZE", isProMember: false, emailVerified: new Date(), archivedAt: null, sessionVersion,
  });

  it("records the account's session version at sign-in", async () => {
    expect(await jwt({ token: {}, user: { id: "u1", role: "BUYER", sessionVersion: 3 } })).toMatchObject({ sessionVersion: 3 });
    // The Google adapter's user always has it; treat a missing one as 0.
    expect(await jwt({ token: {}, user: { id: "u1", role: "BUYER" } })).toMatchObject({ sessionVersion: 0 });
  });

  it("keeps a session whose version still matches", async () => {
    mockDb.user.findUnique.mockResolvedValue(dbUser(2));
    expect(await jwt({ token: { ...staleToken(), sessionVersion: 2 } })).toMatchObject({ id: "u1", sessionVersion: 2 });
    expect(mockDb.user.findUnique).toHaveBeenCalledWith(
      expect.objectContaining({ select: expect.objectContaining({ sessionVersion: true }) }),
    );
  });

  it("ends a session that signed in before the password was reset", async () => {
    mockDb.user.findUnique.mockResolvedValue(dbUser(1));
    expect(await jwt({ token: { ...staleToken(), sessionVersion: 0 } })).toBeNull();
  });

  it("keeps sessions issued before versions existed, until the first reset", async () => {
    mockDb.user.findUnique.mockResolvedValue(dbUser(0));
    expect(await jwt({ token: staleToken() })).not.toBeNull();

    mockDb.user.findUnique.mockResolvedValue(dbUser(1));
    expect(await jwt({ token: staleToken() })).toBeNull();
  });
});

describe("email verification in the session", () => {
  it("records whether the email is verified at sign-in", async () => {
    expect(await jwt({ token: {}, user: { id: "u1", role: "BUYER", emailVerified: new Date() } })).toMatchObject({ isEmailVerified: true });
    expect(await jwt({ token: {}, user: { id: "u1", role: "BUYER", emailVerified: null } })).toMatchObject({ isEmailVerified: false });
  });

  it("picks up a verification on the next request", async () => {
    mockDb.user.findUnique.mockResolvedValue({ role: "BUYER", sellerTier: "BRONZE", isProMember: false, emailVerified: new Date(), archivedAt: null, sessionVersion: 0 });
    expect(await jwt({ token: { ...staleToken(), isEmailVerified: false } })).toMatchObject({ isEmailVerified: true });
  });
});

describe("signIn event", () => {
  const signInEvent = (message: Record<string, unknown>) => captured.config.events.signIn(message);

  it("counts a Google sign-in with a Google-verified address as verified", async () => {
    await signInEvent({ user: { id: "u1" }, account: { provider: "google" }, profile: { email_verified: true } });
    expect(mockDb.user.updateMany).toHaveBeenCalledWith({
      where: { id: "u1", emailVerified: null },
      data: { emailVerified: expect.any(Date) },
    });
  });

  it("ignores Google accounts whose address Google hasn't verified, and password sign-ins", async () => {
    await signInEvent({ user: { id: "u1" }, account: { provider: "google" }, profile: { email_verified: false } });
    await signInEvent({ user: { id: "u1" }, account: { provider: "credentials" }, profile: undefined });
    expect(mockDb.user.updateMany).not.toHaveBeenCalled();
  });
});
