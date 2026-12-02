import { describe, it, expect } from "vitest";
import { authConfig } from "../auth.config";

type Token = Record<string, unknown>;
const jwt = authConfig.callbacks.jwt as unknown as (p: { token: Token; user?: Record<string, unknown> }) => Promise<Token>;
const session = authConfig.callbacks.session as unknown as (p: { session: { user?: Record<string, unknown> }; token: Token }) => Promise<{ user?: Record<string, unknown> }>;

describe("edge auth config", () => {
  it("sends unauthenticated users to /login and keeps JWT sessions for 7 days", () => {
    expect(authConfig.pages.signIn).toBe("/login");
    expect(authConfig.session).toEqual({ strategy: "jwt", maxAge: 604800 });
    expect(authConfig.providers).toEqual([]); // no Prisma or bcrypt on the edge
  });

  it("copies the signed-in user's role, tier and verification into the token", async () => {
    const token = await jwt({
      token: { sub: "u1" },
      user: { id: "u1", role: "SELLER", sellerTier: "GOLD", isProMember: true, emailVerified: new Date(), sessionVersion: 2 },
    });
    expect(token).toEqual({ sub: "u1", id: "u1", role: "SELLER", sellerTier: "GOLD", isProMember: true, isEmailVerified: true, sessionVersion: 2 });
  });

  it("treats a missing verification date as unverified and a missing session version as 0", async () => {
    const token = await jwt({ token: {}, user: { id: "u1", role: "BUYER", emailVerified: null } });
    expect(token).toMatchObject({ isEmailVerified: false, sessionVersion: 0 });
  });

  it("leaves the token alone on later requests (no user)", async () => {
    const token = { id: "u1", role: "ADMIN" };
    expect(await jwt({ token })).toBe(token);
  });

  it("exposes only id, role, tier, Pro and verification on the session, never the session version", async () => {
    const s = await session({
      session: { user: { name: "Asha", email: "a@b.c" } },
      token: { id: "u1", role: "AUTHENTICATOR", sellerTier: "BRONZE", isProMember: false, isEmailVerified: "yes", sessionVersion: 4 },
    });
    expect(s.user).toEqual({ name: "Asha", email: "a@b.c", id: "u1", role: "AUTHENTICATOR", sellerTier: "BRONZE", isProMember: false, isEmailVerified: false });
  });

  it("returns a session without a user unchanged", async () => {
    const s = { expires: "x" } as { user?: Record<string, unknown> };
    expect(await session({ session: s, token: { id: "u1" } })).toBe(s);
  });
});
