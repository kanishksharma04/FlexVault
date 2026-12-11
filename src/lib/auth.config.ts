import type { NextAuthConfig } from "next-auth";

/**
 * Edge-safe subset of the Auth.js config — no Prisma adapter, no
 * bcrypt/DB-touching providers. Middleware runs on the Edge runtime with a
 * strict bundle size limit, so it must only pull in this file, not the full
 * config in `auth.ts` (which drags in Prisma Client + bcryptjs).
 */
export const authConfig = {
  // Shared with the edge proxy on purpose: every session read re-signs the
  // cookie with this maxAge, so it must match on both sides or the proxy
  // would keep extending sessions to the 30-day default.
  session: { strategy: "jwt", maxAge: 7 * 24 * 60 * 60 },
  pages: { signIn: "/login" },
  providers: [],
  callbacks: {
    jwt: async ({ token, user }) => {
      if (user) {
        token.id = user.id as string;
        token.role = user.role as string;
        token.sellerTier = user.sellerTier as string;
        token.isProMember = user.isProMember as boolean;
        token.isEmailVerified = Boolean(user.emailVerified);
        token.sessionVersion = typeof user.sessionVersion === "number" ? user.sessionVersion : 0;
      }
      return token;
    },
    session: async ({ session, token }) => {
      if (session.user) {
        session.user.id = token.id as string;
        session.user.role = token.role as "BUYER" | "SELLER" | "ADMIN" | "AUTHENTICATOR";
        session.user.sellerTier = token.sellerTier as string;
        session.user.isProMember = token.isProMember as boolean;
        session.user.isEmailVerified = token.isEmailVerified === true;
      }
      return session;
    },
  },
} satisfies NextAuthConfig;
