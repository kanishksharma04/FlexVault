import NextAuth from "next-auth";
import Credentials from "next-auth/providers/credentials";
import Google from "next-auth/providers/google";
import { PrismaAdapter } from "@auth/prisma-adapter";
import bcrypt from "bcryptjs";
import { db } from "@/lib/db";
import { loginSchema } from "@/lib/validations/auth";
import { authConfig } from "@/lib/auth.config";
import { rateLimitAction } from "@/lib/rate-limit";

const googleConfigured = Boolean(process.env.AUTH_GOOGLE_ID && process.env.AUTH_GOOGLE_SECRET);

export const { handlers, auth, signIn, signOut } = NextAuth({
  ...authConfig,
  adapter: PrismaAdapter(db),
  callbacks: {
    ...authConfig.callbacks,
    // Node-only (the edge proxy uses authConfig's callback as-is): on every
    // session read after sign-in, refresh the role/tier/Pro/verified flags
    // from the database, and end the session if the account was archived or
    // deleted, or its password was reset after this session signed in.
    jwt: async (params) => {
      const token = await authConfig.callbacks.jwt(params);
      if (params.user || typeof token.id !== "string") return token;

      const user = await db.user.findUnique({
        where: { id: token.id },
        select: { role: true, sellerTier: true, isProMember: true, emailVerified: true, archivedAt: true, sessionVersion: true },
      });
      if (!user || user.archivedAt) return null;
      // Tokens issued before sessionVersion existed carry none; they belong
      // to version 0, so a deploy doesn't sign everyone out.
      if ((token.sessionVersion ?? 0) !== user.sessionVersion) return null;

      token.role = user.role;
      token.sellerTier = user.sellerTier;
      token.isProMember = user.isProMember;
      token.isEmailVerified = Boolean(user.emailVerified);
      return token;
    },
  },
  events: {
    // Google confirms the address itself, so a Google sign-in counts as a
    // verified email (the adapter creates OAuth users with emailVerified null).
    signIn: async ({ user, account, profile }) => {
      if (account?.provider !== "google" || !user.id || profile?.email_verified !== true) return;
      await db.user.updateMany({ where: { id: user.id, emailVerified: null }, data: { emailVerified: new Date() } });
    },
  },
  providers: [
    ...(googleConfigured
      ? [
          Google({
            clientId: process.env.AUTH_GOOGLE_ID,
            clientSecret: process.env.AUTH_GOOGLE_SECRET,
          }),
        ]
      : []),
    Credentials({
      name: "Credentials",
      credentials: {
        email: { label: "Email", type: "email" },
        password: { label: "Password", type: "password" },
      },
      authorize: async (credentials) => {
        const limitError = await rateLimitAction("login", 10, "1 m");
        if (limitError) throw new Error(limitError);

        const parsed = loginSchema.safeParse(credentials);
        if (!parsed.success) return null;

        const user = await db.user.findUnique({ where: { email: parsed.data.email } });
        if (!user?.passwordHash || user.archivedAt) return null;

        const valid = await bcrypt.compare(parsed.data.password, user.passwordHash);
        if (!valid) return null;

        return {
          id: user.id,
          name: user.name,
          email: user.email,
          image: user.image,
          role: user.role,
          sellerTier: user.sellerTier,
          isProMember: user.isProMember,
          emailVerified: user.emailVerified,
          sessionVersion: user.sessionVersion,
        };
      },
    }),
  ],
});
