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
    // session read after sign-in, refresh the role/tier/Pro flags from the
    // database, and end the session if the account was archived or deleted.
    jwt: async (params) => {
      const token = await authConfig.callbacks.jwt(params);
      if (params.user || typeof token.id !== "string") return token;

      const user = await db.user.findUnique({
        where: { id: token.id },
        select: { role: true, sellerTier: true, isProMember: true, archivedAt: true },
      });
      if (!user || user.archivedAt) return null;

      token.role = user.role;
      token.sellerTier = user.sellerTier;
      token.isProMember = user.isProMember;
      return token;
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
        };
      },
    }),
  ],
});
