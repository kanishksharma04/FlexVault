import type { DefaultSession } from "next-auth";

declare module "next-auth" {
  interface Session {
    user: {
      id: string;
      role: "BUYER" | "SELLER" | "ADMIN" | "AUTHENTICATOR";
      sellerTier: string;
      isProMember: boolean;
      /** Whether the account's email address has been verified. */
      isEmailVerified: boolean;
    } & DefaultSession["user"];
  }

  interface User {
    role?: string;
    sellerTier?: string;
    isProMember?: boolean;
    emailVerified?: Date | null;
    sessionVersion?: number;
  }
}

declare module "next-auth/jwt" {
  interface JWT {
    id: string;
    role: string;
    sellerTier: string;
    isProMember: boolean;
    isEmailVerified?: boolean;
    /** User.sessionVersion when this session signed in; a reset bumps it. */
    sessionVersion?: number;
  }
}
