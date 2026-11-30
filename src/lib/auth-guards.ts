import type { Role, SellerTier } from "@prisma/client";
import { auth } from "@/lib/auth";
import { redirect } from "next/navigation";
import { db } from "@/lib/db";

export type CurrentUser = {
  id: string;
  name: string | null;
  email: string | null;
  role: Role;
  sellerTier: SellerTier;
  isProMember: boolean;
  emailVerified: Date | null;
  archivedAt: Date | null;
};

/** The error for buying, bidding or listing before verifying an email address. */
export const VERIFY_EMAIL_FIRST =
  "Verify your email address first. Use the link we emailed you, or resend it from the banner at the top of the page.";

/**
 * The signed-in user as the database has them right now, or `null` if
 * there's no session, the account no longer exists, or it's been archived.
 *
 * The session JWT only says who the caller is. Role, tier and archived
 * status are always read fresh from the database here, so a demoted admin
 * or archived user loses access immediately instead of when their token
 * expires.
 */
export async function getCurrentUser(): Promise<CurrentUser | null> {
  const session = await auth();
  const id = session?.user?.id;
  if (!id) return null;

  const user = await db.user.findUnique({
    where: { id },
    select: {
      id: true,
      name: true,
      email: true,
      role: true,
      sellerTier: true,
      isProMember: true,
      emailVerified: true,
      archivedAt: true,
    },
  });
  if (!user || user.archivedAt) return null;
  return user;
}

/** The current user if their database role is one of `roles`, otherwise `null`. */
export async function requireRole(...roles: Role[]): Promise<CurrentUser | null> {
  const user = await getCurrentUser();
  if (!user || !roles.includes(user.role)) return null;
  return user;
}

/** The current user if they're an active admin in the database, otherwise `null`. */
export async function assertAdmin(): Promise<CurrentUser | null> {
  return requireRole("ADMIN");
}

/**
 * For Server Component pages and layouts: the current user if their database
 * role is one of `roles`. Otherwise redirects, to /login when signed out or
 * archived and to / when the role isn't allowed. The proxy redirects earlier
 * from the session token, but only this check is authoritative.
 */
export async function requirePageRole(...roles: Role[]): Promise<CurrentUser> {
  const user = await requireRole(...roles);
  if (user) return user;
  redirect((await getCurrentUser()) ? "/" : "/login");
}
