import { NextResponse } from "next/server";
import NextAuth from "next-auth";
import { authConfig } from "@/lib/auth.config";
import { routeDecision } from "@/lib/route-access";

// Edge-safe auth instance — built only from the lightweight config so this
// proxy's bundle doesn't pull in Prisma Client / bcryptjs (see auth.config.ts).
const { auth } = NextAuth(authConfig);

export default auth((req) => {
  const { pathname, origin } = req.nextUrl;

  // This is only for UX (an early redirect). Every protected page and action
  // re-checks the user's role in the database.
  switch (routeDecision(pathname, req.auth?.user?.role)) {
    case "login": {
      const loginUrl = new URL("/login", origin);
      loginUrl.searchParams.set("callbackUrl", pathname);
      return NextResponse.redirect(loginUrl);
    }
    case "forbidden":
      return NextResponse.redirect(new URL("/", origin));
    default:
      return NextResponse.next();
  }
});

export const config = {
  matcher: ["/dashboard/:path*", "/sell/:path*", "/checkout/:path*"],
};
