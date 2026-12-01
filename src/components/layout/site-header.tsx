import { Suspense } from "react";
import Link from "next/link";
import { ShieldCheck } from "lucide-react";
import { getRequestSession } from "@/lib/request-session";
import { CATEGORY_NAV, PRIMARY_NAV } from "@/lib/nav";
import { UserMenu, AuthButtons } from "./user-menu";
import { MobileNav } from "./mobile-nav";
import { CartButton } from "@/components/cart/cart-button";
import { CartDrawer } from "@/components/cart/cart-drawer";
import { ThemeToggle } from "@/components/ui/theme-toggle";
import { SearchLink, SearchTrigger } from "@/components/search/search-trigger";
import { Skeleton } from "@/components/ui/skeleton";

/**
 * The header is the same for everyone except the account slot, so it
 * prerenders with the page and only HeaderAccount (which reads the session
 * cookie) streams in per request.
 */
export function SiteHeader() {
  return (
    <header className="sticky top-0 z-40 border-b border-border bg-vault/90 backdrop-blur">
      <div className="mx-auto flex h-16 max-w-7xl items-center gap-4 px-4 sm:px-6">
        <MobileNav />

        <Link href="/" className="flex items-center gap-1.5 font-display text-xl tracking-wide">
          <ShieldCheck className="size-5 text-acid" />
          FLEX <span className="text-acid">VAULT</span>
        </Link>

        <nav className="ml-4 hidden items-center gap-5 lg:flex">
          {CATEGORY_NAV.map((c) => (
            <Link
              key={c.slug}
              href={`/browse/${c.slug}`}
              className="group relative font-mono text-xs uppercase tracking-wider text-muted-foreground transition hover:text-acid"
            >
              {c.label}
              <span className="absolute -bottom-1 left-0 h-px w-full origin-left scale-x-0 bg-acid transition-transform duration-200 ease-out group-hover:scale-x-100" />
            </Link>
          ))}
          <span className="h-4 w-px bg-border" />
          {PRIMARY_NAV.map((n) => (
            <Link
              key={n.href}
              href={n.href}
              className="group relative font-mono text-xs uppercase tracking-wider text-muted-foreground transition hover:text-acid"
            >
              {n.label}
              <span className="absolute -bottom-1 left-0 h-px w-full origin-left scale-x-0 bg-acid transition-transform duration-200 ease-out group-hover:scale-x-100" />
            </Link>
          ))}
        </nav>

        <div className="ml-auto flex items-center gap-1">
          {/* Reads the pathname, which a shared shell (e.g. /product/[slug]) doesn't know yet. */}
          <Suspense fallback={<SearchLink />}>
            <SearchTrigger />
          </Suspense>
          <CartButton />
          <ThemeToggle />
          <Suspense fallback={<Skeleton className="h-8 w-24 rounded-full" />}>
            <HeaderAccount />
          </Suspense>
        </div>
      </div>
      <CartDrawer />
    </header>
  );
}

async function HeaderAccount() {
  const session = await getRequestSession();
  return session?.user ? <UserMenu user={session.user} /> : <AuthButtons />;
}
