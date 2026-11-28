import type { Role } from "@prisma/client";

/**
 * Which roles may open which pages. The proxy uses this to redirect early;
 * pages still check the database role themselves (see requirePageRole), and
 * the admin navigation uses it to hide links a role can't open.
 *
 * Kept free of runtime imports so it runs in the proxy and the browser.
 */
export type RouteRule = {
  path: string;
  /** "exact" matches only `path`; "prefix" matches `path` and anything below it. */
  match: "exact" | "prefix";
  /** Roles allowed in; `"signed-in"` admits any signed-in user. */
  roles: readonly Role[] | "signed-in";
};

export const ROUTE_RULES: readonly RouteRule[] = [
  { path: "/dashboard/buyer", match: "prefix", roles: ["BUYER", "ADMIN"] },
  { path: "/dashboard/seller", match: "prefix", roles: ["SELLER", "ADMIN"] },
  { path: "/dashboard/admin", match: "prefix", roles: ["ADMIN"] },
  // Authenticators get the overview and their queue, nothing else in admin.
  { path: "/dashboard/admin", match: "exact", roles: ["ADMIN", "AUTHENTICATOR"] },
  { path: "/dashboard/admin/authentication", match: "prefix", roles: ["ADMIN", "AUTHENTICATOR"] },
  { path: "/sell", match: "prefix", roles: ["SELLER", "ADMIN"] },
  { path: "/checkout", match: "prefix", roles: "signed-in" },
];

function normalize(pathname: string): string {
  return pathname.length > 1 ? pathname.replace(/\/+$/, "") || "/" : pathname;
}

function matches(rule: RouteRule, pathname: string): boolean {
  if (rule.match === "exact") return pathname === rule.path;
  // Segment-aware, so "/dashboard/administrator" doesn't match "/dashboard/admin".
  return pathname === rule.path || pathname.startsWith(`${rule.path}/`);
}

/**
 * The rule for `pathname`: the most specific matching rule wins, i.e. the
 * longest path, with an exact rule beating a prefix rule of the same path.
 */
export function findRouteRule(pathname: string, rules: readonly RouteRule[] = ROUTE_RULES): RouteRule | null {
  const path = normalize(pathname);
  let best: RouteRule | null = null;
  for (const rule of rules) {
    if (!matches(rule, path)) continue;
    if (
      !best ||
      rule.path.length > best.path.length ||
      (rule.path.length === best.path.length && rule.match === "exact" && best.match === "prefix")
    ) {
      best = rule;
    }
  }
  return best;
}

export type RouteDecision = "allow" | "login" | "forbidden";

/** What the proxy should do for a visitor with `role` (undefined when signed out). */
export function routeDecision(pathname: string, role: Role | null | undefined): RouteDecision {
  const rule = findRouteRule(pathname);
  if (!rule) return "allow";
  if (!role) return "login";
  if (rule.roles === "signed-in" || rule.roles.includes(role)) return "allow";
  return "forbidden";
}

/** Whether a signed-in user with `role` may open `pathname`. */
export function canAccessPath(role: Role, pathname: string): boolean {
  return routeDecision(pathname, role) === "allow";
}
