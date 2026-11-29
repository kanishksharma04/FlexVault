import { describe, it, expect } from "vitest";
import type { Role } from "@prisma/client";
import { canAccessPath, findRouteRule, routeDecision, type RouteRule } from "../route-access";

const ROLES: Role[] = ["BUYER", "SELLER", "ADMIN", "AUTHENTICATOR"];

const ADMIN_ONLY_PAGES = [
  "/dashboard/admin/products",
  "/dashboard/admin/listings",
  "/dashboard/admin/categories",
  "/dashboard/admin/users",
  "/dashboard/admin/orders",
  "/dashboard/admin/payouts",
  "/dashboard/admin/drops",
  "/dashboard/admin/trends",
  "/dashboard/admin/blog",
];

function allowedRoles(pathname: string) {
  return ROLES.filter((role) => canAccessPath(role, pathname));
}

describe("findRouteRule", () => {
  const rules: RouteRule[] = [
    { path: "/a", match: "prefix", roles: ["ADMIN"] },
    { path: "/a", match: "exact", roles: ["BUYER"] },
    { path: "/a/b", match: "prefix", roles: ["SELLER"] },
    { path: "/a/b/c", match: "prefix", roles: ["AUTHENTICATOR"] },
  ];

  it("picks the most specific (longest) matching prefix", () => {
    expect(findRouteRule("/a/x", rules)?.roles).toEqual(["ADMIN"]);
    expect(findRouteRule("/a/b", rules)?.roles).toEqual(["SELLER"]);
    expect(findRouteRule("/a/b/x", rules)?.roles).toEqual(["SELLER"]);
    expect(findRouteRule("/a/b/c/d", rules)?.roles).toEqual(["AUTHENTICATOR"]);
  });

  it("prefers an exact rule over a prefix rule for the same path", () => {
    expect(findRouteRule("/a", rules)?.roles).toEqual(["BUYER"]);
    expect(findRouteRule("/a/", rules)?.roles).toEqual(["BUYER"]);
  });

  it("does not depend on rule order", () => {
    expect(findRouteRule("/a/b/c", [...rules].reverse())?.roles).toEqual(["AUTHENTICATOR"]);
    expect(findRouteRule("/a", [...rules].reverse())?.roles).toEqual(["BUYER"]);
  });

  it("matches whole path segments only", () => {
    expect(findRouteRule("/ab", rules)).toBeNull();
    expect(findRouteRule("/a/bc", rules)?.roles).toEqual(["ADMIN"]);
    expect(findRouteRule("/", rules)).toBeNull();
  });
});

describe("app route access", () => {
  it("lets ADMIN and AUTHENTICATOR open the admin overview", () => {
    expect(allowedRoles("/dashboard/admin")).toEqual(["ADMIN", "AUTHENTICATOR"]);
    expect(allowedRoles("/dashboard/admin/")).toEqual(["ADMIN", "AUTHENTICATOR"]);
  });

  it("lets ADMIN and AUTHENTICATOR open the authentication queue", () => {
    expect(allowedRoles("/dashboard/admin/authentication")).toEqual(["ADMIN", "AUTHENTICATOR"]);
    expect(allowedRoles("/dashboard/admin/authentication/abc")).toEqual(["ADMIN", "AUTHENTICATOR"]);
  });

  it.each(ADMIN_ONLY_PAGES)("keeps %s to ADMIN only", (path) => {
    expect(allowedRoles(path)).toEqual(["ADMIN"]);
    expect(allowedRoles(`${path}/anything`)).toEqual(["ADMIN"]);
  });

  it("doesn't let a lookalike path borrow the queue's access", () => {
    expect(allowedRoles("/dashboard/admin/authentication-settings")).toEqual(["ADMIN"]);
    expect(routeDecision("/dashboard/administrator", "BUYER")).toBe("allow"); // no rule; not an admin route
  });

  it("keeps the buyer, seller and sell areas as before", () => {
    expect(allowedRoles("/dashboard/buyer/orders")).toEqual(["BUYER", "ADMIN"]);
    expect(allowedRoles("/dashboard/seller")).toEqual(["SELLER", "ADMIN"]);
    expect(allowedRoles("/sell")).toEqual(["SELLER", "ADMIN"]);
  });

  it("lets any signed-in user check out", () => {
    expect(allowedRoles("/checkout")).toEqual(ROLES);
  });

  it("sends signed-out visitors to login and wrong roles away", () => {
    expect(routeDecision("/dashboard/admin", undefined)).toBe("login");
    expect(routeDecision("/checkout", null)).toBe("login");
    expect(routeDecision("/dashboard/admin/users", "AUTHENTICATOR")).toBe("forbidden");
    expect(routeDecision("/dashboard/admin", "SELLER")).toBe("forbidden");
    expect(routeDecision("/products/air-jordan", undefined)).toBe("allow");
  });
});
