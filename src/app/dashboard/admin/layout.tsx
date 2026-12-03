import {
  LayoutDashboard,
  ShieldCheck,
  Package,
  Layers,
  Users,
  ClipboardList,
  Tag,
  TrendingUp,
  Sparkles,
  Newspaper,
  Wallet,
} from "lucide-react";
import { DashboardShell, type DashboardNavItem } from "@/components/dashboard/dashboard-shell";
import { requirePageRole } from "@/lib/auth-guards";
import { canAccessPath } from "@/lib/route-access";
import type { Metadata } from "next";
import { NO_INDEX } from "@/lib/seo";

export const metadata: Metadata = {
  title: { default: "Admin dashboard", template: "%s · Admin dashboard | Flex Vault" },
  robots: NO_INDEX,
};

const iconClass = "size-4 shrink-0";

const NAV: DashboardNavItem[] = [
  { href: "/dashboard/admin", label: "Overview", icon: <LayoutDashboard className={iconClass} />, exact: true },
  { href: "/dashboard/admin/authentication", label: "Auth Queue", icon: <ShieldCheck className={iconClass} /> },
  { href: "/dashboard/admin/products", label: "Products", icon: <Package className={iconClass} /> },
  { href: "/dashboard/admin/listings", label: "Listings", icon: <Tag className={iconClass} /> },
  { href: "/dashboard/admin/categories", label: "Categories", icon: <Layers className={iconClass} /> },
  { href: "/dashboard/admin/users", label: "Users", icon: <Users className={iconClass} /> },
  { href: "/dashboard/admin/orders", label: "Orders", icon: <ClipboardList className={iconClass} /> },
  { href: "/dashboard/admin/payouts", label: "Payouts", icon: <Wallet className={iconClass} /> },
  { href: "/dashboard/admin/drops", label: "Drops", icon: <Sparkles className={iconClass} /> },
  { href: "/dashboard/admin/trends", label: "Trend Weights", icon: <TrendingUp className={iconClass} /> },
  { href: "/dashboard/admin/blog", label: "Editorial", icon: <Newspaper className={iconClass} /> },
];

// Checks the role on every request before rendering anything (no prerendered shell).
export const instant = false;

export default async function AdminDashboardLayout({ children }: { children: React.ReactNode }) {
  const user = await requirePageRole("ADMIN", "AUTHENTICATOR");
  // Only show the sections this role can open; each page checks again itself.
  const nav = NAV.filter((item) => canAccessPath(user.role, item.href));

  return (
    <DashboardShell
      title="AUTHENTICATION HUB"
      subtitle={user.role === "ADMIN" ? "Admin Dashboard" : "Authenticator Dashboard"}
      nav={nav}
    >
      {children}
    </DashboardShell>
  );
}
