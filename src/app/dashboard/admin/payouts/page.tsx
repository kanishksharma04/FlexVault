import { Wallet } from "lucide-react";
import { db } from "@/lib/db";
import { requirePageRole } from "@/lib/auth-guards";
import { PayoutsTable } from "@/components/admin/payouts-table";
import { EmptyState } from "@/components/vault/empty-state";
import type { Metadata } from "next";

export const metadata: Metadata = { title: "Payouts" };

// Per user, rendered on every request, so allowed to block navigation (no instant shell).
export const instant = false;

export default async function AdminPayoutsPage() {
  await requirePageRole("ADMIN");

  // Pending first (oldest due date at the top), then the most recently paid.
  const [pending, paid] = await Promise.all([
    db.payout.findMany({
      where: { status: "PENDING" },
      orderBy: { dueAt: "asc" },
      take: 100,
      include: {
        seller: { select: { name: true } },
        order: { select: { status: true, listing: { select: { product: { select: { name: true } } } } } },
      },
    }),
    db.payout.findMany({
      where: { status: "PAID" },
      orderBy: { paidAt: "desc" },
      take: 50,
      include: {
        seller: { select: { name: true } },
        order: { select: { status: true, listing: { select: { product: { select: { name: true } } } } } },
      },
    }),
  ]);

  if (pending.length + paid.length === 0) {
    return <EmptyState icon={Wallet} title="NO PAYOUTS YET" description="Payouts are created when orders are delivered." />;
  }

  return <PayoutsTable payouts={[...pending, ...paid]} />;
}
