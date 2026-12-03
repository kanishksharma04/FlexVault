import { Wallet } from "lucide-react";
import { auth } from "@/lib/auth";
import { db } from "@/lib/db";
import { getSellerPayouts } from "@/lib/queries/seller";
import { EmptyState } from "@/components/vault/empty-state";
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { SELLER_TIER_PAYOUT_DAYS } from "@/lib/business/constants";
import { commissionAmount } from "@/lib/business/fees";
import { formatINR } from "@/lib/money";
import type { Metadata } from "next";

export const metadata: Metadata = { title: "Payouts" };

function formatDate(date: Date) {
  return new Date(date).toLocaleDateString("en-IN", { day: "numeric", month: "short", year: "numeric" });
}

// Per user, rendered on every request, so allowed to block navigation (no instant shell).
export const instant = false;

export default async function SellerPayoutsPage() {
  const session = await auth();
  if (!session?.user) return null;

  const [payouts, user] = await Promise.all([
    getSellerPayouts(session.user.id),
    db.user.findUnique({ where: { id: session.user.id }, select: { sellerTier: true } }),
  ]);

  if (payouts.length === 0) {
    return (
      <EmptyState
        icon={Wallet}
        title="NO PAYOUTS YET"
        description="A payout is created when the buyer confirms delivery."
      />
    );
  }

  const payoutDays = user ? SELLER_TIER_PAYOUT_DAYS[user.sellerTier] : 7;

  return (
    <div className="flex flex-col gap-4">
      <p className="font-mono text-xs text-muted-foreground">
        Your tier pays out within {payoutDays} day{payoutDays === 1 ? "" : "s"} of delivery confirmation. Payouts
        on disputed orders are on hold until the dispute is resolved.
      </p>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Order</TableHead>
            <TableHead>Sale Price</TableHead>
            <TableHead>Commission</TableHead>
            <TableHead>Net Payout</TableHead>
            <TableHead>Status</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {payouts.map((p) => {
            const onHold = p.status === "PENDING" && p.order.status !== "DELIVERED";
            return (
              <TableRow key={p.id}>
                <TableCell className="line-clamp-1 max-w-48 text-sm">{p.order.listing.product.name}</TableCell>
                <TableCell className="font-mono text-sm">{formatINR(p.order.price)}</TableCell>
                <TableCell className="font-mono text-sm text-muted-foreground">
                  -{formatINR(commissionAmount(p.order.price, p.order.commissionRate))} (
                  {(p.order.commissionRate * 100).toFixed(1)}%)
                </TableCell>
                <TableCell className="font-mono text-sm font-bold text-acid">{formatINR(p.amount)}</TableCell>
                <TableCell>
                  <div className="flex flex-col gap-0.5">
                    <Badge variant={p.status === "PAID" ? "acid" : onHold ? "hype" : "outline"} className="self-start">
                      {p.status === "PAID" ? "Paid" : onHold ? "On hold" : "Pending"}
                    </Badge>
                    <span className="font-mono text-[10px] text-muted-foreground">
                      {p.status === "PAID" && p.paidAt ? `Paid ${formatDate(p.paidAt)}` : `Due ${formatDate(p.dueAt)}`}
                    </span>
                  </div>
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}
