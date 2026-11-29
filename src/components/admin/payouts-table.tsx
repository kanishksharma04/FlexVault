"use client";

import { useTransition } from "react";
import { toast } from "sonner";
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { markPayoutPaid } from "@/actions/admin-payouts";
import { formatINR } from "@/lib/money";
import type { OrderStatus, PayoutStatus } from "@prisma/client";

export type AdminPayoutRow = {
  id: string;
  amount: number;
  status: PayoutStatus;
  dueAt: Date;
  paidAt: Date | null;
  seller: { name: string };
  order: { status: OrderStatus; listing: { product: { name: string } } };
};

function formatDate(date: Date) {
  return new Date(date).toLocaleDateString("en-IN", { day: "numeric", month: "short", year: "numeric" });
}

export function PayoutsTable({ payouts }: { payouts: AdminPayoutRow[] }) {
  const [pending, startTransition] = useTransition();

  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Item</TableHead>
          <TableHead>Seller</TableHead>
          <TableHead>Amount</TableHead>
          <TableHead>Due</TableHead>
          <TableHead>Status</TableHead>
          <TableHead className="text-right">Actions</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {payouts.map((p) => {
          // A disputed order's payout waits for the dispute to be resolved.
          const onHold = p.status === "PENDING" && p.order.status !== "DELIVERED";
          return (
            <TableRow key={p.id}>
              <TableCell className="line-clamp-1 max-w-48 text-sm">{p.order.listing.product.name}</TableCell>
              <TableCell className="text-sm text-muted-foreground">{p.seller.name}</TableCell>
              <TableCell className="font-mono text-sm text-acid">{formatINR(p.amount)}</TableCell>
              <TableCell className="font-mono text-xs text-muted-foreground">{formatDate(p.dueAt)}</TableCell>
              <TableCell>
                <Badge variant={p.status === "PAID" ? "acid" : onHold ? "hype" : "outline"}>
                  {p.status === "PAID" ? `Paid ${p.paidAt ? formatDate(p.paidAt) : ""}`.trim() : onHold ? "On hold" : "Pending"}
                </Badge>
              </TableCell>
              <TableCell className="text-right">
                {p.status === "PENDING" && !onHold && (
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={pending}
                    onClick={() =>
                      startTransition(async () => {
                        const result = await markPayoutPaid(p.id);
                        if (result.error) toast.error(result.error);
                        else toast.success("Payout marked as paid.");
                      })
                    }
                  >
                    Mark paid
                  </Button>
                )}
              </TableCell>
            </TableRow>
          );
        })}
      </TableBody>
    </Table>
  );
}
