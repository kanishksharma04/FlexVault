"use client";

import { useState, useTransition } from "react";
import { toast } from "sonner";
import { AlertTriangle, PackageCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Label } from "@/components/ui/label";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter } from "@/components/ui/dialog";
import { confirmDelivery, openDispute } from "@/actions/buyer-orders";

/** Buyer controls on an order: confirm it arrived, or report a problem. */
export function BuyerOrderActions({
  orderId,
  productName,
  canConfirm,
  canDispute,
}: {
  orderId: string;
  productName: string;
  canConfirm: boolean;
  canDispute: boolean;
}) {
  const [disputeOpen, setDisputeOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [pending, startTransition] = useTransition();

  if (!canConfirm && !canDispute) return null;

  return (
    <div className="flex flex-wrap gap-2">
      {canConfirm && (
        <Button
          size="sm"
          disabled={pending}
          onClick={() =>
            startTransition(async () => {
              const result = await confirmDelivery(orderId);
              if (result.error) toast.error(result.error);
              else toast.success("Thanks! Delivery confirmed.");
            })
          }
        >
          <PackageCheck className="size-3.5" /> Confirm delivery
        </Button>
      )}
      {canDispute && (
        <Button size="sm" variant="outline" disabled={pending} onClick={() => setDisputeOpen(true)}>
          <AlertTriangle className="size-3.5" /> Report a problem
        </Button>
      )}

      <Dialog open={disputeOpen} onOpenChange={setDisputeOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Report a problem</DialogTitle>
            <DialogDescription>
              {productName}. Our team reviews every dispute, and the seller isn&apos;t paid while it&apos;s open.
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={`${orderId}-reason`}>What&apos;s wrong?</Label>
            <Textarea
              id={`${orderId}-reason`}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              maxLength={1000}
              className="min-h-24"
              placeholder="e.g. The box arrived damaged and the item doesn't match the photos."
            />
          </div>
          <DialogFooter>
            <Button
              variant="destructive"
              disabled={pending}
              onClick={() =>
                startTransition(async () => {
                  const result = await openDispute(orderId, reason);
                  if (result.error) return void toast.error(result.error);
                  toast.success("Dispute opened. We'll be in touch.");
                  setDisputeOpen(false);
                  setReason("");
                })
              }
            >
              {pending ? "Submitting..." : "Open dispute"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
