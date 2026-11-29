"use client";

import { useState, useTransition } from "react";
import { toast } from "sonner";
import { Truck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter } from "@/components/ui/dialog";
import { markShipped } from "@/actions/seller-orders";

/** Seller control on an AUTHENTICATED order: hand it to the courier. */
export function ShipOrderButton({ orderId, productName }: { orderId: string; productName: string }) {
  const [open, setOpen] = useState(false);
  const [tracking, setTracking] = useState("");
  const [pending, startTransition] = useTransition();

  return (
    <>
      <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
        <Truck className="size-3.5" /> Mark shipped
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Mark as shipped</DialogTitle>
            <DialogDescription>{productName}</DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={`${orderId}-tracking`}>Tracking number (optional)</Label>
            <Input
              id={`${orderId}-tracking`}
              value={tracking}
              onChange={(e) => setTracking(e.target.value)}
              maxLength={40}
              placeholder="e.g. DL1234567890IN"
            />
          </div>
          <DialogFooter>
            <Button
              disabled={pending}
              onClick={() =>
                startTransition(async () => {
                  const result = await markShipped(orderId, tracking);
                  if (result.error) return void toast.error(result.error);
                  toast.success("Order marked as shipped.");
                  setOpen(false);
                  setTracking("");
                })
              }
            >
              {pending ? "Saving..." : "Confirm shipment"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
