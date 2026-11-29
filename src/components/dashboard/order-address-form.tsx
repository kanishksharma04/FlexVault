"use client";

import { useActionState } from "react";
import { MapPin } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { addOrderAddress, type OrderAddressState } from "@/actions/buyer-orders";
import { cn } from "@/lib/utils";

const FIELDS: { name: string; label: string; wide?: boolean; autoComplete: string }[] = [
  { name: "fullName", label: "Full name", wide: true, autoComplete: "name" },
  { name: "line1", label: "Address line 1", wide: true, autoComplete: "address-line1" },
  { name: "line2", label: "Address line 2 (optional)", wide: true, autoComplete: "address-line2" },
  { name: "city", label: "City", autoComplete: "address-level2" },
  { name: "state", label: "State", autoComplete: "address-level1" },
  { name: "pincode", label: "Pincode", autoComplete: "postal-code" },
  { name: "phone", label: "Phone", autoComplete: "tel" },
];

/** Shown on an order that has no shipping address yet, e.g. an auction win. */
export function OrderAddressForm({ orderId }: { orderId: string }) {
  const [state, formAction, pending] = useActionState<OrderAddressState, FormData>(
    addOrderAddress.bind(null, orderId),
    {}
  );

  return (
    <form action={formAction} className="flex flex-col gap-3 rounded-sm border border-acid/40 bg-acid/5 p-4">
      <p className="flex items-center gap-2 font-mono text-xs uppercase tracking-widest text-acid">
        <MapPin className="size-3.5" /> Add a shipping address so the seller can send this
      </p>
      <div className="grid gap-3 sm:grid-cols-2">
        {FIELDS.map((field) => {
          const id = `${orderId}-${field.name}`;
          return (
            <div key={field.name} className={cn("flex flex-col gap-1.5", field.wide && "sm:col-span-2")}>
              <Label htmlFor={id}>{field.label}</Label>
              <Input id={id} name={field.name} autoComplete={field.autoComplete} required={field.name !== "line2"} />
            </div>
          );
        })}
      </div>
      {state.error && <p className="text-sm text-hype">{state.error}</p>}
      <Button type="submit" size="sm" disabled={pending} className="self-start">
        {pending ? "Saving..." : "Save address"}
      </Button>
    </form>
  );
}
