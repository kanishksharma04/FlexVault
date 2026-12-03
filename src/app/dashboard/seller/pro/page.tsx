import { Crown, Check } from "lucide-react";
import { requirePageRole } from "@/lib/auth-guards";
import { Badge } from "@/components/ui/badge";
import { ProMembershipButton } from "@/components/dashboard/pro-upgrade-button";
import { ProDemoNote } from "@/components/vault/pro-demo-note";
import { PRO_MEMBERSHIP_PRICE_INR, PRO_MEMBERSHIP_COMMISSION_DISCOUNT } from "@/lib/business/constants";
import { formatINR, toPaise } from "@/lib/money";
import type { Metadata } from "next";

export const metadata: Metadata = { title: "Flex Vault Pro" };

const PERKS = [
  `${(PRO_MEMBERSHIP_COMMISSION_DISCOUNT * 100).toFixed(0)}% lower commission on every sale`,
  "Early access to drops before the public countdown",
  "Free shipping counter for your first 5 sales each month",
  "Priority authentication queue placement",
];

// Per user, rendered on every request, so allowed to block navigation (no instant shell).
export const instant = false;

export default async function SellerProPage() {
  const user = await requirePageRole("SELLER", "ADMIN");

  return (
    <div className="mx-auto max-w-lg border border-acid/30 bg-card p-8 text-center">
      <Crown className="mx-auto size-8 text-gold" />
      <h2 className="mt-3 font-display text-2xl tracking-wide">FLEX VAULT PRO</h2>
      <p className="mt-1 font-mono text-sm text-muted-foreground">
        <span className="line-through">{formatINR(toPaise(PRO_MEMBERSHIP_PRICE_INR))}/month</span> · ₹0 in this demo
      </p>
      <ProDemoNote className="mt-2" />

      {user.isProMember && (
        <Badge variant="acid" className="mx-auto mt-4 w-fit">
          <Crown /> Active Member
        </Badge>
      )}
      {(user.role === "SELLER" || user.isProMember) && (
        <div className="mt-6">
          <ProMembershipButton isPro={user.isProMember} />
        </div>
      )}

      <ul className="mt-6 flex flex-col gap-2 text-left">
        {PERKS.map((perk) => (
          <li key={perk} className="flex items-start gap-2 text-sm text-foreground/90">
            <Check className="mt-0.5 size-4 shrink-0 text-acid" />
            {perk}
          </li>
        ))}
      </ul>
    </div>
  );
}
