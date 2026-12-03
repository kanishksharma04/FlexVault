import { Suspense } from "react";
import Link from "next/link";
import { Crown, Check } from "lucide-react";
import { getRequestSession } from "@/lib/request-session";
import { SectionHeading } from "@/components/vault/section-heading";
import { Button } from "@/components/ui/button";
import { PRO_MEMBERSHIP_PRICE_INR, PRO_MEMBERSHIP_COMMISSION_DISCOUNT } from "@/lib/business/constants";
import { formatINR, toPaise } from "@/lib/money";
import { ProDemoNote } from "@/components/vault/pro-demo-note";
import { Skeleton } from "@/components/ui/skeleton";
import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";

export const metadata: Metadata = pageMetadata({
  title: "Flex Vault Pro",
  description:
    "Flex Vault Pro is the upgraded plan for sellers, with perks for listing and selling on the vault.",
  path: "/pro",
});

const PERKS = [
  `${(PRO_MEMBERSHIP_COMMISSION_DISCOUNT * 100).toFixed(0)}% lower commission on every sale`,
  "Early access to drops before the public countdown",
  "Free shipping counter for your first 5 sales each month",
  "Priority authentication queue placement",
];

export default function ProPage() {
  return (
    <div className="mx-auto max-w-lg px-4 py-16 text-center sm:px-6">
      <Crown className="mx-auto size-8 text-gold" />
      <SectionHeading eyebrow="Membership" title="FLEX VAULT PRO" description={`${formatINR(toPaise(PRO_MEMBERSHIP_PRICE_INR))}/month for sellers who move fast.`} align="center" className="mx-auto mt-3" />

      <ProDemoNote className="mt-3" />

      <ul className="mx-auto mt-8 flex max-w-xs flex-col gap-2 text-left">
        {PERKS.map((perk) => (
          <li key={perk} className="flex items-start gap-2 text-sm text-foreground/90">
            <Check className="mt-0.5 size-4 shrink-0 text-acid" />
            {perk}
          </li>
        ))}
      </ul>

      <div className="mt-8">
        {/* The only per-visitor part: which button to show depends on the session. */}
        <Suspense fallback={<Skeleton className="mx-auto h-10 w-64" />}>
          <ProCta />
        </Suspense>
      </div>
    </div>
  );
}

async function ProCta() {
  const session = await getRequestSession();
  return session?.user?.role === "SELLER" ? (
    <Button asChild size="lg">
      <Link href="/dashboard/seller/pro">{session.user.isProMember ? "Manage Membership" : "Upgrade to Pro (demo, free)"}</Link>
    </Button>
  ) : session?.user ? (
    <p className="text-sm text-muted-foreground">Pro is for seller accounts. Its perks apply to selling.</p>
  ) : (
    <Button asChild size="lg">
      <Link href="/signup">Create a seller account to upgrade</Link>
    </Button>
  );
}
