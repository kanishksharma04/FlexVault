"use client";

import { useTransition } from "react";
import { toast } from "sonner";
import { useRouter } from "next/navigation";
import { useSession } from "next-auth/react";
import { Button } from "@/components/ui/button";
import { downgradeFromPro, upgradeToPro } from "@/actions/membership";

/** Upgrade or cancel Pro, then refresh both the page and the client session. */
export function ProMembershipButton({ isPro }: { isPro: boolean }) {
  const [pending, startTransition] = useTransition();
  const router = useRouter();
  const { update } = useSession();

  return (
    <Button
      size="lg"
      variant={isPro ? "outline" : "default"}
      disabled={pending}
      onClick={() =>
        startTransition(async () => {
          const res = isPro ? await downgradeFromPro() : await upgradeToPro();
          if ("error" in res) {
            toast.error(res.error);
            return;
          }
          toast.success(isPro ? "Your Pro membership has ended." : "Welcome to Flex Vault Pro. No payment was taken.");
          await update();
          router.refresh();
        })
      }
    >
      {pending ? (isPro ? "Cancelling..." : "Upgrading...") : isPro ? "Cancel Pro" : "Upgrade to Pro (demo, free)"}
    </Button>
  );
}
