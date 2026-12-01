"use client";

import { useTransition } from "react";
import { useRouter } from "next/navigation";
import { toast } from "sonner";
import { RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { recomputeTrendsNow } from "@/actions/admin-trends";

export function RecomputeTrendsButton() {
  const [pending, startTransition] = useTransition();
  const router = useRouter();

  return (
    <Button
      variant="outline"
      className="w-fit"
      disabled={pending}
      onClick={() =>
        startTransition(async () => {
          const res = await recomputeTrendsNow();
          if ("error" in res) {
            toast.error(res.error);
            return;
          }
          toast.success(`Recomputed trend scores for ${res.products} products.`);
          router.refresh();
        })
      }
    >
      <RefreshCw className={pending ? "size-4 animate-spin" : "size-4"} />
      {pending ? "Recomputing..." : "Recompute now"}
    </Button>
  );
}
