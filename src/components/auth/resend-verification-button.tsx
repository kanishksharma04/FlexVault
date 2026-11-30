"use client";

import { useTransition } from "react";
import { toast } from "sonner";
import { resendVerificationEmail } from "@/actions/email-verification";

export function ResendVerificationButton() {
  const [pending, startTransition] = useTransition();
  return (
    <button
      type="button"
      disabled={pending}
      className="font-semibold underline underline-offset-2 disabled:opacity-60"
      onClick={() =>
        startTransition(async () => {
          const result = await resendVerificationEmail();
          if (result.error) toast.error(result.error);
          else toast.success("Verification link sent. Check your inbox.");
        })
      }
    >
      {pending ? "Sending..." : "Resend link"}
    </button>
  );
}
