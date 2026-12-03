import type { Metadata } from "next";
import Link from "next/link";
import { passwordResetState } from "@/lib/account-tokens";
import { ResetPasswordForm } from "@/components/auth/reset-password-form";

// noindex comes from the (auth) layout.
export const metadata: Metadata = { title: "Reset password" };

type Props = { searchParams: Promise<{ token?: string | string[] }> };

export default async function ResetPasswordPage({ searchParams }: Props) {
  const { token } = await searchParams;
  // Checked here only to show a clear message up front; the form's action
  // checks the token again when it uses it.
  const state = typeof token === "string" ? await passwordResetState(token) : "invalid";

  if (state !== "valid" || typeof token !== "string") {
    return (
      <div className="text-center">
        <h1 className="font-display text-3xl tracking-wide">LINK NOT VALID</h1>
        <p className="mt-3 text-sm text-muted-foreground">
          {state === "expired"
            ? "This reset link has expired. Links work for an hour."
            : state === "used"
              ? "This reset link has already been used."
              : "This reset link isn't valid."}
        </p>
        <Link href="/forgot-password" className="mt-6 inline-block text-sm text-acid hover:underline">
          Request a new link
        </Link>
      </div>
    );
  }

  return <ResetPasswordForm token={token} />;
}
