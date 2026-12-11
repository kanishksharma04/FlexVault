"use client";

import { useActionState } from "react";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { resetPassword, type ResetPasswordState } from "@/actions/password-reset";

const initialState: ResetPasswordState = {};

export function ResetPasswordForm({ token }: { token: string }) {
  const [state, formAction, pending] = useActionState(resetPassword, initialState);

  if (state.success) {
    return (
      <div className="text-center">
        <h1 className="font-display text-3xl tracking-wide">PASSWORD UPDATED</h1>
        <p className="mt-3 text-sm text-muted-foreground">You have been signed out on every device. Log in with your new password.</p>
        <Link href="/login" className="mt-6 inline-block text-sm text-acid hover:underline">
          Log in
        </Link>
      </div>
    );
  }

  return (
    <>
      <h1 className="font-display text-3xl tracking-wide">NEW PASSWORD</h1>
      <p className="mt-1 text-sm text-muted-foreground">Choose a new password for your account.</p>
      <form action={formAction} className="mt-6 flex flex-col gap-4">
        <input type="hidden" name="token" value={token} />
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="password">New password</Label>
          <Input id="password" name="password" type="password" required autoComplete="new-password" minLength={8} maxLength={72} />
          {state.errors?.password && <p className="text-xs text-hype">{state.errors.password[0]}</p>}
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="confirmPassword">Confirm new password</Label>
          <Input id="confirmPassword" name="confirmPassword" type="password" required autoComplete="new-password" maxLength={72} />
          {state.errors?.confirmPassword && <p className="text-xs text-hype">{state.errors.confirmPassword[0]}</p>}
        </div>
        {state.error && (
          <p className="text-sm text-hype">
            {state.error}{" "}
            <Link href="/forgot-password" className="underline">
              Request a new link
            </Link>
          </p>
        )}
        <Button type="submit" size="lg" className="mt-2" disabled={pending}>
          {pending ? "Saving..." : "Set new password"}
        </Button>
      </form>
    </>
  );
}
