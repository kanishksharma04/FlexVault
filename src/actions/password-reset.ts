"use server";

import bcrypt from "bcryptjs";
import { after } from "next/server";
import { db } from "@/lib/db";
import { sendEmail } from "@/lib/email";
import { passwordResetEmail } from "@/lib/email-templates";
import { rateLimitAction } from "@/lib/rate-limit";
import { consumePasswordReset, issuePasswordReset } from "@/lib/account-tokens";
import { forgotPasswordSchema, resetPasswordSchema } from "@/lib/validations/auth";

export type ForgotPasswordState = { sent?: boolean; error?: string; errors?: Record<string, string[]> };
export type ResetPasswordState = { success?: boolean; error?: string; errors?: Record<string, string[]> };

/**
 * Emails a reset link if an active account has this address. The answer is
 * the same either way, so the form can't be used to find out who has an
 * account; the email itself is sent after the response.
 */
export async function requestPasswordReset(_prev: ForgotPasswordState, formData: FormData): Promise<ForgotPasswordState> {
  const limitError = await rateLimitAction("password-reset", 5, "15 m");
  if (limitError) return { error: limitError };

  const parsed = forgotPasswordSchema.safeParse({ email: formData.get("email") });
  if (!parsed.success) return { errors: parsed.error.flatten().fieldErrors };

  const user = await db.user.findUnique({
    where: { email: parsed.data.email },
    select: { id: true, name: true, email: true, archivedAt: true },
  });
  if (user && !user.archivedAt) {
    const token = await issuePasswordReset(user.id);
    const message = { to: user.email, ...passwordResetEmail({ name: user.name || "there", token }) };
    after(() => sendEmail(message));
  }

  return { sent: true };
}

const INVALID_LINK = "This reset link is invalid or has expired. Request a new one.";

export async function resetPassword(_prev: ResetPasswordState, formData: FormData): Promise<ResetPasswordState> {
  const limitError = await rateLimitAction("password-reset-submit", 10, "15 m");
  if (limitError) return { error: limitError };

  const parsed = resetPasswordSchema.safeParse({
    token: formData.get("token"),
    password: formData.get("password"),
    confirmPassword: formData.get("confirmPassword"),
  });
  if (!parsed.success) {
    const errors = parsed.error.flatten().fieldErrors;
    if (errors.token) return { error: INVALID_LINK };
    return { errors };
  }

  const passwordHash = await bcrypt.hash(parsed.data.password, 10);
  const state = await consumePasswordReset(parsed.data.token, passwordHash);
  if (state !== "valid") return { error: INVALID_LINK };
  return { success: true };
}
