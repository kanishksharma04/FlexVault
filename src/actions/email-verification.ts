"use server";

import { after } from "next/server";
import { getCurrentUser } from "@/lib/auth-guards";
import { sendEmail } from "@/lib/email";
import { verifyEmailEmail } from "@/lib/email-templates";
import { rateLimitAction } from "@/lib/rate-limit";
import { issueEmailVerification } from "@/lib/account-tokens";

export type ResendVerificationResult = { success?: boolean; error?: string };

/** Sends the signed-in user a new verification link, replacing the old one. */
export async function resendVerificationEmail(): Promise<ResendVerificationResult> {
  const user = await getCurrentUser();
  if (!user) return { error: "Log in to verify your email." };
  if (user.emailVerified) return { error: "Your email is already verified." };
  if (!user.email) return { error: "Your account has no email address." };

  const limitError = await rateLimitAction("verify-email-resend", 3, "10 m");
  if (limitError) return { error: limitError };

  const token = await issueEmailVerification(user.id);
  const message = { to: user.email, ...verifyEmailEmail({ name: user.name || "there", token }) };
  after(() => sendEmail(message));
  return { success: true };
}
