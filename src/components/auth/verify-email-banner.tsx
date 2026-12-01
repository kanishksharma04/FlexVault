import { getRequestSession } from "@/lib/request-session";
import { ResendVerificationButton } from "./resend-verification-button";

/** Shown to signed-in users who haven't verified their email yet. */
export async function VerifyEmailBanner() {
  const session = await getRequestSession();
  if (!session?.user || session.user.isEmailVerified) return null;

  return (
    <div role="status" className="border-b border-acid/30 bg-acid/10 px-4 py-2 text-center text-xs sm:px-6">
      Verify your email to buy, bid and sell. We sent a link to{" "}
      <span className="font-mono">{session.user.email}</span>. <ResendVerificationButton />
    </div>
  );
}
