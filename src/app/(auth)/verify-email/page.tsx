import type { Metadata } from "next";
import Link from "next/link";
import { verifyEmailToken } from "@/lib/account-tokens";

// noindex comes from the (auth) layout.
export const metadata: Metadata = { title: "Verify email" };

type Props = { searchParams: Promise<{ token?: string | string[] }> };

export default async function VerifyEmailPage({ searchParams }: Props) {
  const { token } = await searchParams;
  const result = await verifyEmailToken(token);

  if (result === "verified") {
    return (
      <div className="text-center">
        <h1 className="font-display text-3xl tracking-wide">EMAIL VERIFIED</h1>
        <p className="mt-3 text-sm text-muted-foreground">You can now buy, bid and sell on Flex Vault.</p>
        <Link href="/" className="mt-6 inline-block text-sm text-acid hover:underline">
          Start browsing
        </Link>
      </div>
    );
  }

  return (
    <div className="text-center">
      <h1 className="font-display text-3xl tracking-wide">LINK NOT VALID</h1>
      <p className="mt-3 text-sm text-muted-foreground">
        {result === "expired"
          ? "This verification link has expired. Links work for 24 hours."
          : "This verification link isn't valid or has already been used."}{" "}
        Log in and use the banner at the top of the page to get a new one.
      </p>
      <Link href="/login" className="mt-6 inline-block text-sm text-acid hover:underline">
        Log in
      </Link>
    </div>
  );
}
