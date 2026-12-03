import { connection } from "next/server";
import { SellWizard } from "@/components/sell/sell-wizard";
import type { Metadata } from "next";
import { NO_INDEX } from "@/lib/seo";

export const metadata: Metadata = { title: "Sell an item", robots: NO_INDEX };

/**
 * Per visitor (their cart, their session), so it renders on each request
 * and never from a prerendered copy; it blocks on the server like before.
 */
export const instant = false;

export default async function SellPage() {
  await connection();
  return (
    <div className="mx-auto max-w-4xl px-4 py-12 sm:px-6">
      <h1 className="mb-8 text-center font-display text-3xl tracking-wide">CREATE A LISTING</h1>
      <SellWizard />
    </div>
  );
}
