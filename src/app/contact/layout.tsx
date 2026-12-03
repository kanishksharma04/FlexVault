import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";

// The page is a client component, so its metadata lives here.
export const metadata: Metadata = pageMetadata({
  title: "Contact",
  description: "Questions about an order, a listing or authentication? Get in touch with the Flex Vault team.",
  path: "/contact",
});

export default function Layout({ children }: { children: React.ReactNode }) {
  return children;
}
