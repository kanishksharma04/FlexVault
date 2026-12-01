import type { Metadata } from "next";
import { Suspense } from "react";
import { Anton, Archivo, Space_Mono } from "next/font/google";
import Script from "next/script";
import "./globals.css";
import { Providers } from "@/components/providers";
import { SiteHeader } from "@/components/layout/site-header";
import { SiteFooter } from "@/components/layout/site-footer";
import { VerifyEmailBanner } from "@/components/auth/verify-email-banner";
import { HypeTicker } from "@/components/hype/hype-ticker";
import { Toaster } from "@/components/ui/sonner";
import { SITE_URL } from "@/lib/site";

const fontDisplay = Anton({
  variable: "--font-display",
  weight: "400",
  subsets: ["latin"],
});

const fontBody = Archivo({
  variable: "--font-body",
  subsets: ["latin"],
});

const fontData = Space_Mono({
  variable: "--font-data",
  weight: ["400", "700"],
  subsets: ["latin"],
});

const TITLE = "Flex Vault";
const OG_TITLE = "Flex Vault — Drip. Verified. Delivered.";
const DESCRIPTION =
  "India's authenticated marketplace for hype culture — sneakers, streetwear, diecast, watches, and accessories. Multi-layer verified, delivered PAN-India in 2-3 days.";

export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  title: TITLE,
  description: DESCRIPTION,
  openGraph: {
    title: OG_TITLE,
    description: DESCRIPTION,
    siteName: "Flex Vault",
    type: "website",
    locale: "en_IN",
  },
  twitter: {
    card: "summary_large_image",
    title: OG_TITLE,
    description: DESCRIPTION,
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="en"
      suppressHydrationWarning
      className={`dark ${fontDisplay.variable} ${fontBody.variable} ${fontData.variable} h-full antialiased`}
    >
      <body className="min-h-full flex flex-col">
        <Script id="theme-init" strategy="beforeInteractive">
          {`(function () {
            try {
              var stored = localStorage.getItem("flexvault-theme");
              var theme = stored === "light" ? "light" : "dark";
              var root = document.documentElement;
              root.classList.toggle("dark", theme === "dark");
              root.style.colorScheme = theme;
            } catch (e) {}
          })();`}
        </Script>
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:fixed focus:top-4 focus:left-4 focus:z-50 focus:rounded focus:border focus:border-acid focus:bg-vault focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-acid"
        >
          Skip to content
        </a>
        <Providers>
          <HypeTicker />
          <SiteHeader />
          {/* Per-visitor (reads the session), so it streams in after the shell. */}
          <Suspense fallback={null}>
            <VerifyEmailBanner />
          </Suspense>
          <main id="main-content" tabIndex={-1} className="flex-1 outline-none">
            {children}
          </main>
          <SiteFooter />
          <Toaster position="bottom-right" />
        </Providers>
      </body>
    </html>
  );
}
