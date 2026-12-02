"use client";

import { useEffect } from "react";
import "./globals.css";
import { reportClientError } from "@/lib/report-client-error";

// Replaces the root layout when the layout itself fails, so it brings its own
// <html>, <body> and styles. Errors below the layout go to app/error.tsx.
export default function GlobalError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  useEffect(() => {
    reportClientError(error, "app/global-error");
  }, [error]);

  return (
    <html lang="en" className="dark">
      <body className="flex min-h-screen flex-col items-center justify-center gap-4 bg-background px-4 text-center text-foreground">
        <title>Something went wrong | Flex Vault</title>
        <h1 className="text-3xl font-bold tracking-wide">Something went wrong</h1>
        <p className="max-w-sm text-sm text-muted-foreground">An unexpected error occurred. Try again, or reload the page.</p>
        <button type="button" onClick={reset} className="rounded-md border border-border px-4 py-2 text-sm font-medium">
          Try again
        </button>
      </body>
    </html>
  );
}
