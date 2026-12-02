import { sentryOptions } from "@/lib/sentry";

// Runs in the browser before the app becomes interactive. With no DSN the
// condition is false at build time, so the Sentry SDK isn't even downloaded.
const options = sentryOptions(process.env.NEXT_PUBLIC_SENTRY_DSN);
if (options) {
  import("@sentry/nextjs")
    .then((Sentry) => Sentry.init(options))
    .catch(() => {
      // Error tracking must never break the page.
    });
}
