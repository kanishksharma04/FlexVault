import type { ErrorEvent } from "@sentry/nextjs";
import { maskEmails, redact } from "@/lib/logger";

// Sentry is optional, like Blob, Upstash and Resend: with no SENTRY_DSN,
// sentryOptions() returns null, nothing is initialised and the SDK is never
// loaded. next.config.ts copies SENTRY_DSN into NEXT_PUBLIC_SENTRY_DSN at
// build time so the browser can report too (a DSN is public by design).

const DROPPED_HEADERS = /^(cookie|authorization|x-forwarded-for|x-real-ip|forwarded)$/i;

/**
 * Removes anything personal or secret before an event leaves the app: cookies,
 * auth headers, IPs, form bodies (passwords, addresses), query strings
 * (one-time tokens in reset links), and anything the logger would redact.
 */
export function scrubEvent(event: ErrorEvent): ErrorEvent {
  if (event.request) {
    const { headers } = event.request;
    delete event.request.cookies;
    delete event.request.data;
    delete event.request.query_string;
    if (event.request.url) event.request.url = event.request.url.split("?")[0];
    if (headers) {
      event.request.headers = Object.fromEntries(Object.entries(headers).filter(([key]) => !DROPPED_HEADERS.test(key)));
    }
  }
  // Keep only the user id: enough to find them, nothing to leak.
  if (event.user) event.user = event.user.id ? { id: event.user.id } : {};
  if (event.extra) event.extra = redact(event.extra) as ErrorEvent["extra"];
  if (event.contexts) event.contexts = redact(event.contexts) as ErrorEvent["contexts"];
  if (event.message) event.message = maskEmails(event.message);
  for (const ex of event.exception?.values ?? []) {
    if (ex.value) ex.value = maskEmails(ex.value);
  }
  for (const crumb of event.breadcrumbs ?? []) {
    if (crumb.message) crumb.message = maskEmails(crumb.message);
    if (crumb.data) crumb.data = redact(crumb.data) as typeof crumb.data;
  }
  return event;
}

export function sentryOptions(dsn: string | undefined) {
  if (!dsn) return null;
  return {
    dsn,
    environment: process.env.VERCEL_ENV || process.env.NODE_ENV,
    // Errors only: no performance tracing, no session replay.
    tracesSampleRate: 0,
    sendDefaultPii: false,
    beforeSend: scrubEvent,
  };
}
