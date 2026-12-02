import { logger } from "@/lib/logger";

export interface EmailMessage {
  to: string;
  subject: string;
  html: string;
  /** Where replies go, e.g. the visitor who wrote in through the contact form. */
  replyTo?: string;
}

interface EmailAdapter {
  send(message: EmailMessage): Promise<void>;
}

/**
 * Dev/CI fallback for when no Resend API key is configured — logs instead
 * of sending, the same way rate limiting quietly no-ops without Upstash
 * credentials (see src/lib/rate-limit.ts).
 */
class ConsoleEmailAdapter implements EmailAdapter {
  async send(message: EmailMessage) {
    // The logger masks the address (as***@example.com).
    logger.info("Email not sent: no RESEND_API_KEY", { to: message.to, subject: message.subject });
    // In local development only, print the links so verification and reset
    // links can be followed without an inbox. Never in production: they
    // carry one-time tokens.
    if (process.env.NODE_ENV === "development") {
      const links = [...message.html.matchAll(/href="([^"]+)"/g)].map(([, href]) => href.replace(/&amp;/g, "&"));
      if (links.length > 0) logger.debug("Email links (development only)", { links });
    }
  }
}

/**
 * Real delivery via Resend's HTTP API, used automatically once
 * RESEND_API_KEY is set. Plain fetch rather than the `resend` SDK — it's a
 * single POST endpoint, so a dependency isn't buying anything here.
 */
class ResendEmailAdapter implements EmailAdapter {
  async send(message: EmailMessage) {
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${process.env.RESEND_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: process.env.EMAIL_FROM || "Flex Vault <vault@flexvault.in>",
        to: message.to,
        subject: message.subject,
        html: message.html,
        ...(message.replyTo ? { reply_to: message.replyTo } : {}),
      }),
    });
    if (!res.ok) {
      // Resend's error body describes the request, not the recipient.
      logger.error("Resend request failed", { status: res.status, body: (await res.text()).slice(0, 500), subject: message.subject });
    }
  }
}

const emailAdapter: EmailAdapter = process.env.RESEND_API_KEY ? new ResendEmailAdapter() : new ConsoleEmailAdapter();

/**
 * Sends a notification. The promise never rejects: a failed email must never
 * roll back or fail the order/bid/authentication action that triggered it.
 *
 * Call it inside `after()` from `next/server`, e.g.
 * `after(() => sendEmail(message))`, so the response isn't held up by the
 * send, and on serverless the platform keeps the function alive (waitUntil)
 * until it finishes instead of stopping it mid-request.
 */
export function sendEmail(message: EmailMessage): Promise<void> {
  return emailAdapter
    .send(message)
    .catch((err) => logger.error("Email send failed", { subject: message.subject, error: err }));
}
