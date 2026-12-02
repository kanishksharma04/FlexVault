"use server";

import { after } from "next/server";
import { sendEmail } from "@/lib/email";
import { contactMessageEmail } from "@/lib/email-templates";
import { rateLimitAction } from "@/lib/rate-limit";
import { parseContactForm, type ContactInput } from "@/lib/validations/contact";
import { logger } from "@/lib/logger";

export type ContactState = {
  success?: boolean;
  error?: string;
  errors?: Partial<Record<keyof ContactInput, string[]>>;
  /** What was typed, to put back in the form after an error. */
  values?: Partial<ContactInput>;
};

export async function submitContact(_prev: ContactState, formData: FormData): Promise<ContactState> {
  const values = {
    name: String(formData.get("name") ?? ""),
    email: String(formData.get("email") ?? ""),
    message: String(formData.get("message") ?? ""),
  };

  const limitError = await rateLimitAction("contact", 3, "10 m");
  if (limitError) return { error: limitError, values };

  const parsed = parseContactForm(formData);
  // A bot filled the hidden field: look like it worked, send nothing.
  if (parsed.kind === "spam") return { success: true };
  if (parsed.kind === "invalid") return { errors: parsed.errors, values };

  const inbox = process.env.CONTACT_INBOX;
  if (!inbox) {
    // Not the message itself: it holds the visitor's name and email.
    logger.warn("Contact message not emailed: CONTACT_INBOX is not set", { messageLength: parsed.data.message.length });
    return { success: true };
  }

  const message = { to: inbox, replyTo: parsed.data.email, ...contactMessageEmail(parsed.data) };
  after(() => sendEmail(message));
  return { success: true };
}
