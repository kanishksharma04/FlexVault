import { z } from "zod";

export const CONTACT_MESSAGE_MIN = 10;
export const CONTACT_MESSAGE_MAX = 2000;

/** The hidden field only bots fill in. */
export const CONTACT_HONEYPOT_FIELD = "website";

export const contactSchema = z.object({
  name: z.string().trim().min(2, "Enter your name").max(100, "Name is too long"),
  email: z.string().trim().toLowerCase().email("Enter a valid email address").max(254, "Email is too long"),
  message: z
    .string()
    .trim()
    .min(CONTACT_MESSAGE_MIN, `Write at least ${CONTACT_MESSAGE_MIN} characters`)
    .max(CONTACT_MESSAGE_MAX, `Keep it under ${CONTACT_MESSAGE_MAX} characters`),
});

export type ContactInput = z.infer<typeof contactSchema>;

export type ParsedContact =
  | { kind: "spam" }
  | { kind: "invalid"; errors: Partial<Record<keyof ContactInput, string[]>> }
  | { kind: "valid"; data: ContactInput };

/** Reads the contact form: a filled honeypot means a bot, otherwise the fields are validated. */
export function parseContactForm(formData: FormData): ParsedContact {
  const honeypot = formData.get(CONTACT_HONEYPOT_FIELD);
  if (typeof honeypot === "string" && honeypot.trim() !== "") return { kind: "spam" };

  const parsed = contactSchema.safeParse({
    name: String(formData.get("name") ?? ""),
    email: String(formData.get("email") ?? ""),
    message: String(formData.get("message") ?? ""),
  });
  if (!parsed.success) return { kind: "invalid", errors: parsed.error.flatten().fieldErrors };
  return { kind: "valid", data: parsed.data };
}
