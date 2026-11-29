import { z } from "zod";

const required = (label: string, max: number) =>
  z.string().trim().min(1, `Enter your ${label}.`).max(max, `Your ${label} is too long.`);

/** A shipping address as the buyer types it. Same rules as checkout. */
export const addressSchema = z.object({
  fullName: required("full name", 100),
  line1: required("address", 200),
  line2: z
    .string()
    .trim()
    .max(200, "Address line 2 is too long.")
    .transform((value) => value || null),
  city: required("city", 100),
  state: required("state", 100),
  pincode: z.string().trim().regex(/^\d{6}$/, "Enter a valid 6-digit pincode."),
  phone: z.string().trim().regex(/^[6-9]\d{9}$/, "Enter a valid 10-digit phone number."),
});

export type AddressInput = z.infer<typeof addressSchema>;

/** Reads the address fields from a form, ignoring everything else in it. */
export function addressFromForm(formData: FormData) {
  const field = (name: string) => String(formData.get(name) ?? "");
  return addressSchema.safeParse({
    fullName: field("fullName"),
    line1: field("line1"),
    line2: field("line2"),
    city: field("city"),
    state: field("state"),
    pincode: field("pincode"),
    phone: field("phone"),
  });
}
