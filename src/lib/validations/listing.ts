import { z } from "zod";
import { Condition, ListingType } from "@prisma/client";
import {
  MAX_LISTING_PHOTOS,
  MAX_LISTING_PRICE_INR,
  MAX_LISTING_QUANTITY,
  MAX_LISTING_SIZE_LENGTH,
  MIN_LISTING_PRICE_INR,
} from "@/lib/business/constants";
import { formatINR, toPaise } from "@/lib/money";
import { isOwnUploadUrl } from "@/lib/uploads";

export const MIN_LISTING_PRICE_PAISE = toPaise(MIN_LISTING_PRICE_INR);
export const MAX_LISTING_PRICE_PAISE = toPaise(MAX_LISTING_PRICE_INR);

const priceMessage = `Enter a price between ${formatINR(MIN_LISTING_PRICE_PAISE)} and ${formatINR(MAX_LISTING_PRICE_PAISE)}.`;

/**
 * Validates the sell form after the action has converted the rupee price to
 * paise. Everything a seller can type or craft goes through here before it
 * reaches the database.
 */
export const createListingSchema = z.object({
  productId: z.string().trim().min(1, "Select a product to list.").max(64, "Select a product to list."),
  price: z
    .number({ error: "Enter a valid price." })
    .int("Enter a valid price.")
    .min(MIN_LISTING_PRICE_PAISE, priceMessage)
    .max(MAX_LISTING_PRICE_PAISE, priceMessage),
  quantity: z
    .number({ error: `Quantity must be between 1 and ${MAX_LISTING_QUANTITY}.` })
    .int(`Quantity must be between 1 and ${MAX_LISTING_QUANTITY}.`)
    .min(1, `Quantity must be between 1 and ${MAX_LISTING_QUANTITY}.`)
    .max(MAX_LISTING_QUANTITY, `Quantity must be between 1 and ${MAX_LISTING_QUANTITY}.`),
  condition: z.enum(Condition, { error: "Select a valid condition." }),
  listingType: z.enum(ListingType, { error: "Select a valid listing type." }),
  size: z
    .string()
    .trim()
    .max(MAX_LISTING_SIZE_LENGTH, `Size must be ${MAX_LISTING_SIZE_LENGTH} characters or fewer.`)
    .transform((value) => value || null),
  photos: z
    .array(z.string().refine(isOwnUploadUrl, "Photos must be uploaded through FlexVault."))
    .min(1, "Upload at least one inspection photo.")
    .max(MAX_LISTING_PHOTOS, `Upload at most ${MAX_LISTING_PHOTOS} inspection photos.`)
    .refine((photos) => new Set(photos).size === photos.length, "Each photo can only be added once."),
});

export type CreateListingInput = z.infer<typeof createListingSchema>;
