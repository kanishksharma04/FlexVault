import { mockProductImages } from "./mock-image";

// Product photos come from two places only: the generated placeholders in
// mock-image.ts, and photos an admin or seller uploaded through our upload
// adapter (local /uploads/... in dev, Vercel Blob in production). Anything
// else is a hotlink to someone else's server, which we don't do: we have no
// licence for retailer photography, and their CDN can change or vanish.

/** Most photos an admin can give one product. */
export const MAX_PRODUCT_PHOTOS = 8;

const BLOB_HOST_SUFFIX = ".public.blob.vercel-storage.com";

/** True for an absolute http(s) URL on any host other than our Vercel Blob store. */
export function isHotlinkedImage(url: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false; // relative paths (/uploads/..., /images/...) are ours
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false; // data:, blob:
  return !(parsed.protocol === "https:" && parsed.hostname.endsWith(BLOB_HOST_SUFFIX));
}

/** The placeholder set the seed gives a product: seeded by the full name, initials from the model name. */
export function placeholderImagesFor(product: { name: string; brand: string }): string[] {
  const model = product.name.startsWith(`${product.brand} `) ? product.name.slice(product.brand.length + 1) : product.name;
  return mockProductImages(product.name, model, 4);
}

/**
 * Drops hotlinked photos and keeps everything else (uploads, placeholders).
 * A product left with no photos gets its placeholders back.
 */
export function replaceHotlinkedImages(product: { name: string; brand: string; images: string[] }) {
  const kept = product.images.filter((url) => !isHotlinkedImage(url));
  if (kept.length === product.images.length) return { images: product.images, changed: false };
  return { images: kept.length > 0 ? kept : placeholderImagesFor(product), changed: true };
}
