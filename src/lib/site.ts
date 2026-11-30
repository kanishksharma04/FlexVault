const DEFAULT_SITE_URL = "https://flex-vault.vercel.app";

/** The site's public origin, without a trailing slash. An invalid value falls back to the default. */
export function siteUrlFrom(value: string | undefined): string {
  const candidate = value?.trim();
  if (!candidate) return DEFAULT_SITE_URL;
  try {
    const url = new URL(candidate);
    if (url.protocol !== "https:" && url.protocol !== "http:") return DEFAULT_SITE_URL;
    return url.origin;
  } catch {
    return DEFAULT_SITE_URL;
  }
}

/**
 * Absolute links that leave the page (emails, QR codes, sitemap, JSON-LD).
 * Set NEXT_PUBLIC_SITE_URL to the deployment's domain; it's inlined at build time.
 */
export const SITE_URL = siteUrlFrom(process.env.NEXT_PUBLIC_SITE_URL);
