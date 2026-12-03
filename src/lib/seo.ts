import type { Metadata } from "next";
import { SITE_URL } from "@/lib/site";
import { isOwnUploadUrl } from "@/lib/uploads";

export const SITE_NAME = "Flex Vault";

/** The shared title for pages without their own, and the home page. */
export const DEFAULT_TITLE = "Flex Vault — Drip. Verified. Delivered.";

export const DEFAULT_DESCRIPTION =
  "India's authenticated marketplace for hype culture — sneakers, streetwear, diecast, watches, and accessories. Multi-layer verified, delivered PAN-India in 2-3 days.";

/** Most search results show about this many characters of a description. */
const DESCRIPTION_LIMIT = 160;

/** Keeps search engines out of a page (and stops them following its links). */
export const NO_INDEX: NonNullable<Metadata["robots"]> = { index: false, follow: false };

/** The absolute URL of a path on this site, for canonical links and Open Graph. */
export function canonicalUrl(path: string): string {
  const clean = path.startsWith("/") ? path : `/${path}`;
  return clean === "/" ? SITE_URL : `${SITE_URL}${clean}`;
}

/** "Nike Air Max 1": the brand first, unless the name already starts with it. */
export function brandedName(brand: string, name: string): string {
  return name.toLowerCase().startsWith(brand.toLowerCase()) ? name : `${brand} ${name}`;
}

/** Text squeezed onto one line and cut at a word boundary to fit a search snippet. */
export function describe(text: string | null | undefined, limit = DESCRIPTION_LIMIT): string {
  const flat = (text ?? "").replace(/\s+/g, " ").trim();
  if (flat.length <= limit) return flat;
  const cut = flat.slice(0, limit - 1);
  const lastSpace = cut.lastIndexOf(" ");
  return `${(lastSpace > limit / 2 ? cut.slice(0, lastSpace) : cut).replace(/[\s,.;:—-]+$/, "")}…`;
}

/**
 * An image that link previews can load: a file served by this site (such as
 * /images/…), or a photo uploaded to our Blob store. Seeded placeholders are
 * inline `data:` SVGs, which preview cards can't show, so those get the
 * generated card at `fallback` instead.
 */
export function shareableImage(src: string | null | undefined, fallback: string): string {
  if (!src) return fallback;
  if (src.startsWith("/") && !src.startsWith("//")) return src;
  if (isOwnUploadUrl(src)) return src;
  return fallback;
}

/** The site-wide preview card, served by app/opengraph-image.tsx. */
export const SITE_OG_IMAGE = "/opengraph-image";

/** The generated 1200×630 preview card for a product, category, drop or blog post. */
export function generatedOgImage(kind: OgKind, slug: string): string {
  return `/og/${kind}/${encodeURIComponent(slug)}`;
}

export const OG_KINDS = ["product", "category", "drop", "blog"] as const;
export type OgKind = (typeof OG_KINDS)[number];

type PageMetadataInput = {
  /** Without the site name: the root layout's template adds " | Flex Vault". */
  title: string;
  description: string;
  /** The page's path, used for its canonical URL. */
  path: string;
  /** A shareable image path or URL; the site-wide card (SITE_OG_IMAGE) is used when omitted. */
  image?: string;
  imageAlt?: string;
  type?: "website" | "article";
  publishedTime?: Date | null;
  robots?: Metadata["robots"];
};

/**
 * Title, description, canonical URL, and Open Graph and Twitter card data for
 * a page. Open Graph is rebuilt in full because a page's `openGraph` replaces
 * the root layout's rather than merging with it.
 */
export function pageMetadata(input: PageMetadataInput): Metadata {
  const description = describe(input.description) || DEFAULT_DESCRIPTION;
  const url = canonicalUrl(input.path);
  const ogTitle = `${input.title} | ${SITE_NAME}`;
  // A page's openGraph replaces the root's, which would drop the site-wide
  // card (app/opengraph-image.tsx), so name it explicitly when there's no other.
  const images = input.image
    ? [{ url: input.image, alt: input.imageAlt ?? input.title }]
    : [{ url: SITE_OG_IMAGE, width: 1200, height: 630, alt: DEFAULT_TITLE }];

  return {
    title: input.title,
    description,
    alternates: { canonical: url },
    openGraph: {
      title: ogTitle,
      description,
      url,
      siteName: SITE_NAME,
      locale: "en_IN",
      type: input.type ?? "website",
      ...(input.type === "article" && input.publishedTime ? { publishedTime: input.publishedTime.toISOString() } : {}),
      images,
    },
    twitter: {
      card: "summary_large_image",
      title: ogTitle,
      description,
      images: images.map((i) => i.url),
    },
    ...(input.robots ? { robots: input.robots } : {}),
  };
}
