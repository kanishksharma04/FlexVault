import type { MetadataRoute } from "next";
import { cacheLife, cacheTag } from "next/cache";
import { BLOG_TAG, CATALOG_TAG, DROPS_TAG } from "@/lib/cache-tags";
import { getSitemapEntries } from "@/lib/queries/sitemap";
import { canonicalUrl } from "@/lib/seo";

type Entry = MetadataRoute.Sitemap[number];

const STATIC_ROUTES: { path: string; changeFrequency: Entry["changeFrequency"]; priority: number }[] = [
  { path: "/", changeFrequency: "daily", priority: 1 },
  { path: "/drops", changeFrequency: "daily", priority: 0.9 },
  { path: "/trend", changeFrequency: "daily", priority: 0.8 },
  { path: "/market", changeFrequency: "daily", priority: 0.8 },
  { path: "/blog", changeFrequency: "weekly", priority: 0.6 },
  { path: "/pro", changeFrequency: "monthly", priority: 0.6 },
  { path: "/how-it-works", changeFrequency: "monthly", priority: 0.5 },
  { path: "/authentication", changeFrequency: "monthly", priority: 0.5 },
  { path: "/about", changeFrequency: "monthly", priority: 0.4 },
  { path: "/faq", changeFrequency: "monthly", priority: 0.4 },
  { path: "/contact", changeFrequency: "monthly", priority: 0.3 },
];

/**
 * The public pages plus every product, category, blog post and drop. Built
 * once and kept for a day, and rebuilt sooner when the catalog, blog or
 * drops change (the same tags their pages use).
 */
export default async function sitemap(): Promise<MetadataRoute.Sitemap> {
  "use cache";
  cacheTag(CATALOG_TAG, BLOG_TAG, DROPS_TAG);
  cacheLife("days");

  const built = new Date();
  const { products, categories, posts, drops } = await getSitemapEntries();

  return [
    ...STATIC_ROUTES.map(({ path, changeFrequency, priority }) => ({
      url: canonicalUrl(path),
      lastModified: built,
      changeFrequency,
      priority,
    })),
    ...categories.map((c) => ({
      url: canonicalUrl(`/browse/${c.slug}`),
      lastModified: built,
      changeFrequency: "daily" as const,
      priority: 0.8,
    })),
    ...products.map((p) => ({
      url: canonicalUrl(`/product/${p.slug}`),
      lastModified: p.updatedAt,
      changeFrequency: "daily" as const,
      priority: 0.7,
    })),
    ...drops.map((d) => ({
      url: canonicalUrl(`/drops/${d.slug}`),
      lastModified: d.createdAt,
      changeFrequency: d.isActive ? ("daily" as const) : ("monthly" as const),
      priority: d.isActive ? 0.8 : 0.4,
    })),
    ...posts.map((p) => ({
      url: canonicalUrl(`/blog/${p.slug}`),
      lastModified: p.updatedAt,
      changeFrequency: "monthly" as const,
      priority: 0.5,
    })),
  ];
}
