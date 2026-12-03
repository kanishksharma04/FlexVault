import { db } from "@/lib/db";

/**
 * Every public detail page for the sitemap: live products, all categories,
 * published blog posts, and drops. Only slugs and dates are read.
 */
export async function getSitemapEntries() {
  const [products, categories, posts, drops] = await Promise.all([
    db.product.findMany({ where: { archivedAt: null }, select: { slug: true, updatedAt: true }, orderBy: { slug: "asc" } }),
    db.category.findMany({ select: { slug: true }, orderBy: { slug: "asc" } }),
    db.blogPost.findMany({
      where: { publishedAt: { not: null } },
      select: { slug: true, updatedAt: true },
      orderBy: { slug: "asc" },
    }),
    db.drop.findMany({ select: { slug: true, createdAt: true, isActive: true }, orderBy: { slug: "asc" } }),
  ]);
  return { products, categories, posts, drops };
}
