import { getCachedBlogPost, getCachedCategory, getCachedDrop, getCachedProduct } from "@/lib/queries/cached";
import type { OgKind } from "@/lib/seo";

/** What a generated link-preview card shows. */
export type OgCard = { eyebrow: string; title: string; subtitle: string };

/**
 * The card for one product, category, drop or blog post, or null when there's
 * no such public page. The text always comes from our own records, never
 * from the URL, so the image endpoint can't be used to put arbitrary words
 * on a Flex Vault-branded picture.
 */
export async function getOgCard(kind: OgKind, slug: string): Promise<OgCard | null> {
  if (!slug || slug.length > 200) return null;

  switch (kind) {
    case "product": {
      const product = await getCachedProduct(slug);
      if (!product || product.archivedAt) return null;
      return { eyebrow: product.brand, title: product.name, subtitle: `${product.category.name} · Authenticated by Flex Vault` };
    }
    case "category": {
      const category = await getCachedCategory(slug);
      if (!category) return null;
      return { eyebrow: "Shop the vault", title: category.name, subtitle: "Every item authenticated before it ships" };
    }
    case "drop": {
      const drop = await getCachedDrop(slug);
      if (!drop) return null;
      return { eyebrow: drop.isActive ? "Live drop" : "Drop", title: drop.title, subtitle: "Flex Vault drops" };
    }
    case "blog": {
      const post = await getCachedBlogPost(slug);
      if (!post || !post.publishedAt) return null;
      return { eyebrow: "Editorial", title: post.title, subtitle: `By ${post.author.name}` };
    }
    default:
      return null;
  }
}
