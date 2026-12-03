import Link from "next/link";
import { Newspaper } from "lucide-react";
import { getCachedBlogPosts } from "@/lib/queries/cached";
import { SectionHeading } from "@/components/vault/section-heading";
import { EmptyState } from "@/components/vault/empty-state";
import { FallbackImage } from "@/components/ui/fallback-image";
import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";

export const metadata: Metadata = pageMetadata({
  title: "Editorial",
  description:
    "Drop coverage, authentication breakdowns and market commentary from the Flex Vault desk.",
  path: "/blog",
});

export default async function BlogIndexPage() {
  const posts = await getCachedBlogPosts();

  return (
    <div className="mx-auto max-w-6xl px-4 py-10 sm:px-6">
      <SectionHeading eyebrow="Editorial" title="THE VAULT DESK" description="Drop coverage, authentication breakdowns, and market commentary." className="mb-8" />

      {posts.length === 0 ? (
        <EmptyState icon={Newspaper} title="NO POSTS YET" description="Editorial content will appear here soon." />
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {posts.map((post) => (
            <Link key={post.id} href={`/blog/${post.slug}`} className="card-hype group flex flex-col overflow-hidden border border-border bg-card">
              <div className="relative aspect-[16/9] w-full overflow-hidden bg-vault-3">
                <FallbackImage src={post.coverImage} fallbackSeed={post.title} alt={post.title} fill className="object-cover transition-transform duration-300 group-hover:scale-105" />
              </div>
              <div className="flex flex-col gap-2 p-4">
                <p className="font-mono text-[10px] uppercase tracking-widest text-muted-foreground">
                  {post.author.name} · {new Date(post.publishedAt!).toLocaleDateString("en-IN", { day: "numeric", month: "short", year: "numeric" })}
                </p>
                <p className="font-display text-lg tracking-wide">{post.title}</p>
                <p className="line-clamp-2 text-sm text-muted-foreground">{post.excerpt}</p>
              </div>
            </Link>
          ))}
        </div>
      )}
    </div>
  );
}
