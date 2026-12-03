import { notFound } from "next/navigation";
import type { Metadata } from "next";
import Image from "next/image";
import { getCachedDrop } from "@/lib/queries/cached";
import { Countdown } from "@/components/vault/countdown";
import { ProductCard } from "@/components/vault/product-card";
import { Badge } from "@/components/ui/badge";
import { generatedOgImage, NO_INDEX, pageMetadata, shareableImage } from "@/lib/seo";

type Props = { params: Promise<{ slug: string }> };

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { slug } = await params;
  const drop = await getCachedDrop(slug);
  if (!drop) return { title: "Drop not found", robots: NO_INDEX };
  return pageMetadata({
    title: drop.title,
    description: drop.description,
    path: `/drops/${drop.slug}`,
    image: shareableImage(drop.coverImage, generatedOgImage("drop", drop.slug)),
  });
}

export default async function DropDetailPage({ params }: Props) {
  const { slug } = await params;
  const drop = await getCachedDrop(slug);
  if (!drop) notFound();
  const products = drop.products;

  return (
    <div>
      <div className="relative h-72 w-full overflow-hidden border-b border-border sm:h-96">
        <Image src={drop.coverImage} alt={drop.title} fill className="object-cover" priority />
        <div className="absolute inset-0 bg-gradient-to-t from-vault via-vault/60 to-transparent" />
        <div className="absolute inset-x-0 bottom-0 mx-auto flex max-w-6xl flex-col gap-3 px-4 pb-8 sm:px-6">
          {drop.isActive && <Badge variant="hype" className="w-fit">Active Drop</Badge>}
          <h1 className="font-display text-4xl tracking-wide sm:text-5xl">{drop.title}</h1>
          <p className="max-w-xl text-sm text-muted-foreground">{drop.description}</p>
        </div>
      </div>

      <div className="mx-auto max-w-6xl px-4 py-10 sm:px-6">
        {drop.isActive && (
          <div className="mb-10">
            <p className="mb-2 font-mono text-xs uppercase tracking-widest text-muted-foreground">
              Drop closes in
            </p>
            <Countdown target={drop.countdownTarget} />
          </div>
        )}

        <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-4">
          {products.map((p) => (
            <ProductCard key={p.slug} product={p} />
          ))}
        </div>
      </div>
    </div>
  );
}
