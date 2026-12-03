import { Hero } from "@/components/landing/hero";
import { CategoryTiles } from "@/components/landing/category-tiles";
import { TrendingGrid } from "@/components/landing/trending-grid";
import { MarketMoversSection } from "@/components/landing/market-movers-section";
import { DropSection } from "@/components/landing/drop-section";
import { HowItWorks } from "@/components/landing/how-it-works";
import { Testimonials } from "@/components/landing/testimonials";
import { ClosingCta } from "@/components/landing/closing-cta";
import { getCachedActiveDrop, getCachedCategoryCounts, getCachedTrendingProducts } from "@/lib/queries/cached";
import type { Metadata } from "next";
import { DEFAULT_DESCRIPTION, DEFAULT_TITLE, SITE_NAME, canonicalUrl } from "@/lib/seo";

export const metadata: Metadata = {
  alternates: { canonical: canonicalUrl("/") },
  openGraph: {
    title: DEFAULT_TITLE,
    description: DEFAULT_DESCRIPTION,
    url: canonicalUrl("/"),
    siteName: SITE_NAME,
    type: "website",
    locale: "en_IN",
  },
};

export default async function Home() {
  const [trending, drop, categories] = await Promise.all([
    getCachedTrendingProducts(8),
    getCachedActiveDrop(),
    getCachedCategoryCounts(),
  ]);

  return (
    <>
      <Hero />
      <CategoryTiles
        categories={categories.map((c) => ({ slug: c.slug, name: c.name, icon: c.icon, count: c._count.products }))}
      />
      {drop && (
        <DropSection
          title={drop.title}
          slug={drop.slug}
          description={drop.description}
          coverImage={drop.coverImage}
          countdownTarget={drop.countdownTarget}
        />
      )}
      <TrendingGrid products={trending} />
      <MarketMoversSection />
      <HowItWorks />
      <Testimonials />
      <ClosingCta />
    </>
  );
}
