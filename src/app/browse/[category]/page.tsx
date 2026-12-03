import { Suspense } from "react";
import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { PackageX } from "lucide-react";
import { getCachedBrowseFacets, getCachedCategory, getCachedFilteredProducts } from "@/lib/queries/cached";
import type { BrowseFilters } from "@/lib/queries/browse";
import type { Condition } from "@prisma/client";
import { ProductCard } from "@/components/vault/product-card";
import { EmptyState } from "@/components/vault/empty-state";
import { FilterSidebar } from "@/components/browse/filter-sidebar";
import { SortSelect } from "@/components/browse/sort-select";
import {
  Pagination,
  PaginationContent,
  PaginationItem,
  PaginationLink,
  PaginationPrevious,
  PaginationNext,
} from "@/components/ui/pagination";
import { MAX_PAISE, toPaise } from "@/lib/money";
import { Skeleton } from "@/components/ui/skeleton";
import { generatedOgImage, NO_INDEX, pageMetadata } from "@/lib/seo";

type Props = {
  params: Promise<{ category: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
};

/**
 * Every filtered or sorted view of a category shares the category's
 * canonical URL (no query string), so search engines index it once.
 */
export async function generateMetadata({ params }: Pick<Props, "params">): Promise<Metadata> {
  const { category: slug } = await params;
  const category = await getCachedCategory(slug);
  if (!category) return { title: "Category not found", robots: NO_INDEX };
  return pageMetadata({
    title: `Shop ${category.name}`,
    description: `Buy and sell authenticated ${category.name.toLowerCase()} on Flex Vault. Every item is checked by our authenticators before it ships, and delivered PAN-India.`,
    path: `/browse/${category.slug}`,
    image: generatedOgImage("category", category.slug),
  });
}

function toArray(v: string | string[] | undefined): string[] {
  if (!v) return [];
  return Array.isArray(v) ? v : [v];
}

function toPositiveNumber(v: string | string[] | undefined): number | undefined {
  const n = Number(Array.isArray(v) ? v[0] : v);
  return Number.isFinite(n) && n > 0 ? n : undefined;
}

function pageHref(sp: Record<string, string | string[] | undefined>, page: number): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(sp)) {
    if (key === "page") continue;
    for (const v of toArray(value)) params.append(key, v);
  }
  params.set("page", String(page));
  return `?${params.toString()}`;
}

function rupeesToPaise(rupees: number | undefined): number | undefined {
  // Clamped so an absurd URL value can't overflow the INTEGER price column.
  return rupees === undefined ? undefined : Math.min(toPaise(rupees), MAX_PAISE);
}

type SearchParams = Record<string, string | string[] | undefined>;

function filtersFrom(categorySlug: string, sp: SearchParams): BrowseFilters {
  return {
    categorySlug,
    brands: toArray(sp.brand),
    sizes: toArray(sp.size),
    conditions: toArray(sp.condition) as Condition[],
    // ?minPrice/?maxPrice are rupees in the URL; listings store paise.
    minPrice: rupeesToPaise(toPositiveNumber(sp.minPrice)),
    maxPrice: rupeesToPaise(toPositiveNumber(sp.maxPrice)),
    sort: (sp.sort as "trending" | "price_asc" | "price_desc" | "newest") ?? "trending",
    page: toPositiveNumber(sp.page) ?? 1,
  };
}

/**
 * The category heading and filter options are the same for every visitor
 * and come from cached reads, so they're part of the prerendered page; the
 * filtered results depend on the query string and stream in per request
 * (from the cached getCachedFilteredProducts, keyed by the filters).
 */
export default async function BrowseCategoryPage({ params, searchParams }: Props) {
  const { category: categorySlug } = await params;

  const [category, facets] = await Promise.all([getCachedCategory(categorySlug), getCachedBrowseFacets(categorySlug)]);
  if (!category) notFound();

  return (
    <div className="mx-auto max-w-7xl px-4 py-10 sm:px-6">
      <div className="mb-8 flex flex-col gap-1">
        <p className="font-mono text-xs uppercase tracking-widest text-acid">Browse</p>
        <h1 className="font-display text-4xl tracking-wide">{category.name.toUpperCase()}</h1>
        <Suspense fallback={<Skeleton className="h-4 w-40" />}>
          <ListingTotal categorySlug={categorySlug} searchParams={searchParams} />
        </Suspense>
      </div>

      <div className="flex flex-col gap-8 lg:flex-row">
        <Suspense fallback={<div className="hidden w-56 shrink-0 lg:block" />}>
          <FilterSidebar brands={facets.brands} sizes={facets.sizes} />
        </Suspense>

        <div className="flex-1">
          <Suspense fallback={<ResultsSkeleton />}>
            <BrowseResults categorySlug={categorySlug} searchParams={searchParams} />
          </Suspense>
        </div>
      </div>
    </div>
  );
}

async function ListingTotal({ categorySlug, searchParams }: { categorySlug: string; searchParams: Promise<SearchParams> }) {
  const { total } = await getCachedFilteredProducts(filtersFrom(categorySlug, await searchParams));
  return <p className="font-mono text-xs text-muted-foreground">{total} authenticated listings</p>;
}

function ResultsSkeleton() {
  return (
    <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 xl:grid-cols-4" aria-hidden>
      {Array.from({ length: 8 }).map((_, i) => (
        <Skeleton key={i} className="aspect-square w-full" />
      ))}
    </div>
  );
}

async function BrowseResults({ categorySlug, searchParams }: { categorySlug: string; searchParams: Promise<SearchParams> }) {
  const sp = await searchParams;
  const { products, total, page, pageCount } = await getCachedFilteredProducts(filtersFrom(categorySlug, sp));

  return (
    <>
      <div className="mb-4 flex items-center justify-between">
        <p className="text-sm text-muted-foreground">
          Showing {products.length} of {total}
        </p>
        <SortSelect />
      </div>

      {products.length === 0 ? (
        <EmptyState
          icon={PackageX}
          title="NOTHING HERE — YET"
          description="No listings match those filters. Try widening your search."
        />
      ) : (
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 xl:grid-cols-4">
          {products.map((p) => (
            <ProductCard key={p.slug} product={p} />
          ))}
        </div>
      )}

      {pageCount > 1 && (
        <Pagination className="mt-10">
          <PaginationContent>
            {page > 1 && (
              <PaginationItem>
                <PaginationPrevious href={pageHref(sp, page - 1)} />
              </PaginationItem>
            )}
            {Array.from({ length: pageCount }, (_, i) => i + 1).map((p) => (
              <PaginationItem key={p}>
                <PaginationLink href={pageHref(sp, p)} isActive={p === page}>
                  {p}
                </PaginationLink>
              </PaginationItem>
            ))}
            {page < pageCount && (
              <PaginationItem>
                <PaginationNext href={pageHref(sp, page + 1)} />
              </PaginationItem>
            )}
          </PaginationContent>
        </Pagination>
      )}
    </>
  );
}
