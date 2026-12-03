import { Suspense } from "react";
import { SearchX } from "lucide-react";
import { getFilteredProducts } from "@/lib/queries/browse";
import { ProductCard } from "@/components/vault/product-card";
import { EmptyState } from "@/components/vault/empty-state";
import { SearchBar } from "@/components/search/search-bar";
import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Search",
  // Result pages for every query would be thin duplicates; let crawlers follow the links instead.
  robots: { index: false, follow: true },
};

type Props = { searchParams: Promise<{ q?: string | string[] }> };

export default function SearchPage({ searchParams }: Props) {
  return (
    <div className="mx-auto max-w-6xl px-4 py-10 sm:px-6">
      <div className="mx-auto max-w-xl">
        <SearchBar autoFocus />
      </div>

      {/*
        Results depend on the query string, so they render per request. They
        aren't cached: every distinct query would be its own cache entry.
      */}
      <Suspense fallback={null}>
        <SearchResults searchParams={searchParams} />
      </Suspense>
    </div>
  );
}

async function SearchResults({ searchParams }: Props) {
  const { q } = await searchParams;
  const query = typeof q === "string" ? q.trim() : "";
  const { products, total } = query ? await getFilteredProducts({ query, pageSize: 40 }) : { products: [], total: 0 };

  return (
    <>
      {query && (
        <p className="mt-6 text-center font-mono text-xs text-muted-foreground">
          {total} result{total === 1 ? "" : "s"} for &ldquo;{query}&rdquo;
        </p>
      )}

      {query && products.length === 0 && (
        <EmptyState
          className="mt-10"
          icon={SearchX}
          title="NO MATCHES"
          description="Try a different brand, model, or SKU."
        />
      )}

      {products.length > 0 && (
        <div className="mt-8 grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-4">
          {products.map((p) => (
            <ProductCard key={p.slug} product={p} />
          ))}
        </div>
      )}
    </>
  );
}
