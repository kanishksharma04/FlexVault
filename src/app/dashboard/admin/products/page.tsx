import { db } from "@/lib/db";
import { getAdminProducts } from "@/lib/queries/admin-products";
import { ProductsTable } from "@/components/admin/products-table";
import { AdminSearchBar } from "@/components/admin/admin-search-bar";
import { AdminPagination, PageSummary } from "@/components/admin/admin-pagination";
import { requirePageRole } from "@/lib/auth-guards";
import { parsePagination, type SearchParams } from "@/lib/paginate";
import type { Metadata } from "next";

export const metadata: Metadata = { title: "Products" };

type Props = { searchParams: Promise<SearchParams> };

// Per user, rendered on every request, so allowed to block navigation (no instant shell).
export const instant = false;

export default async function AdminProductsPage({ searchParams }: Props) {
  await requirePageRole("ADMIN");
  const sp = await searchParams;
  const q = typeof sp.q === "string" ? sp.q.trim() : "";
  const pagination = parsePagination(sp);

  const [{ products, total, pageCount }, categories] = await Promise.all([
    getAdminProducts(q || undefined, pagination),
    db.category.findMany({ orderBy: { name: "asc" } }),
  ]);

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center justify-between gap-4">
        <AdminSearchBar placeholder="Search products..." />
        <PageSummary total={total} page={pagination.page} pageSize={pagination.pageSize} noun="products" />
      </div>

      <ProductsTable products={products} categories={categories} />

      <AdminPagination pathname="/dashboard/admin/products" searchParams={sp} page={pagination.page} pageCount={pageCount} />
    </div>
  );
}
