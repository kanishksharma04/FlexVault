import type { Prisma } from "@prisma/client";
import { db } from "@/lib/db";
import { AdminListingsTable } from "@/components/admin/admin-listings-table";
import { AdminSearchBar } from "@/components/admin/admin-search-bar";
import { AdminPagination, PageSummary } from "@/components/admin/admin-pagination";
import { requirePageRole } from "@/lib/auth-guards";
import { pageCountFor, parsePagination, type SearchParams } from "@/lib/paginate";
import type { Metadata } from "next";

export const metadata: Metadata = { title: "Listings" };

type Props = { searchParams: Promise<SearchParams> };

// Per user, rendered on every request, so allowed to block navigation (no instant shell).
export const instant = false;

export default async function AdminListingsPage({ searchParams }: Props) {
  await requirePageRole("ADMIN");
  const sp = await searchParams;
  const q = typeof sp.q === "string" ? sp.q.trim() : "";
  const { page, pageSize, skip, take } = parsePagination(sp);

  const where: Prisma.ListingWhereInput = {
    archivedAt: null,
    ...(q ? { product: { name: { contains: q, mode: "insensitive" } } } : {}),
  };
  const [total, listings] = await Promise.all([
    db.listing.count({ where }),
    db.listing.findMany({
      where,
      orderBy: [{ createdAt: "desc" }, { id: "asc" }],
      skip,
      take,
      include: { product: { select: { name: true, images: true } }, seller: { select: { name: true } } },
    }),
  ]);

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center justify-between gap-4">
        <AdminSearchBar placeholder="Search listings by product..." />
        <PageSummary total={total} page={page} pageSize={pageSize} noun="listings" />
      </div>
      <AdminListingsTable listings={listings} />
      <AdminPagination pathname="/dashboard/admin/listings" searchParams={sp} page={page} pageCount={pageCountFor(total, pageSize)} />
    </div>
  );
}
