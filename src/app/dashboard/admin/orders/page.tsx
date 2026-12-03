import { db } from "@/lib/db";
import { OrdersTable } from "@/components/admin/orders-table";
import { AdminPagination, PageSummary } from "@/components/admin/admin-pagination";
import { requirePageRole } from "@/lib/auth-guards";
import { pageCountFor, parsePagination, type SearchParams } from "@/lib/paginate";
import type { Metadata } from "next";

export const metadata: Metadata = { title: "Orders" };

type Props = { searchParams: Promise<SearchParams> };

// Per user, rendered on every request, so allowed to block navigation (no instant shell).
export const instant = false;

export default async function AdminOrdersPage({ searchParams }: Props) {
  await requirePageRole("ADMIN");
  const sp = await searchParams;
  const { page, pageSize, skip, take } = parsePagination(sp);

  const [total, orders] = await Promise.all([
    db.order.count(),
    db.order.findMany({
      orderBy: [{ createdAt: "desc" }, { id: "asc" }],
      skip,
      take,
      include: {
        buyer: { select: { name: true } },
        listing: { include: { product: { select: { name: true } }, seller: { select: { name: true } } } },
        reviews: { select: { id: true, reason: true, status: true } },
      },
    }),
  ]);

  return (
    <div className="flex flex-col gap-4">
      <PageSummary total={total} page={page} pageSize={pageSize} noun="orders" />
      <OrdersTable orders={orders} />
      <AdminPagination pathname="/dashboard/admin/orders" searchParams={sp} page={page} pageCount={pageCountFor(total, pageSize)} />
    </div>
  );
}
