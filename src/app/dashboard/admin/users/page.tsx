import type { Prisma } from "@prisma/client";
import { db } from "@/lib/db";
import { UsersTable } from "@/components/admin/users-table";
import { AdminSearchBar } from "@/components/admin/admin-search-bar";
import { AdminPagination, PageSummary } from "@/components/admin/admin-pagination";
import { requirePageRole } from "@/lib/auth-guards";
import { pageCountFor, parsePagination, type SearchParams } from "@/lib/paginate";
import type { Metadata } from "next";

export const metadata: Metadata = { title: "Users" };

type Props = { searchParams: Promise<SearchParams> };

// Per user, rendered on every request, so allowed to block navigation (no instant shell).
export const instant = false;

export default async function AdminUsersPage({ searchParams }: Props) {
  await requirePageRole("ADMIN");
  const sp = await searchParams;
  const q = typeof sp.q === "string" ? sp.q.trim() : "";
  const { page, pageSize, skip, take } = parsePagination(sp);

  const where: Prisma.UserWhereInput = {
    archivedAt: null,
    ...(q ? { OR: [{ name: { contains: q, mode: "insensitive" } }, { email: { contains: q, mode: "insensitive" } }] } : {}),
  };
  const [total, users] = await Promise.all([
    db.user.count({ where }),
    db.user.findMany({
      where,
      orderBy: [{ createdAt: "desc" }, { id: "asc" }],
      skip,
      take,
      // Select only what UsersTable (a Client Component) needs — it's a plain
      // findMany otherwise, and every field including passwordHash would be
      // serialized into the RSC payload sent to the admin's browser.
      select: { id: true, name: true, email: true, role: true, sellerTier: true, isProMember: true },
    }),
  ]);

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center justify-between gap-4">
        <AdminSearchBar placeholder="Search users..." />
        <PageSummary total={total} page={page} pageSize={pageSize} noun="users" />
      </div>
      <UsersTable users={users} />
      <AdminPagination pathname="/dashboard/admin/users" searchParams={sp} page={page} pageCount={pageCountFor(total, pageSize)} />
    </div>
  );
}
