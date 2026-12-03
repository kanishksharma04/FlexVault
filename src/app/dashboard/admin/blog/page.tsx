import { db } from "@/lib/db";
import { BlogTable } from "@/components/admin/blog-table";
import { AdminPagination, PageSummary } from "@/components/admin/admin-pagination";
import { requirePageRole } from "@/lib/auth-guards";
import { pageCountFor, parsePagination, type SearchParams } from "@/lib/paginate";
import type { Metadata } from "next";

export const metadata: Metadata = { title: "Blog" };

type Props = { searchParams: Promise<SearchParams> };

// Per user, rendered on every request, so allowed to block navigation (no instant shell).
export const instant = false;

export default async function AdminBlogPage({ searchParams }: Props) {
  await requirePageRole("ADMIN");
  const sp = await searchParams;
  const { page, pageSize, skip, take } = parsePagination(sp);

  const [total, posts] = await Promise.all([
    db.blogPost.count(),
    db.blogPost.findMany({ orderBy: [{ createdAt: "desc" }, { id: "asc" }], skip, take }),
  ]);

  return (
    <div className="flex flex-col gap-4">
      <PageSummary total={total} page={page} pageSize={pageSize} noun="posts" />
      <BlogTable posts={posts} />
      <AdminPagination pathname="/dashboard/admin/blog" searchParams={sp} page={page} pageCount={pageCountFor(total, pageSize)} />
    </div>
  );
}
