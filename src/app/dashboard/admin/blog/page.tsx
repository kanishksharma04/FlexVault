import { db } from "@/lib/db";
import { BlogTable } from "@/components/admin/blog-table";
import { AdminPagination, PageSummary } from "@/components/admin/admin-pagination";
import { requirePageRole } from "@/lib/auth-guards";
import { pageCountFor, parsePagination, type SearchParams } from "@/lib/paginate";

export const dynamic = "force-dynamic";

type Props = { searchParams: Promise<SearchParams> };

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
