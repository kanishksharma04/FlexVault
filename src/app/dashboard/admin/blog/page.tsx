import { db } from "@/lib/db";
import { BlogTable } from "@/components/admin/blog-table";
import { requirePageRole } from "@/lib/auth-guards";

export const dynamic = "force-dynamic";

export default async function AdminBlogPage() {
  await requirePageRole("ADMIN");
  const posts = await db.blogPost.findMany({ orderBy: { createdAt: "desc" } });
  return <BlogTable posts={posts} />;
}
