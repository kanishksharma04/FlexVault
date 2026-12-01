import { db } from "@/lib/db";
import { CategoriesTable } from "@/components/admin/categories-table";
import { requirePageRole } from "@/lib/auth-guards";

// Per user, rendered on every request, so allowed to block navigation (no instant shell).
export const instant = false;

export default async function AdminCategoriesPage() {
  await requirePageRole("ADMIN");
  const categories = await db.category.findMany({
    orderBy: { name: "asc" },
    include: { parent: { select: { name: true } }, _count: { select: { products: true } } },
  });

  return <CategoriesTable categories={categories} />;
}
