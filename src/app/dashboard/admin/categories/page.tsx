import { db } from "@/lib/db";
import { CategoriesTable } from "@/components/admin/categories-table";
import { requirePageRole } from "@/lib/auth-guards";

export const dynamic = "force-dynamic";

export default async function AdminCategoriesPage() {
  await requirePageRole("ADMIN");
  const categories = await db.category.findMany({
    orderBy: { name: "asc" },
    include: { parent: { select: { name: true } }, _count: { select: { products: true } } },
  });

  return <CategoriesTable categories={categories} />;
}
