import { db } from "@/lib/db";
import { DropsTable } from "@/components/admin/drops-table";
import { requirePageRole } from "@/lib/auth-guards";

export const dynamic = "force-dynamic";

export default async function AdminDropsPage() {
  await requirePageRole("ADMIN");
  const drops = await db.drop.findMany({
    orderBy: { dropDate: "desc" },
    include: { featuredProducts: { include: { product: { select: { id: true, name: true, images: true } } } } },
  });

  return <DropsTable drops={drops} />;
}
