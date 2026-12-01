import { db } from "@/lib/db";
import { DropsTable } from "@/components/admin/drops-table";
import { requirePageRole } from "@/lib/auth-guards";

// Per user, rendered on every request, so allowed to block navigation (no instant shell).
export const instant = false;

export default async function AdminDropsPage() {
  await requirePageRole("ADMIN");
  const drops = await db.drop.findMany({
    orderBy: { dropDate: "desc" },
    include: { featuredProducts: { include: { product: { select: { id: true, name: true, images: true } } } } },
  });

  return <DropsTable drops={drops} />;
}
